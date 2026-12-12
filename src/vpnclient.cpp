// Copyright (c) 2025 The 42-coin developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "vpnclient.h"

#include "vpnnet.h"
#include "vpntls.h"
#include "random.h"

#include <cstring>
#include <functional>

static bool VpnRecvFrame(const std::function<bool(unsigned char*, size_t)>& recvAll,
                         std::vector<unsigned char>& vchFrame)
{
    unsigned char hdr[4];
    if (!recvAll(hdr, 4))
        return false;
    uint32_t nSize = (uint32_t)hdr[0] | ((uint32_t)hdr[1] << 8) |
                     ((uint32_t)hdr[2] << 16) | ((uint32_t)hdr[3] << 24);
    if (nSize < 1 || nSize > 1 + VPN_CTRL_MAX_SIZE)
        return false;
    vchFrame.resize(nSize);
    return recvAll(&vchFrame[0], nSize);
}

bool CVpnClient::Activate(const CVpnClientConfig& cfg, CVpnResult& resOut)
{
    if (cfg.signer == NULL || cfg.codec == NULL)
        return false;
    if (!IsValidSessionKey(cfg.vchSessionKey))
        return false;
    if (!IsPlausibleAddress(cfg.strPaymentAddress))
        return false;

    SOCKET s = INVALID_SOCKET;
    SSL* ssl = NULL;
    if (cfg.nTlsPort != 0)
        ssl = VpnTlsClientConnect(cfg.strNodeHost, cfg.nTlsPort, cfg.strNodeHost + "-ctl", cfg.strTlsCertFp);
    else
        s = VpnConnectTo(cfg.strNodeHost.c_str(), cfg.nCtrlPort);
    if (ssl == NULL && s == INVALID_SOCKET)
        return false;

    // transport-agnostic send/recv (plain socket or TLS)
    std::function<bool(const unsigned char*, size_t)> SendAll = [&](const unsigned char* p, size_t n) -> bool {
        if (ssl)
        {
            size_t off = 0;
            while (off < n)
            {
                int w = VpnTlsWrite(ssl, p + off, (int)(n - off));
                if (w <= 0)
                    return false;
                off += (size_t)w;
            }
            return true;
        }
        return VpnSendAll(s, p, n);
    };
    std::function<bool(unsigned char*, size_t)> RecvAll = [&](unsigned char* p, size_t n) -> bool {
        if (ssl)
        {
            size_t off = 0;
            while (off < n)
            {
                int r = VpnTlsRead(ssl, p + off, (int)(n - off));
                if (r <= 0)
                    return false;
                off += (size_t)r;
            }
            return true;
        }
        return VpnRecvAll(s, p, n);
    };

    bool fOk = false;
    do
    {
        // 1. HELLO
        CVpnHello hello;
        hello.nVersion = VPN_PROTO_VERSION;
        hello.vchSessionKey = cfg.vchSessionKey;
        hello.strPaymentAddress = cfg.strPaymentAddress;
        hello.nonceClient = GetRandHash();
        std::vector<unsigned char> vchFrame;
        if (!EncodeVpnCtrlMessage(VPNCTRL_HELLO, hello, vchFrame))
            break;
        if (!SendAll(&vchFrame[0], vchFrame.size()))
            break;

        // 2. CHALLENGE
        if (!VpnRecvFrame(RecvAll, vchFrame))
            break;
        CVpnChallenge ch;
        uint8_t nType = 0;
        if (!DecodeVpnCtrlMessage(&vchFrame[0], vchFrame.size(), nType, ch) || nType != VPNCTRL_CHALLENGE)
            break;
        if (ch.nVersion != VPN_PROTO_VERSION || ch.nPricePerDay < VPN_MIN_PRICE ||
            ch.nPricePerDay > VPN_MAX_PRICE || !IsPlausibleAddress(ch.strNodeAddress))
            break;

        // 3. AUTH: sign the challenge with the paying key
        CVpnAuth auth;
        auth.nVersion = VPN_PROTO_VERSION;
        auth.nonceServer = ch.nonceServer;
        auth.strPaymentAddress = cfg.strPaymentAddress;
        auth.vchSessionKey = cfg.vchSessionKey;
        if (!cfg.signer->SignHash(ChallengeSigHash(ch.nonceServer, cfg.strPaymentAddress, cfg.vchSessionKey),
                                  auth.vchSig))
            break;
        if (auth.vchSig.size() != VPN_COMPACT_SIG_LEN)
            break;
        if (!EncodeVpnCtrlMessage(VPNCTRL_AUTH, auth, vchFrame))
            break;
        if (!SendAll(&vchFrame[0], vchFrame.size()))
            break;

        // 4. RESULT
        if (!VpnRecvFrame(RecvAll, vchFrame))
            break;
        if (!DecodeVpnCtrlMessage(&vchFrame[0], vchFrame.size(), nType, resOut) || nType != VPNCTRL_RESULT)
            break;
        if (resOut.nVersion != VPN_PROTO_VERSION)
            break;
        fOk = true;
    }
    while (false);

    if (ssl)
        VpnTlsClose(ssl);
    else
        VpnCloseSocket(s);
    return fOk;
}
