// Copyright (c) 2025 The 42-coin developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "vpnnode.h"

#include "vpnnet.h"
#include "random.h"

#include <atomic>
#include <ctime>
#include <thread>

// ---- CVpnSessionRegistry ----

bool CVpnSessionRegistry::HasActiveSession(const std::string& strKeyB64, int64_t nNow) const
{
    std::lock_guard<std::mutex> lock(cs);
    std::map<std::string, int64_t>::const_iterator it = mapSessions.find(strKeyB64);
    return it != mapSessions.end() && it->second > nNow;
}

int64_t CVpnSessionRegistry::GetPaidUntil(const std::string& strKeyB64, int64_t nNow) const
{
    std::lock_guard<std::mutex> lock(cs);
    std::map<std::string, int64_t>::const_iterator it = mapSessions.find(strKeyB64);
    if (it == mapSessions.end() || it->second <= nNow)
        return 0;
    return it->second;
}

void CVpnSessionRegistry::AddSession(const std::string& strKeyB64, int64_t nPaidUntil)
{
    std::lock_guard<std::mutex> lock(cs);
    mapSessions[strKeyB64] = nPaidUntil;
}

bool CVpnSessionRegistry::IsConsumed(const CVpnOutPoint& op) const
{
    std::lock_guard<std::mutex> lock(cs);
    return setConsumed.count(op) > 0;
}

void CVpnSessionRegistry::MarkConsumed(const CVpnOutPoint& op)
{
    std::lock_guard<std::mutex> lock(cs);
    setConsumed.insert(op);
}

void CVpnSessionRegistry::CleanupExpired(int64_t nNow)
{
    std::lock_guard<std::mutex> lock(cs);
    for (std::map<std::string, int64_t>::iterator it = mapSessions.begin(); it != mapSessions.end(); )
    {
        if (it->second <= nNow)
            mapSessions.erase(it++);
        else
            ++it;
    }
}

std::vector<std::pair<std::string, int64_t> > CVpnSessionRegistry::GetSessions() const
{
    std::lock_guard<std::mutex> lock(cs);
    return std::vector<std::pair<std::string, int64_t> >(mapSessions.begin(), mapSessions.end());
}

bool CVpnSessionRegistry::Save(const std::string& strPath) const
{
    if (strPath.empty())
        return false;
    std::lock_guard<std::mutex> lock(cs);
    try
    {
        CAutoFile file(fopen(strPath.c_str(), "wb"), SER_DISK, PROTOCOL_VERSION);
        if (!file)
            return false;
        file << (uint32_t)mapSessions.size();
        for (std::map<std::string, int64_t>::const_iterator it = mapSessions.begin(); it != mapSessions.end(); ++it)
            file << it->first << it->second;
        file << (uint32_t)setConsumed.size();
        for (std::set<CVpnOutPoint>::const_iterator it = setConsumed.begin(); it != setConsumed.end(); ++it)
            file << *it;
        file.fclose();
        return true;
    }
    catch (...)
    {
        return false;
    }
}

bool CVpnSessionRegistry::Load(const std::string& strPath)
{
    if (strPath.empty())
        return false;
    std::lock_guard<std::mutex> lock(cs);
    try
    {
        CAutoFile file(fopen(strPath.c_str(), "rb"), SER_DISK, PROTOCOL_VERSION);
        if (!file)
            return false;
        uint32_t nSessions, nConsumed;
        file >> nSessions;
        if (nSessions > 100000)
            return false;
        for (uint32_t i = 0; i < nSessions; i++)
        {
            std::string key;
            int64_t paidUntil;
            file >> key >> paidUntil;
            mapSessions[key] = paidUntil;
        }
        file >> nConsumed;
        if (nConsumed > 1000000)
            return false;
        for (uint32_t i = 0; i < nConsumed; i++)
        {
            CVpnOutPoint op;
            file >> op;
            setConsumed.insert(op);
        }
        return true;
    }
    catch (...)
    {
        return false;
    }
}

// ---- CVpnNode ----

CVpnNode::CVpnNode(const CVpnNodeConfig& cfg, CVpnPaymentSource* pay, CVpnAddressCodec* c)
    : config(cfg), paySource(pay), codec(c)
{
    if (!config.strStateFile.empty())
        registry.Load(config.strStateFile);
}

bool CVpnNode::HandleHello(const CVpnHello& hello, CVpnChallenge& chOut, int64_t nNow)
{
    if (hello.nVersion != VPN_PROTO_VERSION)
        return false;
    if (!IsValidSessionKey(hello.vchSessionKey))
        return false;
    if (!IsPlausibleAddress(hello.strPaymentAddress))
        return false;

    std::lock_guard<std::mutex> lock(csPending);
    // sweep expired pending challenges
    for (std::map<uint256, SPending>::iterator it = mapPending.begin(); it != mapPending.end(); )
    {
        if (it->second.nExpires <= nNow)
            mapPending.erase(it++);
        else
            ++it;
    }
    if (mapPending.size() >= config.nMaxPending)
        return false;

    uint256 nonce = GetRandHash();
    SPending pend;
    pend.strPaymentAddress = hello.strPaymentAddress;
    pend.vchSessionKey = hello.vchSessionKey;
    pend.nExpires = nNow + config.nNonceTTL;
    mapPending[nonce] = pend;

    chOut.nVersion = VPN_PROTO_VERSION;
    chOut.nonceServer = nonce;
    chOut.nPricePerDay = config.nPricePerDay;
    chOut.strNodeAddress = codec->EncodeAddress(config.nodeKeyID);
    chOut.nTime = nNow;
    return true;
}

bool CVpnNode::HandleAuth(const CVpnAuth& auth, CVpnResult& resOut, int64_t nNow)
{
    resOut.nVersion = VPN_PROTO_VERSION;
    resOut.nStatus = VPN_STATUS_FAIL;
    resOut.nPaidUntil = 0;
    resOut.nDays = 0;
    resOut.payment.SetNull();

    if (auth.nVersion != VPN_PROTO_VERSION ||
        !IsValidSessionKey(auth.vchSessionKey) ||
        !IsPlausibleAddress(auth.strPaymentAddress) ||
        auth.vchSig.size() != VPN_COMPACT_SIG_LEN)
    {
        resOut.strReason = "malformed auth";
        return true;
    }

    SPending pend;
    {
        std::lock_guard<std::mutex> lock(csPending);
        std::map<uint256, SPending>::iterator it = mapPending.find(auth.nonceServer);
        if (it == mapPending.end() || it->second.nExpires <= nNow)
        {
            resOut.strReason = "unknown or expired challenge";
            return true;
        }
        pend = it->second;
        mapPending.erase(it); // nonce is single-use
    }

    if (auth.strPaymentAddress != pend.strPaymentAddress || auth.vchSessionKey != pend.vchSessionKey)
    {
        resOut.strReason = "challenge mismatch";
        return true;
    }

    CKeyID keyID;
    if (!VerifyChallengeSignature(auth.nonceServer, auth.strPaymentAddress, auth.vchSessionKey, auth.vchSig, keyID))
    {
        resOut.strReason = "bad signature";
        return true;
    }
    CKeyID addrKeyID;
    if (!codec->DecodeAddress(auth.strPaymentAddress, addrKeyID) || !(addrKeyID == keyID))
    {
        resOut.strReason = "signature does not match payment address";
        return true;
    }

    std::string strKeyB64 = VpnB64Encode(auth.vchSessionKey);

    registry.CleanupExpired(nNow);
    int64_t nPaidUntil = registry.GetPaidUntil(strKeyB64, nNow);
    if (nPaidUntil > 0)
    {
        // reconnect/extend with an already active session: no new payment
        resOut.nStatus = VPN_STATUS_ACTIVE;
        resOut.nPaidUntil = nPaidUntil;
        resOut.nDays = 0;
        return true;
    }

    CVpnOutPoint op;
    int64_t nAmount = 0;
    if (!paySource->FindUnspentPayment(keyID, config.nPricePerDay, config.nMinConfirmations, op, nAmount))
    {
        resOut.strReason = "no unspent payment from this address";
        return true;
    }
    if (registry.IsConsumed(op))
    {
        resOut.strReason = "payment already used";
        return true;
    }

    int64_t nDays = nAmount / config.nPricePerDay;
    if (nDays < 1)
    {
        resOut.strReason = "amount below price";
        return true;
    }
    if (nDays > config.nMaxSessionDays)
        nDays = config.nMaxSessionDays;
    nPaidUntil = nNow + nDays * 86400;

    registry.AddSession(strKeyB64, nPaidUntil);
    registry.MarkConsumed(op);
    paySource->MarkPaymentConsumed(op);
    registry.Save(config.strStateFile);

    resOut.nStatus = VPN_STATUS_PAID;
    resOut.nPaidUntil = nPaidUntil;
    resOut.nDays = nDays;
    resOut.payment = op;
    return true;
}

// ---- control-channel server ----

static CVpnNode* g_vpnNode = NULL;
static std::thread g_vpnThread;
static std::atomic<bool> g_vpnStop(false);

static bool VpnNodeHandleConnection(CVpnNode* node, SOCKET s)
{
    for ( ; ; )
    {
        unsigned char hdr[4];
        if (!VpnRecvAll(s, hdr, 4))
            return false;
        uint32_t nSize = (uint32_t)hdr[0] | ((uint32_t)hdr[1] << 8) |
                         ((uint32_t)hdr[2] << 16) | ((uint32_t)hdr[3] << 24);
        if (nSize < 1 || nSize > 1 + VPN_CTRL_MAX_SIZE)
            return false;
        std::vector<unsigned char> vchFrame(nSize);
        if (!VpnRecvAll(s, &vchFrame[0], nSize))
            return false;

        // frame layout: [uint32 size][uint8 type][payload], size counts type+payload
        uint8_t nType = vchFrame[4];
        int64_t nNow = (int64_t)time(NULL);
        std::vector<unsigned char> vchResp;

        if (nType == VPNCTRL_HELLO)
        {
            CVpnHello hello;
            CVpnChallenge ch;
            uint8_t nDecodedType = 0;
            if (!DecodeVpnCtrlMessage(&vchFrame[0], vchFrame.size(), nDecodedType, hello) ||
                nDecodedType != VPNCTRL_HELLO || !node->HandleHello(hello, ch, nNow))
                return false;
            if (!EncodeVpnCtrlMessage(VPNCTRL_CHALLENGE, ch, vchResp))
                return false;
        }
        else if (nType == VPNCTRL_AUTH)
        {
            CVpnAuth auth;
            CVpnResult res;
            uint8_t nDecodedType = 0;
            if (!DecodeVpnCtrlMessage(&vchFrame[0], vchFrame.size(), nDecodedType, auth) ||
                nDecodedType != VPNCTRL_AUTH || !node->HandleAuth(auth, res, nNow))
                return false;
            if (!EncodeVpnCtrlMessage(VPNCTRL_RESULT, res, vchResp))
                return false;
        }
        else
        {
            return false;
        }

        if (!VpnSendAll(s, vchResp.empty() ? NULL : &vchResp[0], vchResp.size()))
            return false;
    }
}

void ThreadVpnNode(void* parg)
{
    CVpnNode* node = (CVpnNode*)parg;
    SOCKET sListen = VpnListenOn("0.0.0.0", node->Config().nCtrlPort);
    if (sListen == INVALID_SOCKET)
        return;
    while (!g_vpnStop)
    {
        if (VpnWaitReadable(sListen, 500) != 1)
            continue;
        SOCKET s = accept(sListen, NULL, NULL);
        if (s == INVALID_SOCKET)
            continue;
        VpnNodeHandleConnection(node, s);
        VpnCloseSocket(s);
    }
    VpnCloseSocket(sListen);
}

bool StartVpnNode(CVpnNode* node)
{
    if (g_vpnNode != NULL)
        return false;
    g_vpnNode = node;
    g_vpnStop = false;
    g_vpnThread = std::thread(ThreadVpnNode, node);
    return true;
}

void StopVpnNode()
{
    g_vpnStop = true;
    if (g_vpnThread.joinable())
        g_vpnThread.join();
    g_vpnNode = NULL;
}
