// Copyright (c) 2025 The 42-coin developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef H_BITCOIN_VPNCLIENT
#define H_BITCOIN_VPNCLIENT

#include <string>
#include <vector>

#include "vpnproto.h"

/**
 * Client side of the VPN marketplace control channel: performs the
 * HELLO/CHALLENGE/AUTH/RESULT handshake against a node and returns the
 * activation result. The SSH/SOCKS5 transport itself lives in vpnssh.cpp.
 */

/** Signs with the private key of the paying 42 address (wallet glue). */
class CVpnSigner
{
public:
    virtual ~CVpnSigner() {}
    virtual bool SignHash(const uint256& hash, std::vector<unsigned char>& vchSigOut) = 0;
};

struct CVpnClientConfig
{
    std::string strNodeHost;              // node control endpoint (IPv4)
    uint16_t nCtrlPort;                   // default 4243 (plain, behind the node control listener)
    uint16_t nTlsPort;                    // TLS camouflage port from the announce (0 = plain)
    std::string strTlsCertFp;              // pinned node TLS cert fingerprint (base64 sha256 DER)
    std::string strPaymentAddress;        // 42 address that pays
    std::vector<unsigned char> vchSessionKey; // 32-byte ed25519 pubkey
    CVpnSigner* signer;
    CVpnAddressCodec* codec;

    CVpnClientConfig() : nCtrlPort(4243), nTlsPort(0), signer(NULL), codec(NULL) {}
};

class CVpnClient
{
public:
    // runs the full handshake; returns false on transport/protocol error,
    // otherwise fills resOut (check resOut.nStatus)
    static bool Activate(const CVpnClientConfig& cfg, CVpnResult& resOut);
};

#endif
