// Copyright (c) 2025 The 42-coin developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef H_BITCOIN_VPNNODE
#define H_BITCOIN_VPNNODE

#include <map>
#include <mutex>
#include <set>
#include <string>
#include <vector>

#include "vpnproto.h"

/**
 * Node side of the VPN marketplace: control-channel challenge-response
 * (binds a 42 payment to an ed25519 session key) plus the session registry.
 * The SSH forwarding server itself lives in vpnssh.cpp and authorizes keys
 * through CVpnSessionRegistry.
 */

/** Wallet-side source of payments: implemented with CWallet in the wallet
 * glue so that this module stays free of wallet.h. */
class CVpnPaymentSource
{
public:
    virtual ~CVpnPaymentSource() {}
    // find an unspent output paying the node, funded from payerKeyID,
    // with at least nMinAmount and nMinConf confirmations; picks max value
    virtual bool FindUnspentPayment(const CKeyID& payerKeyID, int64_t nMinAmount,
                                    int nMinConf, CVpnOutPoint& outPoint, int64_t& nAmountOut) = 0;
    virtual void MarkPaymentConsumed(const CVpnOutPoint& outPoint) = 0;
};

struct CVpnNodeConfig
{
    uint16_t nCtrlPort;        // control channel port, default 4243
    int64_t nPricePerDay;      // koinu per day
    CKeyID nodeKeyID;          // key id of the node's payment address
    int nMinConfirmations;     // payment depth, default 2
    int64_t nMaxSessionDays;   // cap on granted days, default 365
    int64_t nNonceTTL;         // challenge nonce lifetime, default 120 s
    size_t nMaxPending;        // pending challenges cap, default 1024
    std::string strStateFile;  // sessions + consumed outpoints persistence
    std::string strLocation;   // free-form label for the announce, e.g. "RU/Moscow"

    CVpnNodeConfig() : nCtrlPort(4243), nPricePerDay(0), nMinConfirmations(2),
                       nMaxSessionDays(365), nNonceTTL(120), nMaxPending(1024)
    {
        nodeKeyID = CKeyID();
    }
};

class CVpnSessionRegistry
{
public:
    bool HasActiveSession(const std::string& strKeyB64, int64_t nNow) const;
    int64_t GetPaidUntil(const std::string& strKeyB64, int64_t nNow) const;
    void AddSession(const std::string& strKeyB64, int64_t nPaidUntil);
    bool IsConsumed(const CVpnOutPoint& op) const;
    void MarkConsumed(const CVpnOutPoint& op);
    void CleanupExpired(int64_t nNow);
    bool Save(const std::string& strPath) const;
    bool Load(const std::string& strPath);
    // snapshot for UI: (base64 blob pubkey, paid_until) pairs
    std::vector<std::pair<std::string, int64_t> > GetSessions() const;

private:
    mutable std::mutex cs;
    std::map<std::string, int64_t> mapSessions;   // base64 ed25519 pubkey -> paid_until
    std::set<CVpnOutPoint> setConsumed;
};

class CVpnNode
{
public:
    CVpnNode(const CVpnNodeConfig& cfg, CVpnPaymentSource* paySource, CVpnAddressCodec* codec);

    // control-channel handlers; nNow is injected (unix seconds) for testability
    bool HandleHello(const CVpnHello& hello, CVpnChallenge& chOut, int64_t nNow);
    bool HandleAuth(const CVpnAuth& auth, CVpnResult& resOut, int64_t nNow);

    CVpnSessionRegistry& Sessions() { return registry; }
    const CVpnNodeConfig& Config() const { return config; }

private:
    struct SPending
    {
        std::string strPaymentAddress;
        std::vector<unsigned char> vchSessionKey;
        int64_t nExpires;
    };

    CVpnNodeConfig config;
    CVpnPaymentSource* paySource;
    CVpnAddressCodec* codec;
    CVpnSessionRegistry registry;
    std::mutex csPending;
    std::map<uint256, SPending> mapPending; // nonceServer -> pending auth context
};

// control-channel server: listens on cfg.nCtrlPort, one connection at a time
bool StartVpnNode(CVpnNode* node);
void StopVpnNode();
void ThreadVpnNode(void* parg);

#endif
