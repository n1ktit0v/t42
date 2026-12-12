// Copyright (c) 2025 The 42-coin developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef H_BITCOIN_VPNPROTO
#define H_BITCOIN_VPNPROTO

#include <stdint.h>
#include <limits>
#include <string>
#include <vector>

#include "serialize.h"
#include "streams.h"
#include "uint256.h"
#include "version.h"
#include "key.h"

/**
 * VPN marketplace protocol layer (wallet side).
 *
 * Everything in this file is off-chain traffic between a VPN client wallet
 * and a VPN node wallet; the 42 consensus rules are not affected.
 *
 * Two message families:
 *  - CVpnAnnounce      - signed node announcements for the node directory
 *                        (relayed as one-line text, e.g. over the IRC channel,
 *                        or pasted manually into the UI);
 *  - VPNCTRL_* messages - binary challenge-response exchange over a direct
 *                        TCP control channel, binding a 42 payment to the
 *                        client's ed25519 session key.
 *
 * Signatures use the same mechanics as the signmessage RPC: a compact
 * recoverable signature (CKey::SignCompact / CPubKey::SetCompactSignature)
 * over Hash(magic || payload), which lets the verifier recover the signer
 * key and compare it with the claimed 42 address.
 */

// version carried in every message/announcement
extern const uint8_t VPN_PROTO_VERSION;

// domain-separation magics, same role as strMessageMagic for signmessage
extern const std::string VPN_ANNOUNCE_MAGIC;
extern const std::string VPN_CHALLENGE_MAGIC;

// text prefix of a serialized announcement: VPN_ANNOUNCE_PREFIX + base64(blob)
extern const std::string VPN_ANNOUNCE_PREFIX;

// field limits
static const size_t   VPN_MAX_ADDRESS_LEN  = 64;              // base58 42-address
static const size_t   VPN_MAX_HOST_LEN     = 255;             // ipv4 or hostname
static const size_t   VPN_MAX_LOCATION_LEN = 32;
static const int64_t  VPN_MIN_PRICE        = 1;               // koinu per day
static const int64_t  VPN_MAX_PRICE        = 1000000000000LL; // 10000 42 per day
static const int64_t  VPN_MIN_TTL          = 3600;            // 1 hour
static const int64_t  VPN_MAX_TTL          = 30 * 86400;      // 30 days
static const int64_t  VPN_MAX_CLOCK_SKEW   = 600;             // seconds
static const size_t   VPN_SESSION_KEY_LEN  = 32;              // ed25519 public key
static const size_t   VPN_COMPACT_SIG_LEN  = 65;
static const size_t   VPN_CTRL_MAX_SIZE    = 4096;            // control frame cap

/** Outpoint of the 42 payment consumed by a VPN activation. */
class CVpnOutPoint
{
public:
    uint256 hash;
    uint32_t n;

    CVpnOutPoint() { SetNull(); }
    CVpnOutPoint(const uint256& hashIn, uint32_t nIn) : hash(hashIn), n(nIn) {}
    IMPLEMENT_SERIALIZE( READWRITE(hash); READWRITE(n); )

    void SetNull() { hash = 0; n = std::numeric_limits<uint32_t>::max(); }
    bool IsNull() const { return (hash == 0 && n == std::numeric_limits<uint32_t>::max()); }

    friend bool operator==(const CVpnOutPoint& a, const CVpnOutPoint& b)
    {
        return (a.hash == b.hash && a.n == b.n);
    }
    friend bool operator!=(const CVpnOutPoint& a, const CVpnOutPoint& b)
    {
        return !(a == b);
    }
    friend bool operator<(const CVpnOutPoint& a, const CVpnOutPoint& b)
    {
        return (a.hash < b.hash || (a.hash == b.hash && a.n < b.n));
    }
};

/** Address codec (base58check 42-address <-> CKeyID), implemented by the
 * wallet glue so that the protocol layer stays free of base58.h/script.h. */
class CVpnAddressCodec
{
public:
    virtual ~CVpnAddressCodec() {}
    virtual bool DecodeAddress(const std::string& strAddress, CKeyID& keyIDOut) = 0;
    virtual std::string EncodeAddress(const CKeyID& keyID) = 0;
};

/**
 * Signed announcement of a VPN node in the directory.
 * vchSig is a compact signature over the serialization of this struct with
 * vchSig cleared; the signer key must encode (base58check, pubkey address
 * version 8 mainnet / 111 testnet) to strAddress.
 */
class CVpnAnnounce
{
public:
    uint8_t nVersion;
    std::string strAddress;      // 42 payment address of the node operator
    std::string strHost;         // ipv4 or hostname of the SSH endpoint
    uint16_t nPort;              // SSH port
    uint16_t nTlsPort;            // TLS camouflage port (0 = off); SNI "…-ctl" routes to the control channel
    std::string strTlsCertFp;     // base64(SHA256(DER of the node TLS cert)); empty = off
    int64_t nPricePerDay;        // koinu per day
    std::string strLocation;     // short free-form label, e.g. "RU/Moscow"
    int64_t nTime;               // announcement time, unix seconds
    int64_t nTTL;                // validity, seconds
    uint256 nonce;               // unique per announcement, anti-replay
    std::vector<unsigned char> vchSig;

    CVpnAnnounce() : nVersion(VPN_PROTO_VERSION), nPort(0), nTlsPort(0), nPricePerDay(0),
                     nTime(0), nTTL(0) { nonce = 0; }
    IMPLEMENT_SERIALIZE(
        READWRITE(nVersion);
        READWRITE(strAddress);
        READWRITE(strHost);
        READWRITE(nPort);
        READWRITE(nTlsPort);
        READWRITE(strTlsCertFp);
        READWRITE(nPricePerDay);
        READWRITE(strLocation);
        READWRITE(nTime);
        READWRITE(nTTL);
        READWRITE(nonce);
        READWRITE(vchSig);
    )
};

// control-channel message types
enum VpnCtrlMsgType
{
    VPNCTRL_HELLO     = 1, // client -> node: session key, payment address, client nonce
    VPNCTRL_CHALLENGE = 2, // node -> client: server nonce, price, node address, time
    VPNCTRL_AUTH      = 3, // client -> node: signed challenge + session key
    VPNCTRL_RESULT    = 4  // node -> client: activation result
};

// CVpnResult::nStatus values
enum VpnResultStatus
{
    VPN_STATUS_FAIL   = 0, // rejected, see strReason
    VPN_STATUS_PAID   = 1, // a payment was consumed, session activated/extended
    VPN_STATUS_ACTIVE = 2  // existing session still valid, no new payment consumed
};

class CVpnHello
{
public:
    uint8_t nVersion;
    std::vector<unsigned char> vchSessionKey; // ed25519 public key
    std::string strPaymentAddress;            // 42 address that pays
    uint256 nonceClient;

    CVpnHello() : nVersion(VPN_PROTO_VERSION) { nonceClient = 0; }
    IMPLEMENT_SERIALIZE(
        READWRITE(nVersion);
        READWRITE(vchSessionKey);
        READWRITE(strPaymentAddress);
        READWRITE(nonceClient);
    )
};

class CVpnChallenge
{
public:
    uint8_t nVersion;
    uint256 nonceServer;
    int64_t nPricePerDay;   // koinu per day, as offered by the node
    std::string strNodeAddress; // node's own payment address
    int64_t nTime;          // node time, unix seconds

    CVpnChallenge() : nVersion(VPN_PROTO_VERSION), nPricePerDay(0), nTime(0) { nonceServer = 0; }
    IMPLEMENT_SERIALIZE(
        READWRITE(nVersion);
        READWRITE(nonceServer);
        READWRITE(nPricePerDay);
        READWRITE(strNodeAddress);
        READWRITE(nTime);
    )
};

class CVpnAuth
{
public:
    uint8_t nVersion;
    uint256 nonceServer;                      // echoed from CVpnChallenge
    std::string strPaymentAddress;            // must match CVpnHello
    std::vector<unsigned char> vchSessionKey; // must match CVpnHello
    std::vector<unsigned char> vchSig;        // compact sig by the payment key

    CVpnAuth() : nVersion(VPN_PROTO_VERSION) { nonceServer = 0; }
    IMPLEMENT_SERIALIZE(
        READWRITE(nVersion);
        READWRITE(nonceServer);
        READWRITE(strPaymentAddress);
        READWRITE(vchSessionKey);
        READWRITE(vchSig);
    )
};

class CVpnResult
{
public:
    uint8_t nVersion;
    uint8_t nStatus;        // VpnResultStatus
    int64_t nPaidUntil;     // unix seconds, 0 on failure
    int64_t nDays;          // paid days granted by this response
    CVpnOutPoint payment;   // consumed outpoint, null if none
    std::string strReason;  // human-readable, on failure

    CVpnResult() : nVersion(VPN_PROTO_VERSION), nStatus(VPN_STATUS_FAIL),
                   nPaidUntil(0), nDays(0) {}
    IMPLEMENT_SERIALIZE(
        READWRITE(nVersion);
        READWRITE(nStatus);
        READWRITE(nPaidUntil);
        READWRITE(nDays);
        READWRITE(payment);
        READWRITE(strReason);
    )
};

// ---- announcements ----

// payload bytes that are signed: full serialization with vchSig cleared
std::vector<unsigned char> SerializeAnnouncePayload(const CVpnAnnounce& ann);
// Hash(VPN_ANNOUNCE_MAGIC || payload), same construction as signmessage
uint256 AnnounceSigHash(const std::vector<unsigned char>& vchPayload);
// signs ann in place (fills vchSig)
bool SignAnnounce(CKey& key, CVpnAnnounce& ann);
// recovers the signer key id from ann.vchSig; the caller checks that
// CBitcoinAddress(keyIDOut) equals ann.strAddress
bool VerifyAnnounceSignature(const CVpnAnnounce& ann, CKeyID& keyIDOut);
// syntactic + range + freshness checks, no crypto
bool ValidateAnnounce(const CVpnAnnounce& ann, int64_t nNow);
// text form: VPN_ANNOUNCE_PREFIX + base64(serialized CVpnAnnounce)
std::string AnnounceToString(const CVpnAnnounce& ann);
bool AnnounceFromString(const std::string& str, CVpnAnnounce& ann);

// ---- challenge-response ----

// Hash(VPN_CHALLENGE_MAGIC || nonceServer || paymentAddress || sessionKey)
uint256 ChallengeSigHash(const uint256& nonceServer,
                         const std::string& strPaymentAddress,
                         const std::vector<unsigned char>& vchSessionKey);
bool SignChallenge(CKey& key, const uint256& nonceServer,
                   const std::string& strPaymentAddress,
                   const std::vector<unsigned char>& vchSessionKey,
                   std::vector<unsigned char>& vchSigOut);
bool VerifyChallengeSignature(const uint256& nonceServer,
                              const std::string& strPaymentAddress,
                              const std::vector<unsigned char>& vchSessionKey,
                              const std::vector<unsigned char>& vchSig,
                              CKeyID& keyIDOut);

// ---- shared helpers ----

bool IsValidSessionKey(const std::vector<unsigned char>& vchKey);
bool IsPlausibleAddress(const std::string& strAddress);
std::string VpnB64Encode(const unsigned char* p, size_t len);
std::string VpnB64Encode(const std::vector<unsigned char>& vch);
bool VpnB64Decode(const std::string& str, std::vector<unsigned char>& vchOut);

// control-channel frame: [uint32 size][uint8 type][serialized message],
// where size counts the type byte + payload
template<typename T>
bool EncodeVpnCtrlMessage(uint8_t nType, const T& msg, std::vector<unsigned char>& vchOut)
{
    CDataStream ssPayload(SER_NETWORK, PROTOCOL_VERSION);
    ssPayload << msg;
    if (ssPayload.size() > VPN_CTRL_MAX_SIZE)
        return false;
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << (uint32_t)(1 + ssPayload.size());
    ss << nType;
    ss += ssPayload;
    vchOut.assign(ss.begin(), ss.end());
    return true;
}

template<typename T>
bool DecodeVpnCtrlMessage(const unsigned char* p, size_t nLen, uint8_t& nTypeOut, T& msgOut)
{
    try
    {
        if (nLen < 5 || nLen > 4 + VPN_CTRL_MAX_SIZE)
            return false;
        CDataStream ss(reinterpret_cast<const char*>(p), reinterpret_cast<const char*>(p + nLen), SER_NETWORK, PROTOCOL_VERSION);
        uint32_t nSize;
        ss >> nSize;
        if (nSize != nLen - 4)
            return false;
        ss >> nTypeOut;
        ss >> msgOut;
        return true;
    }
    catch (...)
    {
        return false;
    }
}

#endif
