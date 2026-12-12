// Copyright (c) 2025 The 42-coin developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "vpnproto.h"

#include "hash.h"

#include <cctype>
#include <cstring>

const uint8_t VPN_PROTO_VERSION = 1;

const std::string VPN_ANNOUNCE_MAGIC  = "42 VPN Node Announce:\n";
const std::string VPN_CHALLENGE_MAGIC = "42 VPN Auth Challenge:\n";

const std::string VPN_ANNOUNCE_PREFIX = "vpn42a1.";

// minimal local base64 (standard alphabet, with padding) so that this module
// does not depend on util.h
static const char* pszB64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static std::string B64Encode(const unsigned char* p, size_t len) // NOLINT
{
    std::string out;
    out.reserve(((len + 2) / 3) * 4);
    for (size_t i = 0; i < len; i += 3)
    {
        unsigned int v = (unsigned int)p[i] << 16;
        if (i + 1 < len) v |= (unsigned int)p[i + 1] << 8;
        if (i + 2 < len) v |= (unsigned int)p[i + 2];
        out += pszB64[(v >> 18) & 63];
        out += pszB64[(v >> 12) & 63];
        out += (i + 1 < len) ? pszB64[(v >> 6) & 63] : '=';
        out += (i + 2 < len) ? pszB64[v & 63] : '=';
    }
    return out;
}

static bool B64Decode(const std::string& str, std::vector<unsigned char>& vchOut) // NOLINT
{
    static signed char decode[256];
    static bool fInit = false;
    if (!fInit)
    {
        for (int i = 0; i < 256; i++)
            decode[i] = -1;
        for (int i = 0; i < 64; i++)
            decode[(unsigned char)pszB64[i]] = (signed char)i;
        fInit = true;
    }
    if (str.size() % 4 != 0)
        return false;
    vchOut.clear();
    vchOut.reserve((str.size() / 4) * 3);
    for (size_t i = 0; i < str.size(); i += 4)
    {
        unsigned int v = 0;
        int nPad = 0;
        for (int j = 0; j < 4; j++)
        {
            char c = str[i + j];
            if (c == '=')
            {
                if (i + 4 != str.size() || j < 2)
                    return false;
                nPad++;
                v <<= 6;
            }
            else
            {
                if (nPad)
                    return false;
                signed char d = decode[(unsigned char)c];
                if (d < 0)
                    return false;
                v = (v << 6) | (unsigned int)d;
            }
        }
        if (nPad > 2)
            return false;
        vchOut.push_back((unsigned char)((v >> 16) & 0xFF));
        if (nPad < 2)
            vchOut.push_back((unsigned char)((v >> 8) & 0xFF));
        if (nPad < 1)
            vchOut.push_back((unsigned char)(v & 0xFF));
    }
    return true;
}

std::string VpnB64Encode(const unsigned char* p, size_t len)
{
    return B64Encode(p, len);
}

std::string VpnB64Encode(const std::vector<unsigned char>& vch)
{
    return B64Encode(vch.empty() ? NULL : &vch[0], vch.size());
}

bool VpnB64Decode(const std::string& str, std::vector<unsigned char>& vchOut)
{
    return B64Decode(str, vchOut);
}

bool IsValidSessionKey(const std::vector<unsigned char>& vchKey)
{
    return vchKey.size() == VPN_SESSION_KEY_LEN;
}

bool IsPlausibleAddress(const std::string& strAddress)
{
    static const char* pszB58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    if (strAddress.size() < 20 || strAddress.size() > VPN_MAX_ADDRESS_LEN)
        return false;
    for (size_t i = 0; i < strAddress.size(); i++)
        if (!strchr(pszB58, strAddress[i]))
            return false;
    return true;
}

// ---- announcements ----

std::vector<unsigned char> SerializeAnnouncePayload(const CVpnAnnounce& ann)
{
    CVpnAnnounce tmp = ann;
    tmp.vchSig.clear();
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << tmp;
    return std::vector<unsigned char>(ss.begin(), ss.end());
}

uint256 AnnounceSigHash(const std::vector<unsigned char>& vchPayload)
{
    CDataStream ss(SER_GETHASH, PROTOCOL_VERSION);
    ss << VPN_ANNOUNCE_MAGIC;
    ss << std::string(vchPayload.begin(), vchPayload.end());
    return Hash(ss.begin(), ss.end());
}

bool SignAnnounce(CKey& key, CVpnAnnounce& ann)
{
    std::vector<unsigned char> vchPayload = SerializeAnnouncePayload(ann);
    ann.vchSig.clear();
    if (!key.SignCompact(AnnounceSigHash(vchPayload), ann.vchSig))
        return false;
    return ann.vchSig.size() == VPN_COMPACT_SIG_LEN;
}

bool VerifyAnnounceSignature(const CVpnAnnounce& ann, CKeyID& keyIDOut)
{
    if (ann.vchSig.size() != VPN_COMPACT_SIG_LEN)
        return false;
    std::vector<unsigned char> vchPayload = SerializeAnnouncePayload(ann);
    CPubKey pubkey;
    if (!pubkey.SetCompactSignature(AnnounceSigHash(vchPayload), ann.vchSig))
        return false;
    keyIDOut = pubkey.GetID();
    return true;
}

bool ValidateAnnounce(const CVpnAnnounce& ann, int64_t nNow)
{
    if (ann.nVersion != VPN_PROTO_VERSION)
        return false;
    if (!IsPlausibleAddress(ann.strAddress))
        return false;
    if (ann.strHost.empty() || ann.strHost.size() > VPN_MAX_HOST_LEN)
        return false;
    for (size_t i = 0; i < ann.strHost.size(); i++)
    {
        unsigned char c = (unsigned char)ann.strHost[i];
        if (isspace(c) || c == '|' || c == '\r' || c == '\n')
            return false;
    }
    if (ann.nPort == 0)
        return false;
    if (ann.nPricePerDay < VPN_MIN_PRICE || ann.nPricePerDay > VPN_MAX_PRICE)
        return false;
    if (ann.strLocation.size() > VPN_MAX_LOCATION_LEN)
        return false;
    for (size_t i = 0; i < ann.strLocation.size(); i++)
        if (!isprint((unsigned char)ann.strLocation[i]))
            return false;
    if (ann.nTTL < VPN_MIN_TTL || ann.nTTL > VPN_MAX_TTL)
        return false;
    if (ann.nTime < nNow - VPN_MAX_CLOCK_SKEW || ann.nTime > nNow + VPN_MAX_CLOCK_SKEW)
        return false;
    if (ann.vchSig.size() != VPN_COMPACT_SIG_LEN)
        return false;
    return true;
}

std::string AnnounceToString(const CVpnAnnounce& ann)
{
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << ann;
    std::vector<unsigned char> vch(ss.begin(), ss.end());
    return VPN_ANNOUNCE_PREFIX + B64Encode(vch.empty() ? NULL : &vch[0], vch.size());
}

bool AnnounceFromString(const std::string& str, CVpnAnnounce& ann)
{
    if (str.compare(0, VPN_ANNOUNCE_PREFIX.size(), VPN_ANNOUNCE_PREFIX) != 0)
        return false;
    std::vector<unsigned char> vch;
    if (!B64Decode(str.substr(VPN_ANNOUNCE_PREFIX.size()), vch))
        return false;
    if (vch.empty() || vch.size() > 1024)
        return false;
    try
    {
        CDataStream ss(vch, SER_NETWORK, PROTOCOL_VERSION);
        ss >> ann;
    }
    catch (...)
    {
        return false;
    }
    return ann.nVersion == VPN_PROTO_VERSION;
}

// ---- challenge-response ----

uint256 ChallengeSigHash(const uint256& nonceServer,
                         const std::string& strPaymentAddress,
                         const std::vector<unsigned char>& vchSessionKey)
{
    CDataStream ss(SER_GETHASH, PROTOCOL_VERSION);
    ss << VPN_CHALLENGE_MAGIC;
    ss << nonceServer;
    ss << strPaymentAddress;
    ss << vchSessionKey;
    return Hash(ss.begin(), ss.end());
}

bool SignChallenge(CKey& key, const uint256& nonceServer,
                   const std::string& strPaymentAddress,
                   const std::vector<unsigned char>& vchSessionKey,
                   std::vector<unsigned char>& vchSigOut)
{
    vchSigOut.clear();
    if (!key.SignCompact(ChallengeSigHash(nonceServer, strPaymentAddress, vchSessionKey), vchSigOut))
        return false;
    return vchSigOut.size() == VPN_COMPACT_SIG_LEN;
}

bool VerifyChallengeSignature(const uint256& nonceServer,
                              const std::string& strPaymentAddress,
                              const std::vector<unsigned char>& vchSessionKey,
                              const std::vector<unsigned char>& vchSig,
                              CKeyID& keyIDOut)
{
    if (vchSig.size() != VPN_COMPACT_SIG_LEN)
        return false;
    CPubKey pubkey;
    if (!pubkey.SetCompactSignature(ChallengeSigHash(nonceServer, strPaymentAddress, vchSessionKey), vchSig))
        return false;
    keyIDOut = pubkey.GetID();
    return true;
}
