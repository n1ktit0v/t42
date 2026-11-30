// Copyright (c) 2025 The 42-coin developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "vpnwallet.h"

#include "vpnssh.h"

#include "wallet.h"
#include "base58.h"
#include "script.h"
#include "sync.h"

#include <libssh/libssh.h>

bool CVpnWalletAddressCodec::DecodeAddress(const std::string& strAddress, CKeyID& keyIDOut)
{
    CBitcoinAddress addr(strAddress);
    if (!addr.IsValid())
        return false;
    return addr.GetKeyID(keyIDOut);
}

std::string CVpnWalletAddressCodec::EncodeAddress(const CKeyID& keyID)
{
    CBitcoinAddress addr;
    addr.Set(keyID);
    return addr.ToString();
}

bool CVpnWalletSigner::SignHash(const uint256& hash, std::vector<unsigned char>& vchSigOut)
{
    CBitcoinAddress addr(strPaymentAddress);
    CKeyID keyID;
    if (!addr.IsValid() || !addr.GetKeyID(keyID))
        return false;
    CKey key;
    if (!pwallet->GetKey(keyID, key))
        return false; // unknown or locked
    return key.SignCompact(hash, vchSigOut) && vchSigOut.size() == VPN_COMPACT_SIG_LEN;
}

bool CVpnWalletPaymentSource::FindUnspentPayment(const CKeyID& payerKeyID, int64_t nMinAmount,
                                                 int nMinConf, CVpnOutPoint& outPoint, int64_t& nAmountOut)
{
    LOCK(pwallet->cs_wallet);
    CBitcoinAddress nodeAddr;
    nodeAddr.Set(nodeKeyID);
    CBitcoinAddress payerAddr;
    payerAddr.Set(payerKeyID);

    int64_t nBest = 0;
    CVpnOutPoint bestOp;
    for (std::map<uint256, CWalletTx>::const_iterator it = pwallet->mapWallet.begin(); it != pwallet->mapWallet.end(); ++it)
    {
        const CWalletTx& wtx = it->second;
        if (wtx.IsCoinBase() || wtx.IsCoinStake() || !wtx.IsFinal())
            continue;
        if (wtx.GetDepthInMainChain() < nMinConf)
            continue;
        // the payment must be funded from an output of the payer address
        bool fFromPayer = false;
        for (std::vector<CTxIn>::const_iterator itIn = wtx.vin.begin(); itIn != wtx.vin.end(); ++itIn)
        {
            std::map<uint256, CWalletTx>::const_iterator itPrev = pwallet->mapWallet.find(itIn->prevout.hash);
            if (itPrev == pwallet->mapWallet.end())
                continue;
            const CWalletTx& wtxPrev = itPrev->second;
            if (itIn->prevout.n >= wtxPrev.vout.size())
                continue;
            CBitcoinAddress addrPrev;
            if (ExtractAddress(*pwallet, wtxPrev.vout[itIn->prevout.n].scriptPubKey, addrPrev) && addrPrev == payerAddr)
            {
                fFromPayer = true;
                break;
            }
        }
        if (!fFromPayer)
            continue;
        for (unsigned int i = 0; i < wtx.vout.size(); i++)
        {
            if (wtx.IsSpent(i))
                continue;
            CBitcoinAddress addrOut;
            if (!ExtractAddress(*pwallet, wtx.vout[i].scriptPubKey, addrOut) || !(addrOut == nodeAddr))
                continue;
            CVpnOutPoint cand(wtx.GetHash(), i);
            if (registry && registry->IsConsumed(cand))
                continue;
            if (wtx.vout[i].nValue >= nMinAmount && wtx.vout[i].nValue > nBest)
            {
                nBest = wtx.vout[i].nValue;
                bestOp = cand;
            }
        }
    }
    if (nBest <= 0)
        return false;
    outPoint = bestOp;
    nAmountOut = nBest;
    return true;
}

void CVpnWalletPaymentSource::MarkPaymentConsumed(const CVpnOutPoint& outPoint)
{
    if (registry)
        registry->MarkConsumed(outPoint);
}

bool VpnGetOrCreateSessionKey(CWallet* pwallet, const std::string& strNode,
                              std::vector<unsigned char>& vchPubKeyRaw,
                              std::string& strPrivKeyB64Out)
{
    std::string strPrivB64;
    if (!pwallet->GetVpnKey(strNode, strPrivB64))
    {
        ssh_key key = ssh_pki_generate(SSH_KEYTYPE_ED25519, 0);
        if (key == NULL)
            return false;
        char* privB64 = NULL;
        char* pubB64 = NULL;
        bool fOk = ssh_pki_export_privkey_base64(key, NULL, NULL, NULL, &privB64) == SSH_OK && privB64 != NULL &&
                   ssh_pki_export_pubkey_base64(key, NULL, &pubB64) == SSH_OK && pubB64 != NULL;
        if (fOk)
        {
            strPrivB64 = privB64;
            fOk = VpnEd25519BlobB64ToRaw(pubB64, vchPubKeyRaw) && IsValidSessionKey(vchPubKeyRaw);
            if (fOk)
                fOk = pwallet->SetVpnKey(strNode, strPrivB64);
        }
        if (privB64 != NULL)
            ssh_string_free_char(privB64);
        if (pubB64 != NULL)
            ssh_string_free_char(pubB64);
        ssh_key_free(key);
        if (!fOk)
            return false;
    }
    else
    {
        // derive the raw pubkey from the stored private key
        ssh_key key = NULL;
        if (ssh_pki_import_privkey_base64(strPrivB64.c_str(), NULL, NULL, NULL, &key) != SSH_OK || key == NULL)
            return false;
        char* pubB64 = NULL;
        bool fOk = ssh_pki_export_pubkey_base64(key, NULL, &pubB64) == SSH_OK && pubB64 != NULL &&
                   VpnEd25519BlobB64ToRaw(pubB64, vchPubKeyRaw) && IsValidSessionKey(vchPubKeyRaw);
        if (pubB64 != NULL)
            ssh_string_free_char(pubB64);
        ssh_key_free(key);
        if (!fOk)
            return false;
    }
    strPrivKeyB64Out = strPrivB64;
    return true;
}
