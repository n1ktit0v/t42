// Copyright (c) 2025 The 42-coin developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef H_BITCOIN_VPNWALLET
#define H_BITCOIN_VPNWALLET

#include <string>
#include <vector>

#include "vpnproto.h"
#include "vpnnode.h"
#include "vpnclient.h"

class CWallet;

/**
 * Wallet glue for the VPN marketplace: implements the protocol interfaces
 * on top of CWallet (base58check addresses, signing, payment scan) and
 * manages the per-node ed25519 session keys stored in wallet.dat.
 */

class CVpnWalletAddressCodec : public CVpnAddressCodec
{
public:
    bool DecodeAddress(const std::string& strAddress, CKeyID& keyIDOut) override;
    std::string EncodeAddress(const CKeyID& keyID) override;
};

class CVpnWalletSigner : public CVpnSigner
{
public:
    CVpnWalletSigner(CWallet* pwallet, const std::string& strPaymentAddress)
        : pwallet(pwallet), strPaymentAddress(strPaymentAddress) {}
    bool SignHash(const uint256& hash, std::vector<unsigned char>& vchSigOut) override;
private:
    CWallet* pwallet;
    std::string strPaymentAddress;
};

class CVpnWalletPaymentSource : public CVpnPaymentSource
{
public:
    CVpnWalletPaymentSource(CWallet* pwallet, const CKeyID& nodeKeyIDIn, CVpnSessionRegistry* registry)
        : pwallet(pwallet), nodeKeyID(nodeKeyIDIn), registry(registry) {}
    void SetRegistry(CVpnSessionRegistry* r) { registry = r; }
    bool FindUnspentPayment(const CKeyID& payerKeyID, int64_t nMinAmount,
                            int nMinConf, CVpnOutPoint& outPoint, int64_t& nAmountOut) override;
    void MarkPaymentConsumed(const CVpnOutPoint& outPoint) override;
private:
    CWallet* pwallet;
    CKeyID nodeKeyID;
    CVpnSessionRegistry* registry;
};

// per-node ed25519 session key: vchPubKeyRaw is the 32-byte raw pubkey used
// on the wire (HELLO/AUTH); the OpenSSH private key (base64) is stored in
// wallet.dat under strNode, one key per node
bool VpnGetOrCreateSessionKey(CWallet* pwallet, const std::string& strNode,
                              std::vector<unsigned char>& vchPubKeyRaw,
                              std::string& strPrivKeyB64Out);

#endif
