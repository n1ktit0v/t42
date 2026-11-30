// Copyright (c) 2025 The 42-coin developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef H_BITCOIN_VPNSSH
#define H_BITCOIN_VPNSSH

#include <atomic>
#include <functional>
#include <string>
#include <thread>

#include <libssh/libssh.h>
#include <libssh/server.h>

#include "vpnnet.h"

// libssh >= 0.11 changed a few signatures (ssh_pki_generate, pubkey base64
// export, auth message accessor); wrap them so both API generations compile.
// LIBSSH_VERSION_INT lives in <libssh/version.h>, which libssh.h does not
// always include - pull it in when present
#if defined(__has_include)
#if __has_include(<libssh/version.h>)
#include <libssh/version.h>
#endif
#endif
#ifndef LIBSSH_VERSION_INT
#define LIBSSH_VERSION_INT 0
#endif

inline ssh_key VpnPkiGenerateEd25519()
{
#if LIBSSH_VERSION_INT >= 0x000B00
    ssh_key key = NULL;
    if (ssh_pki_generate(SSH_KEYTYPE_ED25519, 0, &key) != SSH_OK)
        return NULL;
    return key;
#else
    return ssh_pki_generate(SSH_KEYTYPE_ED25519, 0);
#endif
}

inline int VpnPkiExportPubKeyBase64(const ssh_key key, char** b64Out)
{
#if LIBSSH_VERSION_INT >= 0x000B00
    return ssh_pki_export_pubkey_base64(key, b64Out);
#else
    return ssh_pki_export_pubkey_base64(key, NULL, b64Out);
#endif
}

inline ssh_key VpnMessageAuthPubKey(ssh_message msg)
{
#if LIBSSH_VERSION_INT >= 0x000B00
    return (ssh_key)ssh_message_auth_publickey(msg);
#else
    return ssh_message_auth_pubkey_key(msg);
#endif
}

/**
 * SSH transport for the VPN marketplace (libssh).
 *
 * CVpnSshServer - node side: an embedded SSH server (no system sshd, no
 * shell accounts). Only pubkey auth (key must be an active paid session)
 * and direct-tcpip forwarding channels are allowed; shell/exec/subsystem
 * requests are denied.
 *
 * CVpnSshTunnel - client side: connects to the node with an ed25519 key
 * and exposes a local SOCKS5 proxy on loopback; every SOCKS5 CONNECT is
 * mapped to a direct-tcpip channel, so only SSH is on the wire.
 */

class CVpnSshServer
{
public:
    // returns true if the base64 ed25519 pubkey has an active paid session
    typedef std::function<bool(const std::string& strPubKeyB64)> Authorizer;

    CVpnSshServer();
    ~CVpnSshServer();

    bool Start(const std::string& strBindAddr, uint16_t nPort,
               const std::string& strHostKeyFile, const Authorizer& auth);
    void Stop();
    bool IsRunning() const { return fStop_ == false && bind_ != NULL; }

private:
    void Run();
    void HandleSession(ssh_session session);

    ssh_bind bind_;
    std::thread thread_;
    std::atomic<bool> fStop_;
    Authorizer authorizer_;
};

class CVpnSshTunnel
{
public:
    CVpnSshTunnel();
    ~CVpnSshTunnel();

    // strPrivKeyB64: OpenSSH-format ed25519 private key (base64), as stored
    // per node in wallet.dat
    bool Connect(const std::string& strHost, uint16_t nPort, const std::string& strPrivKeyB64);
    bool StartSocks5(const std::string& strAddr, uint16_t nPort); // e.g. 127.0.0.1:1080
    void Stop();
    bool IsConnected() const { return session_ != NULL; }

private:
    void Socks5Loop();
    void HandleSocks5Conn(SOCKET s);

    ssh_session session_;
    std::thread socksThread_;
    std::atomic<bool> fStop_;
    SOCKET sSocksListen_;
};

// bidirectional pipe between an SSH channel and a plain socket
void VpnPipeChannelSocket(ssh_channel ch, SOCKET s, const std::atomic<bool>& fStop);

// ed25519 raw 32-byte pubkey <-> base64 of the SSH wire pubkey blob
// ("ssh-ed25519" string + 32-byte key, length-prefixed); the blob form is
// what libssh's ssh_pki_export_pubkey_base64 produces and what the node
// session registry is keyed by
std::string VpnEd25519RawToBlobB64(const std::vector<unsigned char>& vchRaw);
bool VpnEd25519BlobB64ToRaw(const std::string& strBlobB64, std::vector<unsigned char>& vchRawOut);

#endif
