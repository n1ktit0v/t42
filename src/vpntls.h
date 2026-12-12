// Copyright (c) 2025 The 42-coin developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef H_BITCOIN_VPNTLS
#define H_BITCOIN_VPNTLS

#include "vpnnet.h"

#include <atomic>
#include <string>
#include <thread>

#include <openssl/ssl.h>

/**
 * TLS camouflage layer (GFW): the whole VPN transport runs inside TLS, so
 * on the wire it looks like ordinary HTTPS. The node uses a self-signed cert
 * whose SHA-256 fingerprint (base64 of the DER cert) is published inside the
 * SIGNED node announce; the client pins that fingerprint - no CA involved,
 * MITM is prevented by the node's 42 address signature.
 *
 * The node exposes a single TLS port and routes by SNI: a server name
 * containing "ctl" goes to the control-channel target port, anything else to
 * the SSH target port. The client side runs a local loopback relay so that
 * libssh can keep using a plain local socket while the traffic to the node
 * is TLS.
 */

// make sure a self-signed cert+key pair exists at the given paths; fills
// strCertFpOut with base64(SHA256(cert DER)). Returns false on error.
bool VpnTlsEnsureCert(const std::string& strCertFile, const std::string& strKeyFile,
                      std::string& strCertFpOut);
// base64(SHA256(DER)) of the cert in strCertFile, empty on error
std::string VpnTlsCertFingerprintB64(const std::string& strCertFile);

// client: TCP connect to host:port, TLS handshake with SNI strServerName,
// then verify the peer cert fingerprint against strExpectedCertFp
// (base64(SHA256(DER)); empty skips the check). Returns NULL on failure.
// The returned SSL* owns the socket fd (set via SSL_set_fd).
SSL* VpnTlsClientConnect(const std::string& strHost, uint16_t nPort,
                         const std::string& strServerName,
                         const std::string& strExpectedCertFp);

int  VpnTlsRead(SSL* ssl, void* buf, int len);
int  VpnTlsWrite(SSL* ssl, const void* buf, int len);
void VpnTlsClose(SSL* ssl); // SSL_shutdown + SSL_free + close(fd)

// bidirectional pipe SSL <-> plain SOCKET, until either side closes
void VpnPipeSslSocket(SSL* ssl, SOCKET s, const std::atomic<bool>& fStop);

// node side: listen on 0.0.0.0:nPort, TLS-accept, route by SNI to
// 127.0.0.1:nSshTargetPort / 127.0.0.1:nCtrlTargetPort
class CVpnTlsAcceptor
{
public:
    CVpnTlsAcceptor() : listenSock(INVALID_SOCKET), fStop(false), ctx(NULL),
                        nSshTarget(0), nCtrlTarget(0) {}
    ~CVpnTlsAcceptor() { Stop(); }
    bool Start(uint16_t nPort, const std::string& strCertFile, const std::string& strKeyFile,
               uint16_t nSshTargetPort, uint16_t nCtrlTargetPort);
    void Stop();
    bool IsRunning() const { return listenSock != INVALID_SOCKET; }
private:
    static void ThreadProc(CVpnTlsAcceptor* self);
    void HandleConn(SOCKET s);
    SOCKET listenSock;
    std::atomic<bool> fStop;
    std::thread worker;
    SSL_CTX* ctx;
    uint16_t nSshTarget, nCtrlTarget;
};

// client side: loopback relay 127.0.0.1:ephemeral -> TLS -> node; each local
// connection gets its own TLS connection, then the two are piped
class CVpnTlsLocalRelay
{
public:
    CVpnTlsLocalRelay() : listenSock(INVALID_SOCKET), fStop(false), localPort(0), tlsPort(0) {}
    ~CVpnTlsLocalRelay() { Stop(); }
    bool Start(const std::string& strHost, uint16_t nTlsPort,
               const std::string& strServerName, const std::string& strCertFp);
    void Stop();
    uint16_t LocalPort() const { return localPort; }
private:
    static void ThreadProc(CVpnTlsLocalRelay* self);
    void HandleLocal(SOCKET s);
    SOCKET listenSock;
    std::atomic<bool> fStop;
    std::thread worker;
    uint16_t localPort;
    uint16_t tlsPort;
    std::string host, serverName, certFp;
};

#endif
