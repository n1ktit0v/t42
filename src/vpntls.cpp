// Copyright (c) 2025 The 42-coin developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "vpntls.h"

#include "vpnproto.h" // VpnB64Encode

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/sha.h>
#include <openssl/x509.h>

#include <cstdio>
#include <cstring>

#if OPENSSL_VERSION_NUMBER >= 0x30000000L
#define VPN_SSL_GET_PEER_CERT(ssl) SSL_get1_peer_certificate(ssl)
#else
#define VPN_SSL_GET_PEER_CERT(ssl) SSL_get_peer_certificate(ssl)
#endif

static std::string VpnTlsFpOfX509(X509* x)
{
    if (x == NULL)
        return std::string();
    unsigned char* der = NULL;
    int len = i2d_X509(x, &der);
    if (len <= 0 || der == NULL)
        return std::string();
    unsigned char md[SHA256_DIGEST_LENGTH];
    SHA256(der, (size_t)len, md);
    OPENSSL_free(der);
    return VpnB64Encode(std::vector<unsigned char>(md, md + SHA256_DIGEST_LENGTH));
}

std::string VpnTlsCertFingerprintB64(const std::string& strCertFile)
{
    FILE* f = fopen(strCertFile.c_str(), "rb");
    if (!f)
        return std::string();
    X509* x = PEM_read_X509(f, NULL, NULL, NULL);
    fclose(f);
    if (x == NULL)
        return std::string();
    std::string fp = VpnTlsFpOfX509(x);
    X509_free(x);
    return fp;
}

bool VpnTlsEnsureCert(const std::string& strCertFile, const std::string& strKeyFile,
                      std::string& strCertFpOut)
{
    strCertFpOut = VpnTlsCertFingerprintB64(strCertFile);
    if (!strCertFpOut.empty())
        return true; // already have a cert

    // generate a fresh self-signed RSA-2048 cert, CN=vpn42-node, valid 10 years
    EVP_PKEY* pkey = EVP_PKEY_new();
    if (!pkey)
        return false;
    RSA* rsa = RSA_generate_key(2048, RSA_F4, NULL, NULL);
    if (!rsa || EVP_PKEY_assign_RSA(pkey, rsa) <= 0)
    {
        if (rsa) RSA_free(rsa);
        EVP_PKEY_free(pkey);
        return false;
    }
    X509* x = X509_new();
    if (!x)
    {
        EVP_PKEY_free(pkey);
        return false;
    }
    X509_set_version(x, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(x), 1);
    X509_gmtime_adj(X509_get_notBefore(x), 0);
    X509_gmtime_adj(X509_get_notAfter(x), 10L * 365 * 24 * 3600);
    X509_set_pubkey(x, pkey);
    X509_NAME* name = X509_get_subject_name(x);
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, (const unsigned char*)"vpn42-node", -1, -1, 0);
    X509_set_issuer_name(x, name);
    if (!X509_sign(x, pkey, EVP_sha256()))
    {
        X509_free(x);
        EVP_PKEY_free(pkey);
        return false;
    }
    FILE* f = fopen(strCertFile.c_str(), "wb");
    if (!f) { X509_free(x); EVP_PKEY_free(pkey); return false; }
    PEM_write_X509(f, x);
    fclose(f);
    f = fopen(strKeyFile.c_str(), "wb");
    if (!f) { X509_free(x); EVP_PKEY_free(pkey); return false; }
    PEM_write_PrivateKey(f, pkey, NULL, NULL, 0, NULL, NULL);
    fclose(f);
    strCertFpOut = VpnTlsFpOfX509(x);
    X509_free(x);
    EVP_PKEY_free(pkey);
    return !strCertFpOut.empty();
}

SSL* VpnTlsClientConnect(const std::string& strHost, uint16_t nPort,
                       const std::string& strServerName, const std::string& strExpectedCertFp)
{
    SOCKET s = VpnConnectTo(strHost.c_str(), nPort);
    if (s == INVALID_SOCKET)
        return NULL;
    SSL_CTX* ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx)
    {
        VpnCloseSocket(s);
        return NULL;
    }
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL); // we pin the cert fp below
    SSL* ssl = SSL_new(ctx);
    SSL_CTX_free(ctx);
    if (!ssl)
    {
        VpnCloseSocket(s);
        return NULL;
    }
    SSL_set_fd(ssl, (int)s);
    if (!strServerName.empty())
        SSL_set_tlsext_host_name(ssl, strServerName.c_str());
    if (SSL_connect(ssl) != 1)
    {
        VpnTlsClose(ssl);
        return NULL;
    }
    if (!strExpectedCertFp.empty())
    {
        X509* peer = VPN_SSL_GET_PEER_CERT(ssl);
        std::string fp = VpnTlsFpOfX509(peer);
        if (peer) X509_free(peer);
        if (fp != strExpectedCertFp)
        {
            VpnTlsClose(ssl);
            return NULL;
        }
    }
    return ssl;
}

int VpnTlsRead(SSL* ssl, void* buf, int len)
{
    return SSL_read(ssl, buf, len);
}

int VpnTlsWrite(SSL* ssl, const void* buf, int len)
{
    return SSL_write(ssl, buf, len);
}

void VpnTlsClose(SSL* ssl)
{
    if (!ssl)
        return;
    SSL_shutdown(ssl);
    int fd = SSL_get_fd(ssl);
    SSL_free(ssl);
    if (fd >= 0)
    {
        SOCKET s = (SOCKET)fd;
        VpnCloseSocket(s);
    }
}

void VpnPipeSslSocket(SSL* ssl, SOCKET s, const std::atomic<bool>& fStop)
{
    int sslFd = SSL_get_fd(ssl);
    while (!fStop)
    {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(s, &rfds);
        if (sslFd >= 0)
            FD_SET(sslFd, &rfds);
        int maxFd = (sslFd > (int)s) ? sslFd : (int)s;
        struct timeval tv;
        tv.tv_sec = 0;
        tv.tv_usec = 200000;
        int ret = select(maxFd + 1, &rfds, NULL, NULL, &tv);
        if (ret < 0)
            break;
        if (ret == 0)
            continue;
        unsigned char buf[16384];
        if (FD_ISSET(s, &rfds))
        {
            int n = recv(s, (char*)buf, sizeof(buf), 0);
            if (n <= 0)
                break;
            int off = 0;
            while (off < n)
            {
                int w = SSL_write(ssl, buf + off, n - off);
                if (w <= 0)
                    return;
                off += w;
            }
        }
        if (sslFd >= 0 && FD_ISSET(sslFd, &rfds) || SSL_pending(ssl) > 0)
        {
            int n = SSL_read(ssl, buf, sizeof(buf));
            if (n <= 0)
                break;
            if (!VpnSendAll(s, buf, (size_t)n))
                break;
        }
    }
}

// ---------------- acceptor (node side) ----------------

bool CVpnTlsAcceptor::Start(uint16_t nPort, const std::string& strCertFile, const std::string& strKeyFile,
                            uint16_t nSshTargetPort, uint16_t nCtrlTargetPort)
{
    if (listenSock != INVALID_SOCKET)
        return false;
    ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx)
        return false;
    if (SSL_CTX_use_certificate_chain_file(ctx, strCertFile.c_str()) != 1 ||
        SSL_CTX_use_PrivateKey_file(ctx, strKeyFile.c_str(), SSL_FILETYPE_PEM) != 1)
    {
        SSL_CTX_free(ctx);
        ctx = NULL;
        return false;
    }
    nSshTarget = nSshTargetPort;
    nCtrlTarget = nCtrlTargetPort;
    listenSock = VpnListenOn("0.0.0.0", nPort);
    if (listenSock == INVALID_SOCKET)
    {
        SSL_CTX_free(ctx);
        ctx = NULL;
        return false;
    }
    fStop = false;
    worker = std::thread(ThreadProc, this);
    return true;
}

void CVpnTlsAcceptor::Stop()
{
    fStop = true;
    if (listenSock != INVALID_SOCKET)
    {
        VpnCloseSocket(listenSock);
    }
    if (worker.joinable())
        worker.join();
    if (ctx)
    {
        SSL_CTX_free(ctx);
        ctx = NULL;
    }
}

void CVpnTlsAcceptor::ThreadProc(CVpnTlsAcceptor* self)
{
    while (!self->fStop)
    {
        if (VpnWaitReadable(self->listenSock, 500) != 1)
            continue;
        SOCKET s = accept(self->listenSock, NULL, NULL);
        if (s == INVALID_SOCKET)
            continue;
        std::thread(&CVpnTlsAcceptor::HandleConn, self, s).detach();
    }
}

void CVpnTlsAcceptor::HandleConn(SOCKET s)
{
    SSL* ssl = SSL_new(ctx);
    if (!ssl)
    {
        VpnCloseSocket(s);
        return;
    }
    SSL_set_fd(ssl, (int)s);
    if (SSL_accept(ssl) != 1)
    {
        VpnTlsClose(ssl);
        return;
    }
    const char* sni = SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name);
    uint16_t target = (sni && strstr(sni, "ctl") != NULL) ? nCtrlTarget : nSshTarget;
    SOCKET inner = VpnConnectTo("127.0.0.1", target);
    if (inner == INVALID_SOCKET)
    {
        VpnTlsClose(ssl);
        return;
    }
    std::atomic<bool> stop(false);
    VpnPipeSslSocket(ssl, inner, stop);
    VpnCloseSocket(inner);
    VpnTlsClose(ssl);
}

// ---------------- local relay (client side, SSH inside TLS) ----------------

bool CVpnTlsLocalRelay::Start(const std::string& strHost, uint16_t nTlsPortIn,
                             const std::string& strServerName, const std::string& strCertFp)
{
    if (listenSock != INVALID_SOCKET)
        return false;
    host = strHost;
    tlsPort = nTlsPortIn;
    serverName = strServerName;
    certFp = strCertFp;
    listenSock = VpnListenOn("127.0.0.1", 0); // ephemeral
    if (listenSock == INVALID_SOCKET)
        return false;
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    socklen_t len = sizeof(sa);
    getsockname(listenSock, (struct sockaddr*)&sa, &len);
    localPort = ntohs(sa.sin_port);
    fStop = false;
    worker = std::thread(ThreadProc, this);
    return true;
}

void CVpnTlsLocalRelay::Stop()
{
    fStop = true;
    if (listenSock != INVALID_SOCKET)
        VpnCloseSocket(listenSock);
    if (worker.joinable())
        worker.join();
}

void CVpnTlsLocalRelay::ThreadProc(CVpnTlsLocalRelay* self)
{
    while (!self->fStop)
    {
        if (VpnWaitReadable(self->listenSock, 500) != 1)
            continue;
        SOCKET s = accept(self->listenSock, NULL, NULL);
        if (s == INVALID_SOCKET)
            continue;
        std::thread(&CVpnTlsLocalRelay::HandleLocal, self, s).detach();
    }
}

void CVpnTlsLocalRelay::HandleLocal(SOCKET s)
{
    SSL* ssl = VpnTlsClientConnect(host, tlsPort, serverName, certFp);
    if (!ssl)
    {
        VpnCloseSocket(s);
        return;
    }
    std::atomic<bool> stop(false);
    VpnPipeSslSocket(ssl, s, stop);
    VpnTlsClose(ssl);
    VpnCloseSocket(s);
}
