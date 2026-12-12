// Copyright (c) 2025 The 42-coin developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "vpnssh.h"

#include "vpnproto.h"

#include <cstdio>
#include <cstring>

static uint32_t VpnBe32(const unsigned char* p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

std::string VpnEd25519RawToBlobB64(const std::vector<unsigned char>& vchRaw)
{
    if (vchRaw.size() != VPN_SESSION_KEY_LEN)
        return std::string();
    const char* type = "ssh-ed25519";
    std::vector<unsigned char> blob;
    blob.reserve(8 + 11 + VPN_SESSION_KEY_LEN);
    blob.push_back(0); blob.push_back(0); blob.push_back(0); blob.push_back(11);
    blob.insert(blob.end(), type, type + 11);
    blob.push_back(0); blob.push_back(0); blob.push_back(0); blob.push_back((unsigned char)VPN_SESSION_KEY_LEN);
    blob.insert(blob.end(), vchRaw.begin(), vchRaw.end());
    return VpnB64Encode(blob);
}

bool VpnEd25519BlobB64ToRaw(const std::string& strBlobB64, std::vector<unsigned char>& vchRawOut)
{
    std::vector<unsigned char> blob;
    if (!VpnB64Decode(strBlobB64, blob) || blob.size() < 8)
        return false;
    uint32_t typeLen = VpnBe32(&blob[0]);
    if (typeLen != 11 || blob.size() < 4 + typeLen + 4)
        return false;
    if (memcmp(&blob[4], "ssh-ed25519", 11) != 0)
        return false;
    uint32_t keyLen = VpnBe32(&blob[4 + typeLen]);
    if (keyLen != VPN_SESSION_KEY_LEN || blob.size() != 8 + typeLen + keyLen)
        return false;
    vchRawOut.assign(blob.begin() + 8 + typeLen, blob.end());
    return true;
}

#ifndef WIN32
#include <netdb.h>
#endif

static SOCKET VpnConnectToHost(const char* pszHost, uint16_t nPort)
{
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;
    struct addrinfo* res = NULL;
    char pszPort[16];
    snprintf(pszPort, sizeof(pszPort), "%u", (unsigned)nPort);
    if (getaddrinfo(pszHost, pszPort, &hints, &res) != 0)
        return INVALID_SOCKET;
    SOCKET s = INVALID_SOCKET;
    for (struct addrinfo* ai = res; ai != NULL; ai = ai->ai_next)
    {
        s = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (s == INVALID_SOCKET)
            continue;
        if (connect(s, ai->ai_addr, (int)ai->ai_addrlen) == 0)
            break;
        VpnCloseSocket(s);
    }
    freeaddrinfo(res);
    return s;
}

void VpnPipeChannelSocket(ssh_channel ch, SOCKET s, const std::atomic<bool>& fStop)
{
    unsigned char buf[16384];
    while (!fStop)
    {
        int pr = ssh_channel_poll(ch, 0);
        if (pr == SSH_OK)
        {
            int n = ssh_channel_read_nonblocking(ch, buf, sizeof(buf), 0);
            if (n == SSH_ERROR)
                break;
            if (n > 0 && !VpnSendAll(s, buf, (size_t)n))
                break;
            if (n == 0 && ssh_channel_is_eof(ch))
                break;
        }
        else if (pr == SSH_ERROR || (pr == SSH_EOF && ssh_channel_is_eof(ch)))
        {
            break;
        }

        int sr = VpnWaitReadable(s, 100);
        if (sr < 0)
            break;
        if (sr == 1)
        {
            int n = recv(s, (char*)buf, sizeof(buf), 0);
            if (n <= 0)
                break;
            if (ssh_channel_write(ch, buf, (uint32_t)n) != SSH_OK)
                break;
        }
        if (ssh_channel_is_eof(ch) && ssh_channel_poll(ch, 0) != SSH_OK)
            break;
    }
    ssh_channel_close(ch);
    ssh_channel_free(ch);
    VpnCloseSocket(s);
}

// ---- server ----

CVpnSshServer::CVpnSshServer() : bind_(NULL), fStop_(true) {}

CVpnSshServer::~CVpnSshServer()
{
    Stop();
}

bool CVpnSshServer::Start(const std::string& strBindAddr, uint16_t nPort,
                          const std::string& strHostKeyFile, const Authorizer& auth)
{
    if (bind_ != NULL)
        return false;
    authorizer_ = auth;
    bind_ = ssh_bind_new();
    if (bind_ == NULL)
        return false;
    ssh_bind_options_set(bind_, SSH_BIND_OPTIONS_BINDADDR, strBindAddr.c_str());
    unsigned int port = nPort;
    ssh_bind_options_set(bind_, SSH_BIND_OPTIONS_BINDPORT, &port);
    // host key: reuse the file if present, otherwise generate an ed25519 one
    ssh_key hostkey = NULL;
    FILE* f = fopen(strHostKeyFile.c_str(), "rb");
    if (f != NULL)
    {
        fclose(f);
        ssh_bind_options_set(bind_, SSH_BIND_OPTIONS_HOSTKEY, strHostKeyFile.c_str());
    }
    else
    {
        hostkey = VpnPkiGenerateEd25519();
        if (hostkey == NULL ||
            ssh_pki_export_privkey_file(hostkey, NULL, NULL, NULL, strHostKeyFile.c_str()) != SSH_OK)
        {
            if (hostkey != NULL)
                ssh_key_free(hostkey);
            ssh_bind_free(bind_);
            bind_ = NULL;
            return false;
        }
        ssh_bind_options_set(bind_, SSH_BIND_OPTIONS_IMPORT_KEY, hostkey);
        ssh_key_free(hostkey);
    }
    if (ssh_bind_listen(bind_) != SSH_OK)
    {
        ssh_bind_free(bind_);
        bind_ = NULL;
        return false;
    }
    fStop_ = false;
    thread_ = std::thread(&CVpnSshServer::Run, this);
    return true;
}

void CVpnSshServer::Stop()
{
    fStop_ = true;
    if (bind_ != NULL)
    {
        ssh_bind_free(bind_); // closes the listening socket, unblocking accept
        bind_ = NULL;
    }
    if (thread_.joinable())
        thread_.join();
}

void CVpnSshServer::Run()
{
    while (!fStop_)
    {
        socket_t fd = ssh_bind_get_fd(bind_);
        fd_set fds;
        FD_ZERO(&fds);
        FD_SET(fd, &fds);
        struct timeval tv;
        tv.tv_sec = 0;
        tv.tv_usec = 200000;
        if (select((int)fd + 1, &fds, NULL, NULL, &tv) <= 0)
            continue;
        ssh_session session = ssh_new();
        if (session == NULL)
            continue;
        if (ssh_bind_accept(bind_, session) != SSH_OK)
        {
            ssh_free(session);
            continue;
        }
        int timeout = 30;
        ssh_options_set(session, SSH_OPTIONS_TIMEOUT, &timeout);
        std::thread(&CVpnSshServer::HandleSession, this, session).detach();
    }
}

void CVpnSshServer::HandleSession(ssh_session session)
{
    if (ssh_handle_key_exchange(session) != SSH_OK)
    {
        ssh_disconnect(session);
        ssh_free(session);
        return;
    }
    while (!fStop_)
    {
        ssh_message msg = ssh_message_get(session);
        if (msg == NULL)
            break;
        int type = ssh_message_type(msg);
        int sub = ssh_message_subtype(msg);
        if (type == SSH_REQUEST_AUTH)
        {
            if (sub == SSH_AUTH_METHOD_PUBLICKEY)
            {
                ssh_key key = VpnMessageAuthPubKey(msg);
                bool fOk = false;
                char* b64 = NULL;
                if (key != NULL && VpnPkiExportPubKeyBase64(key, &b64) == SSH_OK && b64 != NULL)
                {
                    fOk = authorizer_ ? authorizer_(b64) : false;
                    ssh_string_free_char(b64);
                }
                if (fOk)
                    ssh_message_auth_reply_success(msg, 0);
                else
                    ssh_message_reply_default(msg);
            }
            else
            {
                ssh_message_auth_set_methods(msg, SSH_AUTH_METHOD_PUBLICKEY);
                ssh_message_reply_default(msg);
            }
        }
        else if (type == SSH_REQUEST_CHANNEL_OPEN)
        {
            if (sub == SSH_CHANNEL_DIRECT_TCPIP)
            {
                // the only allowed channel: forward to the requested target
                const char* dest = ssh_message_channel_request_open_destination(msg);
                uint32_t dport = ssh_message_channel_request_open_destination_port(msg);
                ssh_channel ch = ssh_message_channel_request_open_reply_accept(msg);
                if (ch != NULL && dest != NULL)
                {
                    SOCKET ds = VpnConnectToHost(dest, (uint16_t)dport);
                    if (ds != INVALID_SOCKET)
                        std::thread(VpnPipeChannelSocket, ch, ds, std::ref(fStop_)).detach();
                    else
                    {
                        ssh_channel_close(ch);
                        ssh_channel_free(ch);
                    }
                }
                else if (ch != NULL)
                {
                    ssh_channel_close(ch);
                    ssh_channel_free(ch);
                }
            }
            else
            {
                // deny session/shell/exec/subsystem channels
                ssh_message_reply_default(msg);
            }
        }
        else
        {
            ssh_message_reply_default(msg);
        }
        ssh_message_free(msg);
    }
    ssh_disconnect(session);
    ssh_free(session);
}

// ---- client ----

CVpnSshTunnel::CVpnSshTunnel() : session_(NULL), fStop_(true), sSocksListen_(INVALID_SOCKET) {}

CVpnSshTunnel::~CVpnSshTunnel()
{
    Stop();
}

bool CVpnSshTunnel::Connect(const std::string& strHost, uint16_t nPort, const std::string& strPrivKeyB64)
{
    if (session_ != NULL)
        return false;
    ssh_init();
    session_ = ssh_new();
    if (session_ == NULL)
        return false;
    ssh_options_set(session_, SSH_OPTIONS_HOST, strHost.c_str());
    unsigned int port = nPort;
    ssh_options_set(session_, SSH_OPTIONS_PORT, &port);
    ssh_options_set(session_, SSH_OPTIONS_USER, "vpn");
    int no = 0;
    ssh_options_set(session_, SSH_OPTIONS_STRICTHOSTKEYCHECK, &no); // TODO: pin node host key
    int timeout = 30;
    ssh_options_set(session_, SSH_OPTIONS_TIMEOUT, &timeout);
    if (ssh_connect(session_) != SSH_OK)
    {
        ssh_free(session_);
        session_ = NULL;
        return false;
    }
    ssh_key privkey = NULL;
    if (ssh_pki_import_privkey_base64(strPrivKeyB64.c_str(), NULL, NULL, NULL, &privkey) != SSH_OK ||
        ssh_userauth_publickey(session_, NULL, privkey) != SSH_OK)
    {
        if (privkey != NULL)
            ssh_key_free(privkey);
        ssh_disconnect(session_);
        ssh_free(session_);
        session_ = NULL;
        return false;
    }
    ssh_key_free(privkey);
    return true;
}

bool CVpnSshTunnel::StartSocks5(const std::string& strAddr, uint16_t nPort)
{
    if (session_ == NULL || sSocksListen_ != INVALID_SOCKET)
        return false;
    sSocksListen_ = VpnListenOn(strAddr.c_str(), nPort);
    if (sSocksListen_ == INVALID_SOCKET)
        return false;
    fStop_ = false;
    socksThread_ = std::thread(&CVpnSshTunnel::Socks5Loop, this);
    return true;
}

bool CVpnSshTunnel::ConnectViaTls(const std::string& strHost, uint16_t nTlsPort, const std::string& strTlsCertFp,
                                 const std::string& strPrivKeyB64)
{
    // local loopback relay: libssh talks plain TCP to 127.0.0.1:relay,
    // the relay carries everything inside TLS to the node (SNI = host, so the
    // node routes it to the SSH target port)
    if (!tlsRelay_.Start(strHost, nTlsPort, strHost, strTlsCertFp))
        return false;
    if (!Connect("127.0.0.1", tlsRelay_.LocalPort(), strPrivKeyB64))
    {
        tlsRelay_.Stop();
        return false;
    }
    return true;
}

void CVpnSshTunnel::Stop()
{
    fStop_ = true;
    tlsRelay_.Stop();
    if (sSocksListen_ != INVALID_SOCKET)
        VpnCloseSocket(sSocksListen_);
    if (socksThread_.joinable())
        socksThread_.join();
    if (session_ != NULL)
    {
        ssh_disconnect(session_);
        ssh_free(session_);
        session_ = NULL;
    }
}

void CVpnSshTunnel::Socks5Loop()
{
    while (!fStop_)
    {
        if (VpnWaitReadable(sSocksListen_, 500) != 1)
            continue;
        SOCKET s = accept(sSocksListen_, NULL, NULL);
        if (s == INVALID_SOCKET)
            continue;
        std::thread(&CVpnSshTunnel::HandleSocks5Conn, this, s).detach();
    }
}

void CVpnSshTunnel::HandleSocks5Conn(SOCKET s)
{
    unsigned char buf[512];
    // greeting: VER NMETHODS METHODS...
    if (!VpnRecvAll(s, buf, 2) || buf[0] != 0x05)
        goto out;
    {
        int nmethods = buf[1];
        if (nmethods < 0 || !VpnRecvAll(s, buf + 2, (size_t)nmethods))
            goto out;
        unsigned char noauth[2] = {0x05, 0x00}; // no authentication
        if (!VpnSendAll(s, noauth, 2))
            goto out;
    }
    // request: VER CMD RSV ATYP DST.ADDR DST.PORT
    if (!VpnRecvAll(s, buf, 4) || buf[0] != 0x05 || buf[1] != 0x01) // CONNECT only
    {
        unsigned char fail[10] = {0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0};
        VpnSendAll(s, fail, sizeof(fail));
        goto out;
    }
    {
        char host[256];
        uint16_t port = 0;
        if (buf[3] == 0x01) // IPv4
        {
            if (!VpnRecvAll(s, buf + 4, 4 + 2))
                goto out;
            snprintf(host, sizeof(host), "%u.%u.%u.%u", buf[4], buf[5], buf[6], buf[7]);
            port = (uint16_t)((buf[8] << 8) | buf[9]);
        }
        else if (buf[3] == 0x03) // domain
        {
            unsigned char len = 0;
            if (!VpnRecvAll(s, &len, 1))
                goto out;
            if (len == 0 || len > 255 || !VpnRecvAll(s, buf + 4, (size_t)len + 2))
                goto out;
            memcpy(host, buf + 4, len);
            host[len] = 0;
            port = (uint16_t)((buf[4 + len] << 8) | buf[5 + len]);
        }
        else if (buf[3] == 0x04) // IPv6
        {
            if (!VpnRecvAll(s, buf + 4, 16 + 2))
                goto out;
            // let the node resolve the literal
            snprintf(host, sizeof(host), "%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x",
                     buf[4], buf[5], buf[6], buf[7], buf[8], buf[9], buf[10], buf[11],
                     buf[12], buf[13], buf[14], buf[15], buf[16], buf[17], buf[18], buf[19]);
            port = (uint16_t)((buf[20] << 8) | buf[21]);
        }
        else
        {
            unsigned char fail[10] = {0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0};
            VpnSendAll(s, fail, sizeof(fail));
            goto out;
        }

        ssh_channel ch = ssh_channel_new(session_);
        if (ch == NULL || ssh_channel_open_forward(ch, host, (int)port, "127.0.0.1", 0) != SSH_OK)
        {
            unsigned char fail[10] = {0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0};
            VpnSendAll(s, fail, sizeof(fail));
            if (ch != NULL)
                ssh_channel_free(ch);
            goto out;
        }
        unsigned char ok[10] = {0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0};
        if (!VpnSendAll(s, ok, sizeof(ok)))
        {
            ssh_channel_close(ch);
            ssh_channel_free(ch);
            goto out;
        }
        VpnPipeChannelSocket(ch, s, fStop_);
        return; // pipe closed the socket
    }
out:
    VpnCloseSocket(s);
}
