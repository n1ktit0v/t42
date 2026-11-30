// Copyright (c) 2025 The 42-coin developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef H_BITCOIN_VPNNET
#define H_BITCOIN_VPNNET

#include <cstring>
#include <string>
#include <vector>

#include "compat.h"

#ifndef WIN32
#include <unistd.h>
#include <sys/select.h>
#endif

/** Minimal cross-platform socket helpers for the VPN control/transport
 * channels, kept free of net.h/util.h so the VPN modules stay light. */

inline void VpnCloseSocket(SOCKET& s)
{
#ifdef WIN32
    if (s != INVALID_SOCKET)
        closesocket(s);
#else
    if (s != INVALID_SOCKET)
        close(s);
#endif
    s = INVALID_SOCKET;
}

inline bool VpnSendAll(SOCKET s, const unsigned char* p, size_t n)
{
    while (n > 0)
    {
        int ret = send(s, (const char*)p, (int)n, MSG_NOSIGNAL);
        if (ret <= 0)
            return false;
        p += ret;
        n -= ret;
    }
    return true;
}

inline bool VpnRecvAll(SOCKET s, unsigned char* p, size_t n)
{
    while (n > 0)
    {
        int ret = recv(s, (char*)p, (int)n, 0);
        if (ret <= 0)
            return false;
        p += ret;
        n -= ret;
    }
    return true;
}

// listen on addr:port (addr may be "0.0.0.0"); returns INVALID_SOCKET on error
inline SOCKET VpnListenOn(const char* pszAddr, uint16_t nPort)
{
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET)
        return INVALID_SOCKET;
    int one = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, (const char*)&one, sizeof(one));
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(nPort);
    sa.sin_addr.s_addr = inet_addr(pszAddr);
    if (bind(s, (struct sockaddr*)&sa, sizeof(sa)) == SOCKET_ERROR ||
        listen(s, 16) == SOCKET_ERROR)
    {
        VpnCloseSocket(s);
        return INVALID_SOCKET;
    }
    return s;
}

inline SOCKET VpnConnectTo(const char* pszAddr, uint16_t nPort)
{
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET)
        return INVALID_SOCKET;
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(nPort);
    sa.sin_addr.s_addr = inet_addr(pszAddr);
    if (connect(s, (struct sockaddr*)&sa, sizeof(sa)) == SOCKET_ERROR)
    {
        VpnCloseSocket(s);
        return INVALID_SOCKET;
    }
    return s;
}

// wait until s is readable, at most nTimeoutMs; 1 = readable, 0 = timeout, -1 = error
inline int VpnWaitReadable(SOCKET s, int nTimeoutMs)
{
    fd_set fds;
    FD_ZERO(&fds);
    FD_SET(s, &fds);
    struct timeval tv;
    tv.tv_sec = nTimeoutMs / 1000;
    tv.tv_usec = (nTimeoutMs % 1000) * 1000;
    int ret = select((int)s + 1, &fds, NULL, NULL, &tv);
    return ret;
}

#endif
