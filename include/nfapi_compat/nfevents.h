// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "nfapi_compat/nfdriver_data.h"

#ifdef __cplusplus
extern "C" {
#endif

#if defined(_WIN32)
#  define NFAPI_CC __cdecl
#else
#  define NFAPI_CC
#endif

#pragma pack(push, 1)

/* Exact 14-slot callback table (14 * sizeof(void*) = 112 bytes on x64/ARM64) */
typedef struct _NF_EventHandler {
    void (NFAPI_CC *threadStart)(void);
    void (NFAPI_CC *threadEnd)(void);
    void (NFAPI_CC *tcpConnectRequest)(ENDPOINT_ID id, PNF_TCP_CONN_INFO pConnInfo);
    void (NFAPI_CC *tcpConnected)(ENDPOINT_ID id, PNF_TCP_CONN_INFO pConnInfo);
    void (NFAPI_CC *tcpClosed)(ENDPOINT_ID id, PNF_TCP_CONN_INFO pConnInfo);
    void (NFAPI_CC *tcpReceive)(ENDPOINT_ID id, const char* buf, int len);
    void (NFAPI_CC *tcpSend)(ENDPOINT_ID id, const char* buf, int len);
    void (NFAPI_CC *tcpCanReceive)(ENDPOINT_ID id);
    void (NFAPI_CC *tcpCanSend)(ENDPOINT_ID id);
    void (NFAPI_CC *udpCreated)(ENDPOINT_ID id, PNF_UDP_CONN_INFO pConnInfo);
    void (NFAPI_CC *udpConnectRequest)(ENDPOINT_ID id, PNF_UDP_CONN_REQUEST pConnReq);
    void (NFAPI_CC *udpClosed)(ENDPOINT_ID id, PNF_UDP_CONN_INFO pConnInfo);
    void (NFAPI_CC *udpReceive)(ENDPOINT_ID id, const unsigned char* remoteAddress, const char* buf, int len, PNF_UDP_OPTIONS options);
    void (NFAPI_CC *udpSend)(ENDPOINT_ID id, const unsigned char* remoteAddress, const char* buf, int len, PNF_UDP_OPTIONS options);
} NF_EventHandler, *PNF_EventHandler;

typedef struct _NF_IPEventHandler {
    void (NFAPI_CC *ipReceive)(const char* buf, int len, PNF_IP_PACKET_OPTIONS options);
    void (NFAPI_CC *ipSend)(const char* buf, int len, PNF_IP_PACKET_OPTIONS options);
} NF_IPEventHandler, *PNF_IPEventHandler;

#pragma pack(pop)

#ifdef __cplusplus
}
#endif
