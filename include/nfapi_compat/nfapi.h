// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "nfapi_compat/nfevents.h"

#include <wchar.h>

#ifdef __cplusplus
extern "C" {
#endif

#if defined(_WIN32)
#  if defined(NFAPI_BUILDING_DLL)
#    define NFAPI_EXPORT __declspec(dllexport)
#  else
#    define NFAPI_EXPORT
#  endif
#else
#  define NFAPI_EXPORT
#endif

/* Tier-1 core 18 exported functions (covers Netch v2 Redirector & 95% proxy clients) */
NFAPI_EXPORT NF_STATUS NFAPI_CC nf_init(const char* driverName, PNF_EventHandler pHandler);
NFAPI_EXPORT void      NFAPI_CC nf_free(void);
NFAPI_EXPORT NF_STATUS NFAPI_CC nf_registerDriver(const char* driverName);
NFAPI_EXPORT NF_STATUS NFAPI_CC nf_registerDriverEx(const char* driverName, const char* driverPath);
NFAPI_EXPORT NF_STATUS NFAPI_CC nf_unRegisterDriver(const char* driverName);
NFAPI_EXPORT void      NFAPI_CC nf_setOptions(uint32_t nThreads, uint32_t flags);
NFAPI_EXPORT void      NFAPI_CC nf_adjustProcessPriviledges(void); /* historical SDK spelling */

NFAPI_EXPORT NF_STATUS NFAPI_CC nf_addRule(PNF_RULE pRule, int toHead);
NFAPI_EXPORT NF_STATUS NFAPI_CC nf_setRules(PNF_RULE pRules, int count);
NFAPI_EXPORT NF_STATUS NFAPI_CC nf_deleteRules(void);

NFAPI_EXPORT int       NFAPI_CC nf_getProcessNameFromKernel(uint32_t processId, wchar_t* buf, uint32_t len);
NFAPI_EXPORT int       NFAPI_CC nf_getProcessNameW(uint32_t processId, wchar_t* buf, uint32_t len);
NFAPI_EXPORT int       NFAPI_CC nf_getProcessNameA(uint32_t processId, char* buf, uint32_t len);

NFAPI_EXPORT NF_STATUS NFAPI_CC nf_tcpDisableFiltering(ENDPOINT_ID id);
NFAPI_EXPORT NF_STATUS NFAPI_CC nf_udpPostSend(ENDPOINT_ID id, const unsigned char* remoteAddress, const char* buf, int len, PNF_UDP_OPTIONS options);
NFAPI_EXPORT NF_STATUS NFAPI_CC nf_udpPostReceive(ENDPOINT_ID id, const unsigned char* remoteAddress, const char* buf, int len, PNF_UDP_OPTIONS options);
NFAPI_EXPORT NF_STATUS NFAPI_CC nf_udpDisableFiltering(ENDPOINT_ID id);
NFAPI_EXPORT NF_STATUS NFAPI_CC nf_getUDPConnInfo(ENDPOINT_ID id, PNF_UDP_CONN_INFO pConnInfo);

/* Tier-2/3 IAT completeness symbols (so Netch Redirector.dll LoadLibrary succeeds cleanly) */
NFAPI_EXPORT NF_STATUS NFAPI_CC nf_getTCPConnInfo(ENDPOINT_ID id, PNF_TCP_CONN_INFO pConnInfo);
NFAPI_EXPORT uint32_t  NFAPI_CC nf_getDriverType(void);
NFAPI_EXPORT NF_STATUS NFAPI_CC nf_tcpPostSend(ENDPOINT_ID id, const char* buf, int len);
NFAPI_EXPORT NF_STATUS NFAPI_CC nf_tcpPostReceive(ENDPOINT_ID id, const char* buf, int len);
NFAPI_EXPORT NF_STATUS NFAPI_CC nf_tcpClose(ENDPOINT_ID id);
NFAPI_EXPORT void      NFAPI_CC nf_setIPEventHandler(PNF_IPEventHandler pHandler);
NFAPI_EXPORT NF_STATUS NFAPI_CC nf_ipPostSend(const char* buf, int len, PNF_IP_PACKET_OPTIONS options);
NFAPI_EXPORT NF_STATUS NFAPI_CC nf_ipPostReceive(const char* buf, int len, PNF_IP_PACKET_OPTIONS options);

#ifdef __cplusplus
}
#endif
