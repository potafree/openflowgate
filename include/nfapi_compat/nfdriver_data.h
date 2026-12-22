// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

/* Clean-room binary-compatible NetFilter SDK data layout (#pragma pack(1)) */

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define NF_MAX_ADDRESS_LENGTH    28
#define NF_MAX_IP_ADDRESS_LENGTH 16
#define NF_MAX_PATH              260

typedef uint64_t ENDPOINT_ID;

typedef enum _NF_STATUS {
    NF_STATUS_SUCCESS             = 0,
    NF_STATUS_FAIL                = -1,
    NF_STATUS_INVALID_ENDPOINT_ID = -2,
    NF_STATUS_NOT_INITIALIZED     = -3,
    NF_STATUS_IO_ERROR            = -4,
    NF_STATUS_REBOOT_REQUIRED     = -5
} NF_STATUS;

typedef enum _NF_DIRECTION {
    NF_D_IN   = 1,
    NF_D_OUT  = 2,
    NF_D_BOTH = 3
} NF_DIRECTION;

typedef enum _NF_FILTERING_FLAG {
    NF_ALLOW                     = 0,
    NF_BLOCK                     = 1,
    NF_FILTER                    = 2,
    NF_SUSPENDED                 = 4,
    NF_OFFLINE                   = 8,
    NF_INDICATE_CONNECT_REQUESTS = 16,
    NF_DISABLE_REDIRECT_PROTECTION = 32,
    NF_PEND_CONNECT_REQUEST      = 64,
    NF_FILTER_AS_IP_PACKETS      = 128,
    NF_READONLY                  = 256,
    NF_CONTROL_FLOW              = 512,
    NF_REDIRECT                  = 1024
} NF_FILTERING_FLAG;

typedef enum _NF_DRIVER_TYPE {
    DT_UNKNOWN = 0,
    DT_TDI     = 1,
    DT_WFP     = 2
} NF_DRIVER_TYPE;

#pragma pack(push, 1)

/* Exact 83-byte packed rule structure */
typedef struct _NF_RULE {
    int32_t  protocol;
    uint32_t processId;
    uint8_t  direction;
    uint16_t localPort;
    uint16_t remotePort;
    uint16_t ip_family;
    uint8_t  localIpAddress[NF_MAX_IP_ADDRESS_LENGTH];
    uint8_t  localIpAddressMask[NF_MAX_IP_ADDRESS_LENGTH];
    uint8_t  remoteIpAddress[NF_MAX_IP_ADDRESS_LENGTH];
    uint8_t  remoteIpAddressMask[NF_MAX_IP_ADDRESS_LENGTH];
    uint32_t filteringFlag;
} NF_RULE, *PNF_RULE;

/* Exact 67-byte packed TCP connection metadata */
typedef struct _NF_TCP_CONN_INFO {
    uint32_t filteringFlag;
    uint32_t processId;
    uint8_t  direction;
    uint16_t ip_family;
    uint8_t  localAddress[NF_MAX_ADDRESS_LENGTH];
    uint8_t  remoteAddress[NF_MAX_ADDRESS_LENGTH];
} NF_TCP_CONN_INFO, *PNF_TCP_CONN_INFO;

/* Exact 34-byte packed UDP socket metadata */
typedef struct _NF_UDP_CONN_INFO {
    uint32_t processId;
    uint16_t ip_family;
    uint8_t  localAddress[NF_MAX_ADDRESS_LENGTH];
} NF_UDP_CONN_INFO, *PNF_UDP_CONN_INFO;

typedef struct _NF_UDP_CONN_REQUEST {
    uint32_t filteringFlag;
    uint32_t processId;
    uint16_t ip_family;
    uint8_t  localAddress[NF_MAX_ADDRESS_LENGTH];
    uint8_t  remoteAddress[NF_MAX_ADDRESS_LENGTH];
} NF_UDP_CONN_REQUEST, *PNF_UDP_CONN_REQUEST;

typedef struct _NF_UDP_OPTIONS {
    uint32_t flags;
    int32_t  optionsLength;
    uint8_t  options[1];
} NF_UDP_OPTIONS, *PNF_UDP_OPTIONS;

typedef struct _NF_IP_PACKET_OPTIONS {
    uint16_t ip_family;
    uint32_t ipHeaderSize;
    uint32_t compartmentId;
    uint32_t interfaceIndex;
    uint32_t subInterfaceIndex;
    uint32_t flags;
} NF_IP_PACKET_OPTIONS, *PNF_IP_PACKET_OPTIONS;

typedef struct _NF_BINDING_RULE {
    int32_t  protocol;
    uint32_t processId;
    uint16_t ip_family;
    uint8_t  localIpAddress[NF_MAX_IP_ADDRESS_LENGTH];
    uint8_t  localIpAddressMask[NF_MAX_IP_ADDRESS_LENGTH];
    uint8_t  newLocalIpAddress[NF_MAX_IP_ADDRESS_LENGTH];
    uint16_t newLocalPort;
    uint32_t filteringFlag;
} NF_BINDING_RULE, *PNF_BINDING_RULE;

#pragma pack(pop)

#ifdef __cplusplus
}
#endif
