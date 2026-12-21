#include "nfapi_compat/nfapi.h"
#include "openflowgate/ofg_api.h"
#include "windows/ofg_ioctl.h"

#include <stddef.h>
#include <stdio.h>

/* Compile-time ABI layout proofs matching NetFilter SDK binary contract (#pragma pack(1)) */
_Static_assert(sizeof(ENDPOINT_ID) == 8, "ENDPOINT_ID must be 8 bytes");
_Static_assert(sizeof(NF_RULE) == 83, "NF_RULE must be exact 83 packed bytes");
_Static_assert(sizeof(NF_TCP_CONN_INFO) == 67, "NF_TCP_CONN_INFO must be exact 67 packed bytes");
_Static_assert(sizeof(NF_UDP_CONN_INFO) == 34, "NF_UDP_CONN_INFO must be exact 34 packed bytes");
_Static_assert(sizeof(NF_EventHandler) == 14 * sizeof(void*), "NF_EventHandler must have exact 14 pointer slots");

/* Verify every single NF_EventHandler callback slot offset */
_Static_assert(offsetof(NF_EventHandler, threadStart)       == 0  * sizeof(void*), "slot 0");
_Static_assert(offsetof(NF_EventHandler, threadEnd)         == 1  * sizeof(void*), "slot 1");
_Static_assert(offsetof(NF_EventHandler, tcpConnectRequest) == 2  * sizeof(void*), "slot 2");
_Static_assert(offsetof(NF_EventHandler, tcpConnected)      == 3  * sizeof(void*), "slot 3");
_Static_assert(offsetof(NF_EventHandler, tcpClosed)         == 4  * sizeof(void*), "slot 4");
_Static_assert(offsetof(NF_EventHandler, tcpReceive)        == 5  * sizeof(void*), "slot 5");
_Static_assert(offsetof(NF_EventHandler, tcpSend)           == 6  * sizeof(void*), "slot 6");
_Static_assert(offsetof(NF_EventHandler, tcpCanReceive)     == 7  * sizeof(void*), "slot 7");
_Static_assert(offsetof(NF_EventHandler, tcpCanSend)        == 8  * sizeof(void*), "slot 8");
_Static_assert(offsetof(NF_EventHandler, udpCreated)        == 9  * sizeof(void*), "slot 9");
_Static_assert(offsetof(NF_EventHandler, udpConnectRequest) == 10 * sizeof(void*), "slot 10");
_Static_assert(offsetof(NF_EventHandler, udpClosed)         == 11 * sizeof(void*), "slot 11");
_Static_assert(offsetof(NF_EventHandler, udpReceive)        == 12 * sizeof(void*), "slot 12");
_Static_assert(offsetof(NF_EventHandler, udpSend)           == 13 * sizeof(void*), "slot 13");

/* Verify kernel/user IOCTL shared context exact 200-byte zero-padding size */
_Static_assert(sizeof(OFG_REDIRECT_CONTEXT) == 200, "OFG_REDIRECT_CONTEXT must be exact 200 bytes");

int main(void) {
    printf("[PASS] ofg_abi_c17_test (NF_RULE=%zu, NF_TCP=%zu, NF_UDP=%zu, NF_EventHandler=%zu, OFG_REDIRECT_CONTEXT=%zu)\n",
           sizeof(NF_RULE),
           sizeof(NF_TCP_CONN_INFO),
           sizeof(NF_UDP_CONN_INFO),
           sizeof(NF_EventHandler),
           sizeof(OFG_REDIRECT_CONTEXT));
    return 0;
}
