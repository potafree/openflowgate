/*
 * Clean-room M1 Windows non-PnP KMDF WFP Callout Driver skeleton (ofg_wfp.sys).
 * Built via EWDK (x64 + ARM64) with /W4 /WX /INTEGRITYCHECK /GUARD:CF and NX pool only.
 * Compiled only when WDK kernel headers (ntddk.h / wdf.h / fwpsk.h) are mounted in EWDK.
 */

#include "windows/ofg_ioctl.h"

#ifdef _KERNEL_MODE
#include <ntddk.h>
#include <wdf.h>
#include <fwpsk.h>
#include <fwpmk.h>

/* {A49D7C12-7E11-4F3B-9C4E-128A7F00B101} */
static const GUID OFG_PROVIDER_GUID =
    { 0xa49d7c12, 0x7e11, 0x4f3b, { 0x9c, 0x4e, 0x12, 0x8a, 0x7f, 0x00, 0xb1, 0x01 } };

/* {A49D7C12-7E11-4F3B-9C4E-128A7F00B102} */
static const GUID OFG_SUBLAYER_GUID =
    { 0xa49d7c12, 0x7e11, 0x4f3b, { 0x9c, 0x4e, 0x12, 0x8a, 0x7f, 0x00, 0xb1, 0x02 } };

DECLARE_CONST_UNICODE_STRING(g_OfgDeviceSddl, L"D:P(A;;GA;;;SY)(A;;GA;;;BA)");

static volatile LONG g_OfgSessionState = OFG_STATE_STANDBY;
static HANDLE g_OfgRedirectHandle = NULL;

static VOID OfgEvtDriverUnload(_In_ WDFDRIVER Driver) {
    UNREFERENCED_PARAMETER(Driver);
    InterlockedExchange(&g_OfgSessionState, OFG_STATE_STANDBY);
    if (g_OfgRedirectHandle != NULL) {
        FwpsRedirectHandleDestroy0(g_OfgRedirectHandle);
        g_OfgRedirectHandle = NULL;
    }
}

NTSTATUS DriverEntry(_In_ PDRIVER_OBJECT DriverObject, _In_ PUNICODE_STRING RegistryPath) {
    WDF_DRIVER_CONFIG config;
    WDFDRIVER driver = NULL;
    WDF_DRIVER_CONFIG_INIT(&config, WDF_NO_EVENT_CALLBACK);
    config.DriverInitFlags = WdfDriverInitNonPnpDriver;
    config.EvtDriverUnload = OfgEvtDriverUnload;

    NTSTATUS status = WdfDriverCreate(DriverObject, RegistryPath, WDF_NO_OBJECT_ATTRIBUTES, &config, &driver);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    status = FwpsRedirectHandleCreate0(&OFG_PROVIDER_GUID, 0, &g_OfgRedirectHandle);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    return STATUS_SUCCESS;
}
#endif
