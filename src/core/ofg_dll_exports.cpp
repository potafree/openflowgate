// SPDX-License-Identifier: GPL-3.0-or-later
#include "openflowgate/ofg_api.h"

#if defined(_WIN32)
#include <windows.h>

BOOL WINAPI DllMain(HINSTANCE, DWORD, LPVOID) {
    return TRUE;
}
#endif
