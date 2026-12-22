// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "openflowgate/ofg_api.h"

#include <cstddef>
#include <cstdint>

// Test-only entry points compiled into the static test build of the nfapi shim
// (OFG_NFAPI_TESTING). They are not part of nfapi.dll or its export table.
namespace ofg_nfapi_testing {

void dispatch_tcp_connect(const ofg_conn_info_t* info);
void dispatch_udp(uint32_t ev_type, const ofg_conn_info_t* info,
                  const uint8_t* remote_addr, const uint8_t* data, size_t len);

} // namespace ofg_nfapi_testing
