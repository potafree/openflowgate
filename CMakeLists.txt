# SPDX-License-Identifier: GPL-3.0-or-later
cmake_minimum_required(VERSION 3.24)
project(OpenFlowGate VERSION 0.1.0 LANGUAGES C CXX)

set(CMAKE_C_STANDARD 17)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(MSVC)
    # User-mode hardening: Control Flow Guard, ASLR (high-entropy on x64) and CET shadow stack.
    add_compile_options(/utf-8 /W4 /WX /permissive- /guard:cf)
    add_link_options(/GUARD:CF /DYNAMICBASE /CETCOMPAT)
    if(CMAKE_SIZEOF_VOID_P EQUAL 8)
        add_link_options(/HIGHENTROPYVA)
    endif()
endif()

add_library(ofg_core STATIC
    src/core/ofg_engine.cpp
    src/core/win32_transport.cpp
    src/core/iocp_proxy.cpp
    src/core/proc_cache.cpp
)
target_include_directories(ofg_core PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
if(WIN32)
    target_compile_definitions(ofg_core PUBLIC UNICODE _UNICODE WIN32_LEAN_AND_MEAN NOMINMAX)
    target_link_libraries(ofg_core PUBLIC ws2_32 advapi32)
endif()

# Shared unified C ABI library (ofg.dll)
add_library(ofg SHARED
    src/core/ofg_engine.cpp
    src/core/win32_transport.cpp
    src/core/iocp_proxy.cpp
    src/core/proc_cache.cpp
    src/core/ofg_dll_exports.cpp
)
target_include_directories(ofg PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
if(WIN32)
    target_compile_definitions(ofg PRIVATE UNICODE _UNICODE WIN32_LEAN_AND_MEAN NOMINMAX OFG_BUILDING_DLL=1)
    target_link_libraries(ofg PRIVATE ws2_32 advapi32)
endif()

# NetFilter-style API compatibility shim (nfapi.dll imports from ofg.dll)
add_library(nfapi SHARED
    src/nfapi_shim/nfapi_shim.cpp
    src/nfapi_shim/nfapi.def
)
target_include_directories(nfapi PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_link_libraries(nfapi PRIVATE ofg)
if(WIN32)
    target_compile_definitions(nfapi PRIVATE UNICODE _UNICODE WIN32_LEAN_AND_MEAN NOMINMAX NFAPI_BUILDING_DLL=1)
    target_link_libraries(nfapi PRIVATE ws2_32 advapi32)
endif()

# Privileged service (ofg_service.exe): native IOCP relay and authenticated control pipe
add_executable(ofg_service
    src/service/ofg_service.cpp
)
target_include_directories(ofg_service PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(ofg_service PRIVATE ofg_core ws2_32 advapi32 iphlpapi)

# Statically linked copy of the nfapi shim that carries the test-only dispatch bridges
# (OFG_NFAPI_TESTING). The shipped nfapi.dll is built without them and does not export them.
add_library(nfapi_shim_testing STATIC src/nfapi_shim/nfapi_shim.cpp)
target_include_directories(nfapi_shim_testing PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_compile_definitions(nfapi_shim_testing PUBLIC OFG_NFAPI_TESTING=1)
if(WIN32)
    target_compile_definitions(nfapi_shim_testing PRIVATE UNICODE _UNICODE WIN32_LEAN_AND_MEAN NOMINMAX)
endif()
target_link_libraries(nfapi_shim_testing PUBLIC ofg_core)

# Pure C17 compile-time and runtime ABI layout verification
add_executable(ofg_abi_c17_test
    tests/abi_contract_c17.c
)
target_include_directories(ofg_abi_c17_test PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)

# Tier-A mock-driver fault injection, nfapi.dll export-table check and shim event-flow test
add_executable(ofg_tier_a_tests
    tests/tier_a_tests.cpp
)
target_include_directories(ofg_tier_a_tests PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(ofg_tier_a_tests PRIVATE nfapi_shim_testing ofg_core)
add_dependencies(ofg_tier_a_tests nfapi ofg)

# Native IOCP vs thread-per-connection relay and process-path cache micro-benchmarks
add_executable(ofg_bench
    benchmarks/ofg_bench.cpp
)
target_include_directories(ofg_bench PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(ofg_bench PRIVATE ofg_core ws2_32 psapi)

# Tier-B real-kernel WFP driver verification suite (run only inside an isolated test-signing VM)
add_executable(ofg_tier_b_kernel_test
    tests/tier_b_kernel_test.cpp
)
target_include_directories(ofg_tier_b_kernel_test PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(ofg_tier_b_kernel_test PRIVATE ofg_core ws2_32 advapi32)

enable_testing()
add_test(NAME ofg_abi_c17_test COMMAND ofg_abi_c17_test)
add_test(NAME ofg_tier_a_tests COMMAND ofg_tier_a_tests)
