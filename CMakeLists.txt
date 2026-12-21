cmake_minimum_required(VERSION 3.24)
project(OpenFlowGate VERSION 0.1.0 LANGUAGES C CXX)

set(CMAKE_C_STANDARD 17)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(MSVC)
    add_compile_options(/utf-8 /W4 /WX /permissive-)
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

# Tier-1 NetFilter SDK binary-compatible shim (nfapi.dll -> imports strictly from ofg.dll!)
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

# Minimal privileged daemon (ofg_service.exe) with native IOCP relay
add_executable(ofg_service
    src/service/ofg_service.cpp
    src/core/iocp_proxy.cpp
)
target_include_directories(ofg_service PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(ofg_service PRIVATE ofg ws2_32)

# Pure C17 compile-time & runtime ABI layout verification
add_executable(ofg_abi_c17_test
    tests/abi_contract_c17.c
)
target_include_directories(ofg_abi_c17_test PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)

# Full Tier-A mock-driver fault injection + nfapi.dll dynamic LoadLibrary Netch-flow test
add_executable(ofg_tier_a_tests
    tests/tier_a_tests.cpp
)
target_include_directories(ofg_tier_a_tests PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(ofg_tier_a_tests PRIVATE ofg_core)
add_dependencies(ofg_tier_a_tests nfapi ofg)

# Head-to-head native IOCP vs thread-per-connection & syscall cache benchmark
add_executable(ofg_bench
    benchmarks/ofg_bench.cpp
)
target_include_directories(ofg_bench PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(ofg_bench PRIVATE ofg_core ws2_32 psapi)

# Tier-B real kernel WFP driver verification suite (runs inside isolated Test-Signing VM)
add_executable(ofg_tier_b_kernel_test
    tests/tier_b_kernel_test.cpp
    src/core/iocp_proxy.cpp
)
target_include_directories(ofg_tier_b_kernel_test PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(ofg_tier_b_kernel_test PRIVATE ofg ws2_32)

enable_testing()
add_test(NAME ofg_abi_c17_test COMMAND ofg_abi_c17_test)
add_test(NAME ofg_tier_a_tests COMMAND ofg_tier_a_tests)
