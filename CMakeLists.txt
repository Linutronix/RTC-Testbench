# SPDX-License-Identifier: BSD-2-Clause
#
# Copyright (C) 2020-2026 Linutronix GmbH
# Author Kurt Kanzenbach <kurt@linutronix.de>
#

cmake_minimum_required(VERSION 3.10)
project(rtc-testbench)

set(VERSION "5.5")

# Read when a target is created, so it has to precede them. compile_commands.json feeds static
# analysis tools such as clang-tidy (run-clang-tidy) and clangd.
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

include(CheckIncludeFiles)
include(CheckFunctionExists)
include(CheckSymbolExists)
include(CheckCSourceCompiles)
include(GNUInstallDirs)

find_package(PkgConfig REQUIRED)

set(THREADS_PREFER_PTHREAD_FLAG ON)
find_package(Threads REQUIRED)

pkg_search_module(YAML yaml-0.1 REQUIRED)
pkg_search_module(LIBBPF libbpf REQUIRED)
pkg_search_module(LIBXDP libxdp REQUIRED)
pkg_search_module(LIBCRYPTO libcrypto>=3.0 REQUIRED)
pkg_search_module(LIBNL3 libnl-3.0)
pkg_search_module(LIBNL_GENL3 libnl-genl-3.0)

check_symbol_exists(SO_BUSY_POLL "sys/socket.h" HAVE_SO_BUSY_POLL)
check_symbol_exists(SO_PREFER_BUSY_POLL "sys/socket.h" HAVE_SO_PREFER_BUSY_POLL)
check_symbol_exists(SO_BUSY_POLL_BUDGET "sys/socket.h" HAVE_SO_BUSY_POLL_BUDGET)
check_symbol_exists(XDP_TXMD_FLAGS_LAUNCH_TIME "linux/if_xdp.h" HAVE_XDP_FLAGS_TX_TIME)
check_symbol_exists(XDP_TXMD_FLAGS_TIMESTAMP "linux/if_xdp.h" HAVE_XDP_FLAGS_TX_HWTSTAMP)

# pthread_attr_setaffinity_np() is a glibc extension and not available on e.g., musl
set(CMAKE_REQUIRED_DEFINITIONS -D_GNU_SOURCE)
set(CMAKE_REQUIRED_LIBRARIES pthread)
check_symbol_exists(pthread_attr_setaffinity_np "pthread.h" HAVE_PTHREAD_ATTR_SETAFFINITY_NP)
unset(CMAKE_REQUIRED_DEFINITIONS)
unset(CMAKE_REQUIRED_LIBRARIES)

#
# NETDEV_CMD_QUEUE_GET and NETDEV_CMD_NAPI_SET are enums. So check_symbol_exists() does not work
# here. Use test programs instead.
#
check_c_source_compiles("
  #include <linux/netdev.h>

  int main() {
    int i = NETDEV_CMD_QUEUE_GET;
    return 0;
  }"
  HAVE_CMD_QUEUE_GET)

check_c_source_compiles("
  #include <linux/netdev.h>

  int main() {
    int i = NETDEV_CMD_NAPI_SET;
    return 0;
  }"
  HAVE_CMD_NAPI_SET)

add_executable(reference
  src/reference.c
  src/config.c
  src/utils.c
  src/log.c
  src/log_mqtt.c
  src/log_json.c
  src/stat.c
  src/ring_buffer.c
  src/thread.c
  src/tsn_thread.c
  src/rtc_thread.c
  src/rta_thread.c
  src/dcp_thread.c
  src/lldp_thread.c
  src/udp_thread.c
  src/layer2_thread.c
  src/net.c
  src/xdp.c
  src/tx_time.c
  src/security.c
  src/packet.c
  src/hist.c
  src/workload.c
  src/print.c
  src/profinet.c
  src/tb.c
  src/ethercat.c
  src/tc.c)
add_executable(mirror
  src/mirror.c
  src/config.c
  src/utils.c
  src/log.c
  src/log_mqtt.c
  src/log_json.c
  src/stat.c
  src/ring_buffer.c
  src/thread.c
  src/tsn_thread.c
  src/rtc_thread.c
  src/rta_thread.c
  src/dcp_thread.c
  src/lldp_thread.c
  src/udp_thread.c
  src/layer2_thread.c
  src/net.c
  src/xdp.c
  src/tx_time.c
  src/security.c
  src/packet.c
  src/hist.c
  src/workload.c
  src/print.c
  src/profinet.c
  src/tb.c
  src/ethercat.c
  src/tc.c)

option(WITH_MQTT "Enable/Disable logging via MQTT" OFF)
if (WITH_MQTT)
  pkg_search_module(MOSQUITTO libmosquitto REQUIRED)
  target_link_libraries(reference ${MOSQUITTO_LIBRARIES})
  target_link_libraries(mirror ${MOSQUITTO_LIBRARIES})
  target_include_directories(reference PUBLIC ${MOSQUITTO_INCLUDE_DIRS})
  target_include_directories(mirror PUBLIC ${MOSQUITTO_INCLUDE_DIRS})
endif()

option(RX_TIMESTAMP "Enable RX timestamp support (requires libbpf >= 1.2)" OFF)
option(TX_TIMESTAMP "Enable TX timestamp support (requires libxdp >= 1.5.2)" OFF)

if(RX_TIMESTAMP)
  pkg_check_modules(LIBBPF_REQUIRED_FOR_RX_TIMESTAMP libbpf>=1.2)
  if(NOT LIBBPF_REQUIRED_FOR_RX_TIMESTAMP_FOUND)
    message(FATAL_ERROR "RX_TIMESTAMP requires libbpf >= 1.2, but version ${LIBBPF_VERSION} was found.")
  endif()
endif()

if(TX_TIMESTAMP)
  if(NOT ((${LIBXDP_VERSION} GREATER_EQUAL 1.5.2) AND (${HAVE_XDP_FLAGS_TX_HWTSTAMP})))
    message(FATAL_ERROR "TX_TIMESTAMP requires libxdp >= 1.5.2 and kernel support for XDP_TXMD_FLAGS_TIMESTAMP")
  endif()
endif()

target_compile_options(reference PRIVATE -Wall -Wextra -Wshadow -std=gnu99 -Wvla -Wmissing-prototypes)
target_compile_options(mirror PRIVATE -Wall -Wextra -Wshadow -std=gnu99 -Wvla -Wmissing-prototypes)

target_compile_definitions(reference PRIVATE -D_GNU_SOURCE)
target_compile_definitions(mirror PRIVATE -D_GNU_SOURCE)

option(WITH_ASAN "Build with AddressSanitizer for debugging" OFF)
if (WITH_ASAN)
  target_compile_options(reference PRIVATE -fsanitize=address)
  target_compile_options(mirror PRIVATE -fsanitize=address)

  target_link_options(reference PRIVATE -fsanitize=address)
  target_link_options(mirror PRIVATE -fsanitize=address)
endif()

#
# Code coverage instrumentation (statement and MC/DC) of the host binaries, the workloads and the
# unit tests, with clang's source based coverage (clang >= 18; llvm-profdata and llvm-cov process
# the profiles). The eBPF programs are compiled by custom commands and are never instrumented. The
# instrumented binaries only serve to measure coverage, not timing.
#
option(WITH_COVERAGE "Build with clang source based code coverage (statement and MC/DC)" OFF)
if (WITH_COVERAGE)
  if (NOT CMAKE_C_COMPILER_ID MATCHES "Clang")
    message(FATAL_ERROR "WITH_COVERAGE requires clang as C compiler (-DCMAKE_C_COMPILER=clang)")
  endif()

  include(CheckCCompilerFlag)
  set(COVERAGE_FLAGS -fprofile-instr-generate -fcoverage-mapping -fprofile-update=atomic)
  set(CMAKE_REQUIRED_FLAGS "-fprofile-instr-generate -fcoverage-mapping")
  check_c_compiler_flag(-fcoverage-mcdc HAVE_COVERAGE_MCDC)
  unset(CMAKE_REQUIRED_FLAGS)
  if (HAVE_COVERAGE_MCDC)
    list(APPEND COVERAGE_FLAGS -fcoverage-mcdc)
  else()
    message(WARNING "WITH_COVERAGE: the compiler has no MC/DC support, "
                    "only statement coverage will be measured")
  endif()

  message(STATUS "Code coverage enabled: ${COVERAGE_FLAGS}")
  string(REPLACE ";" " " COVERAGE_FLAGS_STR "${COVERAGE_FLAGS}")
  set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} ${COVERAGE_FLAGS_STR}")
  set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} -fprofile-instr-generate")
  set(CMAKE_SHARED_LINKER_FLAGS "${CMAKE_SHARED_LINKER_FLAGS} -fprofile-instr-generate")
endif()

if ((${LIBNL3_FOUND}) AND (${LIBNL_GENL3_FOUND}) AND
    (${HAVE_CMD_QUEUE_GET}) AND (${HAVE_CMD_NAPI_SET}))
  message(STATUS "Found libnl3: Building napictl configuration tool")

  add_executable(napictl src/napictl.c)
  target_compile_options(napictl PRIVATE -Wall -Wextra -Wshadow -std=gnu99 -Wvla -Wmissing-prototypes)
  target_compile_definitions(napictl PRIVATE -D_GNU_SOURCE)

  target_link_libraries(napictl ${LIBNL3_LIBRARIES})
  target_link_libraries(napictl ${LIBNL_GENL3_LIBRARIES})
  target_include_directories(napictl PUBLIC ${LIBNL3_INCLUDE_DIRS})
  target_include_directories(napictl PUBLIC ${LIBNL_GENL3_INCLUDE_DIRS})

  if (WITH_ASAN)
    target_compile_options(napictl PRIVATE -fsanitize=address)
    target_link_options(napictl PRIVATE -fsanitize=address)
  endif()
else()
  message(STATUS "Building napictl configuration tool requires kernel v6.13+")
endif()

# Export symbols for dynamically loaded workloads
target_link_options(mirror PRIVATE -Wl,--export-dynamic)

target_link_libraries(reference Threads::Threads)
target_link_libraries(reference ${YAML_LIBRARIES})
target_link_libraries(reference ${LIBBPF_LIBRARIES})
target_link_libraries(reference ${LIBXDP_LIBRARIES})
target_link_libraries(reference ${LIBCRYPTO_LIBRARIES})

target_link_libraries(mirror Threads::Threads)
target_link_libraries(mirror ${YAML_LIBRARIES})
target_link_libraries(mirror ${LIBBPF_LIBRARIES})
target_link_libraries(mirror ${LIBXDP_LIBRARIES})
target_link_libraries(mirror ${LIBCRYPTO_LIBRARIES})

target_include_directories(reference PRIVATE "${PROJECT_BINARY_DIR}")
target_include_directories(reference PRIVATE "src")
target_include_directories(reference PUBLIC ${YAML_INCLUDE_DIRS})
target_include_directories(reference PUBLIC ${LIBBPF_INCLUDE_DIRS})
target_include_directories(reference PUBLIC ${LIBXDP_INCLUDE_DIRS})
target_include_directories(reference PUBLIC ${LIBCRYPTO_INCLUDE_DIRS})
target_include_directories(mirror PRIVATE "${PROJECT_BINARY_DIR}")
target_include_directories(mirror PRIVATE "src")
target_include_directories(mirror PUBLIC ${YAML_INCLUDE_DIRS})
target_include_directories(mirror PUBLIC ${LIBBPF_INCLUDE_DIRS})
target_include_directories(mirror PUBLIC ${LIBXDP_INCLUDE_DIRS})
target_include_directories(mirror PUBLIC ${LIBCRYPTO_INCLUDE_DIRS})

#
# Check for XDP and Tx Launch Time support. It requires: libxdp >= 1.5.0 and Linux v6.15.
#
if ((${LIBXDP_VERSION} GREATER_EQUAL 1.5.0) AND (${HAVE_XDP_FLAGS_TX_TIME}))
  message(STATUS "XDP and Tx Launch Time support available using libxdp version: ${LIBXDP_VERSION}")
  set(HAVE_XDP_TX_TIME ${HAVE_XDP_FLAGS_TX_TIME})
endif()

#
# Check for XDP and Tx HW Timestamp support. It requires: libxdp >= 1.5.2 and Linux v6.8.
#
if ((${LIBXDP_VERSION} GREATER_EQUAL 1.5.2) AND (${HAVE_XDP_FLAGS_TX_HWTSTAMP}))
  message(STATUS "XDP and Tx HW Timestamp support available using libxdp version: ${LIBXDP_VERSION}")
endif()

set(INSTALL_EBPF_DIR ${CMAKE_INSTALL_PREFIX}/${CMAKE_INSTALL_LIBDIR}/rtc-testbench/ebpf)
configure_file(
  "${PROJECT_SOURCE_DIR}/app_config.in"
  "${PROJECT_BINARY_DIR}/app_config.h"
  )
include_directories("${PROJECT_BINARY_DIR}")

#
# Add code for compiling XDP eBPF programes.
#
set(ASM_INCLUDE "/usr/include/${CMAKE_C_LIBRARY_ARCHITECTURE}")
set(CLANG_FLAGS -Wall -O2 -fno-stack-protector
    -I ${ASM_INCLUDE}
    -I ${PROJECT_BINARY_DIR}  # required for app_config.h
)

function(add_xdp_prog name)
  add_custom_target(${name} ALL
    COMMAND clang ${CLANG_FLAGS} -target bpf -c -g -o ${CMAKE_BINARY_DIR}/${name}.o ${name}.c
    DEPENDS reference
    WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}/src
    SOURCES src/${name}.c
  )

  install(FILES ${CMAKE_BINARY_DIR}/${name}.o DESTINATION ${CMAKE_INSTALL_LIBDIR}/rtc-testbench/ebpf)
endfunction()

function(add_xdp_prog_tb name vid eth_type priority check_profinet)
  set(defs -DEBPF_VID=${vid} -DEBPF_ETH_TYPE=${eth_type} -DEBPF_PRIORITY=${priority})
  if(check_profinet)
    list(APPEND defs -DEBPF_CHECK_FRAMEID=1)
  endif()

  add_custom_target(${name} ALL
    COMMAND clang ${CLANG_FLAGS} ${defs} -target bpf -c -g -o ${CMAKE_BINARY_DIR}/${name}.o xdp_kern_tb.c
    DEPENDS reference
    WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}/src
    SOURCES src/xdp_kern_tb.c
  )

  install(FILES ${CMAKE_BINARY_DIR}/${name}.o DESTINATION ${CMAKE_INSTALL_LIBDIR}/rtc-testbench/ebpf)
endfunction()

add_xdp_prog_tb(xdp_kern_profinet_vid100 100 0x8892 10 1)
add_xdp_prog_tb(xdp_kern_opcua_vid100    100 0xb62c 20 0)
add_xdp_prog_tb(xdp_kern_profinet_vid200 200 0x8892 10 1)
add_xdp_prog_tb(xdp_kern_opcua_vid200    200 0xb62c 20 0)
add_xdp_prog_tb(xdp_kern_opcua_vid300    300 0xb62c 20 0)
add_xdp_prog_tb(xdp_kern_avtp_vid400     400 0x22f0 20 0)
add_xdp_prog(xdp_kern_profinet_veth_dispatch)
add_xdp_prog(xdp_kern_ethercat)

install(TARGETS reference DESTINATION ${CMAKE_INSTALL_BINDIR} COMPONENT binaries)
install(TARGETS mirror DESTINATION ${CMAKE_INSTALL_BINDIR} COMPONENT binaries)
install(DIRECTORY ${CMAKE_SOURCE_DIR}/tests/ DESTINATION ${CMAKE_INSTALL_DATAROOTDIR}/rtc-testbench/tests)

# Add workloads subdirectory for automatic compilation
add_subdirectory(tests/workloads)

# Add unit tests
option(WITH_TESTS "Build unit tests (requires cmocka)" OFF)
if (WITH_TESTS)
  enable_testing()
  add_subdirectory(tests/unit)
endif()
