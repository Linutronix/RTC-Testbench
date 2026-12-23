# SPDX-License-Identifier: BSD-2-Clause
#
# Copyright (C) 2026 Linutronix GmbH
#

pkg_search_module(CMOCKA REQUIRED cmocka)

add_executable(ring_buffer_test
  ring_buffer_test.c
  ${CMAKE_SOURCE_DIR}/src/ring_buffer.c)

target_compile_options(ring_buffer_test PRIVATE -Wall -Wextra -Wno-sign-compare -Wshadow -std=gnu99 -Wvla -Wmissing-prototypes)
target_compile_definitions(ring_buffer_test PRIVATE -D_GNU_SOURCE)

target_include_directories(ring_buffer_test PRIVATE
  ${CMAKE_SOURCE_DIR}/src
  ${PROJECT_BINARY_DIR}
  ${CMOCKA_INCLUDE_DIRS}
  ${LIBBPF_INCLUDE_DIRS}
  ${LIBXDP_INCLUDE_DIRS}
  ${LIBCRYPTO_INCLUDE_DIRS})

target_link_libraries(ring_buffer_test ${CMOCKA_LIBRARIES} Threads::Threads)

add_test(NAME ring_buffer_test COMMAND ring_buffer_test)

add_executable(config_test
  config_test.c
  page_size_wrap.c
  ${CMAKE_SOURCE_DIR}/src/config.c
  ${CMAKE_SOURCE_DIR}/src/mem.c)

# Lets the test simulate other page sizes and allocation failures (see page_size_wrap.h).
target_link_options(config_test PRIVATE -Wl,--wrap=sysconf -Wl,--wrap=posix_memalign)

target_compile_options(config_test PRIVATE -Wall -Wextra -Wno-sign-compare -Wshadow -std=gnu99 -Wvla -Wmissing-prototypes)
target_compile_definitions(config_test PRIVATE -D_GNU_SOURCE)

target_include_directories(config_test PRIVATE
  ${CMAKE_SOURCE_DIR}/src
  ${PROJECT_BINARY_DIR}
  ${CMOCKA_INCLUDE_DIRS}
  ${YAML_INCLUDE_DIRS}
  ${LIBBPF_INCLUDE_DIRS}
  ${LIBXDP_INCLUDE_DIRS}
  ${LIBCRYPTO_INCLUDE_DIRS})

target_link_libraries(config_test
  ${CMOCKA_LIBRARIES}
  ${YAML_LIBRARIES}
  Threads::Threads)

add_test(NAME config_test COMMAND config_test)

add_executable(sequence_counter_test
  sequence_counter_test.c)

target_compile_options(sequence_counter_test PRIVATE -Wall -Wextra -Wno-sign-compare -Wshadow -std=gnu99 -Wvla -Wmissing-prototypes)
target_compile_definitions(sequence_counter_test PRIVATE -D_GNU_SOURCE)

target_include_directories(sequence_counter_test PRIVATE
  ${CMAKE_SOURCE_DIR}/src
  ${PROJECT_BINARY_DIR}
  ${CMOCKA_INCLUDE_DIRS}
  ${LIBBPF_INCLUDE_DIRS}
  ${LIBXDP_INCLUDE_DIRS}
  ${LIBCRYPTO_INCLUDE_DIRS})

target_link_libraries(sequence_counter_test ${CMOCKA_LIBRARIES})

add_test(NAME sequence_counter_test COMMAND sequence_counter_test)

add_executable(mem_test
  mem_test.c
  page_size_wrap.c
  ${CMAKE_SOURCE_DIR}/src/mem.c)

# Lets the test simulate other page sizes and allocation failures (see page_size_wrap.h).
target_link_options(mem_test PRIVATE -Wl,--wrap=sysconf -Wl,--wrap=posix_memalign)

target_compile_options(mem_test PRIVATE -Wall -Wextra -Wno-sign-compare -Wshadow -std=gnu99 -Wvla -Wmissing-prototypes)
target_compile_definitions(mem_test PRIVATE -D_GNU_SOURCE)

target_include_directories(mem_test PRIVATE
  ${CMAKE_SOURCE_DIR}/src
  ${PROJECT_BINARY_DIR}
  ${CMOCKA_INCLUDE_DIRS})

target_link_libraries(mem_test ${CMOCKA_LIBRARIES})

add_test(NAME mem_test COMMAND mem_test)

add_executable(utils_test
  utils_test.c
  ${CMAKE_SOURCE_DIR}/src/utils.c)

target_compile_options(utils_test PRIVATE -Wall -Wextra -Wno-sign-compare -Wshadow -std=gnu99 -Wvla -Wmissing-prototypes)
target_compile_definitions(utils_test PRIVATE -D_GNU_SOURCE)

target_include_directories(utils_test PRIVATE
  ${CMAKE_SOURCE_DIR}/src
  ${PROJECT_BINARY_DIR}
  ${CMOCKA_INCLUDE_DIRS}
  ${LIBBPF_INCLUDE_DIRS}
  ${LIBXDP_INCLUDE_DIRS}
  ${LIBCRYPTO_INCLUDE_DIRS})

target_link_libraries(utils_test ${CMOCKA_LIBRARIES})

add_test(NAME utils_test COMMAND utils_test)

add_executable(xdp_test
  xdp_test.c
  ${CMAKE_SOURCE_DIR}/src/xdp.c
  ${CMAKE_SOURCE_DIR}/src/mem.c)

# xdp.c runs against a fake libxdp / libbpf / kernel defined in the test, nothing of them is linked.
target_compile_options(xdp_test PRIVATE -Wall -Wextra -Wno-sign-compare -Wshadow -std=gnu99 -Wvla -Wmissing-prototypes)
target_compile_definitions(xdp_test PRIVATE -D_GNU_SOURCE)

target_include_directories(xdp_test PRIVATE
  ${CMAKE_SOURCE_DIR}/src
  ${PROJECT_BINARY_DIR}
  ${CMOCKA_INCLUDE_DIRS}
  ${LIBBPF_INCLUDE_DIRS}
  ${LIBXDP_INCLUDE_DIRS}
  ${LIBCRYPTO_INCLUDE_DIRS})

target_link_libraries(xdp_test ${CMOCKA_LIBRARIES})

add_test(NAME xdp_test COMMAND xdp_test)
