// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (C) 2026 Linutronix GmbH
 * Copyright (C) 2026 Intel Corporation
 * Author Hector Blanco Alcaine <hector.blanco.alcaine@intel.com>
 */

#include <errno.h>
#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <cmocka.h>

#include "config.h"
#include "page_size_wrap.h"
#include "stat.h"
#include "utils.h"

/*
 * config.c references a few print/name helpers from the rest of the code base
 * (only from the config_print_*() path, which is not exercised here). Provide
 * minimal stubs so the parser can be tested in isolation. The names are used
 * by the error messages of config_sanity_check().
 */
const char *stat_frame_type_names[NUM_FRAME_TYPES] = {
	"TsnHigh", "TsnLow", "Rtc", "Rta", "Dcp", "Lldp", "UdpHigh", "UdpLow", "GenericL2"};

void print_payload_pattern(const char __unused *payload_pattern,
			   size_t __unused payload_pattern_length)
{
}

void print_mac_address(const unsigned char __unused *mac_address)
{
}

void print_cpu_list(const int __unused *cpus, size_t __unused cpus_len)
{
}

void print_clockid(clockid_t __unused clock)
{
}

/*
 * Write the given YAML string to a temporary file, feed it to
 * config_read_from_file() and return its result.
 */
static int load_config(const char *yaml)
{
	char path[] = "/tmp/rtc_config_test_XXXXXX";
	ssize_t written;
	int fd, ret;
	size_t len;

	fd = mkstemp(path);
	assert_true(fd >= 0);

	len = strlen(yaml);
	written = write(fd, yaml, len);
	assert_int_equal(written, (ssize_t)len);
	close(fd);

	ret = config_read_from_file(path);

	unlink(path);

	return ret;
}

/* Reset the global configuration before every test. */
static int setup(void __unused **state)
{
	memset(&app_config, 0, sizeof(app_config));
	return 0;
}

/* Release all strings the parser may have allocated. */
static int teardown(void __unused **state)
{
	config_free();
	return 0;
}

/* ------------------------------------------------------------------------- */
/* Data type parsing - one test per config_value_type                        */
/* ------------------------------------------------------------------------- */

static void test_type_bool(void __unused **state)
{
	assert_int_equal(load_config("TsnHighEnabled: true\n"), 0);
	assert_true(app_config.classes[TSN_HIGH_FRAME_TYPE].enabled);

	assert_int_equal(load_config("TsnHighEnabled: false\n"), 0);
	assert_false(app_config.classes[TSN_HIGH_FRAME_TYPE].enabled);

	/* "1" / "0" are valid as well */
	assert_int_equal(load_config("TsnHighEnabled: 1\n"), 0);
	assert_true(app_config.classes[TSN_HIGH_FRAME_TYPE].enabled);

	assert_int_equal(load_config("TsnHighEnabled: 0\n"), 0);
	assert_false(app_config.classes[TSN_HIGH_FRAME_TYPE].enabled);

	/* Parsing is case insensitive */
	assert_int_equal(load_config("TsnHighEnabled: TRUE\n"), 0);
	assert_true(app_config.classes[TSN_HIGH_FRAME_TYPE].enabled);
}

static void test_type_int(void __unused **state)
{
	assert_int_equal(load_config("TsnHighVid: 100\n"), 0);
	assert_int_equal(app_config.classes[TSN_HIGH_FRAME_TYPE].vid, 100);

	/* Negative integers are accepted (e.g. thread priorities/cpus) */
	assert_int_equal(load_config("LogThreadCpu: -1\n"), 0);
	assert_int_equal(app_config.log_thread_cpu, -1);
}

static void test_type_ulong(void __unused **state)
{
	assert_int_equal(load_config("TsnHighRxWorkloadSkipCount: 123456\n"), 0);
	assert_int_equal(app_config.classes[TSN_HIGH_FRAME_TYPE].rx_workload_skip_count, 123456);
}

static void test_type_size(void __unused **state)
{
	assert_int_equal(load_config("TsnHighNumFramesPerCycle: 32\n"), 0);
	assert_int_equal(app_config.classes[TSN_HIGH_FRAME_TYPE].num_frames_per_cycle, 32);
}

static void test_type_time(void __unused **state)
{
	/* Plain nanoseconds */
	assert_int_equal(load_config("ApplicationBaseCycleTimeNS: 1000\n"), 0);
	assert_int_equal(app_config.application_base_cycle_time_ns, 1000);

	/* Seconds */
	assert_int_equal(load_config("ApplicationBaseCycleTimeNS: 1s\n"), 0);
	assert_int_equal(app_config.application_base_cycle_time_ns, 1000000000ULL);

	/* Milliseconds */
	assert_int_equal(load_config("ApplicationBaseCycleTimeNS: 1ms\n"), 0);
	assert_int_equal(app_config.application_base_cycle_time_ns, 1000000ULL);

	/* Microseconds */
	assert_int_equal(load_config("ApplicationBaseCycleTimeNS: 5us\n"), 0);
	assert_int_equal(app_config.application_base_cycle_time_ns, 5000ULL);
}

static void test_type_string(void __unused **state)
{
	assert_int_equal(load_config("LogFile: test.log\n"), 0);
	assert_non_null(app_config.log_file);
	assert_string_equal(app_config.log_file, "test.log");
	assert_int_equal(app_config.log_file_length, strlen("test.log"));
}

static void test_type_log_level(void __unused **state)
{
	assert_int_equal(load_config("LogLevel: Debug\n"), 0);
	assert_int_equal(app_config.log_level, LOG_LEVEL_DEBUG);

	assert_int_equal(load_config("LogLevel: Info\n"), 0);
	assert_int_equal(app_config.log_level, LOG_LEVEL_INFO);

	assert_int_equal(load_config("LogLevel: Warning\n"), 0);
	assert_int_equal(app_config.log_level, LOG_LEVEL_WARNING);

	assert_int_equal(load_config("LogLevel: Error\n"), 0);
	assert_int_equal(app_config.log_level, LOG_LEVEL_ERROR);

	/* Case insensitive */
	assert_int_equal(load_config("LogLevel: info\n"), 0);
	assert_int_equal(app_config.log_level, LOG_LEVEL_INFO);

	assert_int_equal(load_config("LogLevel: WARNING\n"), 0);
	assert_int_equal(app_config.log_level, LOG_LEVEL_WARNING);
}

static void test_type_payload(void __unused **state)
{
	assert_int_equal(load_config("TsnHighPayloadPattern: Hello\n"), 0);
	assert_non_null(app_config.classes[TSN_HIGH_FRAME_TYPE].payload_pattern);
	assert_string_equal(app_config.classes[TSN_HIGH_FRAME_TYPE].payload_pattern, "Hello");
	assert_int_equal(app_config.classes[TSN_HIGH_FRAME_TYPE].payload_pattern_length,
			 strlen("Hello"));
}

static void test_type_interface(void __unused **state)
{
	assert_int_equal(load_config("TsnHighInterface: enp3s0\n"), 0);
	assert_string_equal(app_config.classes[TSN_HIGH_FRAME_TYPE].interface, "enp3s0");
}

static void test_type_interface_truncation(void __unused **state)
{
	char expected[IF_NAMESIZE];
	char yaml[128];

	/* An overly long interface name is truncated to IF_NAMESIZE - 1. */
	snprintf(yaml, sizeof(yaml),
		 "TsnHighInterface: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n");
	memset(expected, 'a', sizeof(expected));
	expected[IF_NAMESIZE - 1] = '\0';

	assert_int_equal(load_config(yaml), 0);
	assert_string_equal(app_config.classes[TSN_HIGH_FRAME_TYPE].interface, expected);
}

static void test_type_mac(void __unused **state)
{
	const unsigned char expected[ETH_ALEN] = {0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff};

	assert_int_equal(load_config("DebugMonitorDestination: aa:bb:cc:dd:ee:ff\n"), 0);
	assert_memory_equal(app_config.debug_monitor_destination, expected, ETH_ALEN);
}

static void test_type_ether_type(void __unused **state)
{
	/* EtherType is parsed as hexadecimal. */
	assert_int_equal(load_config("GenericL2EtherType: 88f7\n"), 0);
	assert_int_equal(app_config.classes[GENERICL2_FRAME_TYPE].ether_type, 0x88f7);

	assert_int_equal(load_config("GenericL2EtherType: 0xb62c\n"), 0);
	assert_int_equal(app_config.classes[GENERICL2_FRAME_TYPE].ether_type, 0xb62c);
}

static void test_type_security_mode(void __unused **state)
{
	assert_int_equal(load_config("TsnHighSecurityMode: none\n"), 0);
	assert_int_equal(app_config.classes[TSN_HIGH_FRAME_TYPE].security_mode, SECURITY_MODE_NONE);

	assert_int_equal(load_config("TsnHighSecurityMode: ao\n"), 0);
	assert_int_equal(app_config.classes[TSN_HIGH_FRAME_TYPE].security_mode, SECURITY_MODE_AO);

	assert_int_equal(load_config("TsnHighSecurityMode: AE\n"), 0);
	assert_int_equal(app_config.classes[TSN_HIGH_FRAME_TYPE].security_mode, SECURITY_MODE_AE);
}

static void test_type_security_algorithm(void __unused **state)
{
	assert_int_equal(load_config("TsnHighSecurityAlgorithm: aes256-gcm\n"), 0);
	assert_int_equal(app_config.classes[TSN_HIGH_FRAME_TYPE].security_algorithm,
			 SECURITY_ALGORITHM_AES256_GCM);

	assert_int_equal(load_config("TsnHighSecurityAlgorithm: aes128-gcm\n"), 0);
	assert_int_equal(app_config.classes[TSN_HIGH_FRAME_TYPE].security_algorithm,
			 SECURITY_ALGORITHM_AES128_GCM);

	assert_int_equal(load_config("TsnHighSecurityAlgorithm: chacha20-poly1305\n"), 0);
	assert_int_equal(app_config.classes[TSN_HIGH_FRAME_TYPE].security_algorithm,
			 SECURITY_ALGORITHM_CHACHA20_POLY1305);
}

static void test_type_cpu_list(void __unused **state)
{
	const struct traffic_class_config *conf = &app_config.classes[TSN_HIGH_FRAME_TYPE];

	/* Comma separated */
	assert_int_equal(load_config("TsnHighRxWorkloadThreadCpu: 1,2,3\n"), 0);
	assert_int_equal(conf->workload_thread_cpus_num, 3);
	assert_int_equal(conf->workload_thread_cpus[0], 1);
	assert_int_equal(conf->workload_thread_cpus[1], 2);
	assert_int_equal(conf->workload_thread_cpus[2], 3);

	/* Space separated */
	assert_int_equal(load_config("TsnHighRxWorkloadThreadCpu: 0 2 4\n"), 0);
	assert_int_equal(conf->workload_thread_cpus_num, 3);
	assert_int_equal(conf->workload_thread_cpus[0], 0);
	assert_int_equal(conf->workload_thread_cpus[1], 2);
	assert_int_equal(conf->workload_thread_cpus[2], 4);
}

static void test_type_clockid(void __unused **state)
{
	assert_int_equal(load_config("ApplicationClockId: CLOCK_TAI\n"), 0);
	assert_int_equal(app_config.application_clock_id, CLOCK_TAI);

	assert_int_equal(load_config("ApplicationClockId: CLOCK_MONOTONIC\n"), 0);
	assert_int_equal(app_config.application_clock_id, CLOCK_MONOTONIC);

	assert_int_equal(load_config("ApplicationClockId: CLOCK_REALTIME\n"), 0);
	assert_int_equal(app_config.application_clock_id, CLOCK_REALTIME);

	/*
	 * CLOCK_AUX<n> requires a valid base start time, otherwise the parser
	 * tries to query the (usually unconfigured) aux clock at the end.
	 */
	assert_int_equal(
		load_config("ApplicationBaseStartTimeNS: 5\nApplicationClockId: CLOCK_AUX0\n"), 0);
	assert_int_equal(app_config.application_clock_id, CLOCK_AUX + 0);
}

static void test_type_protocol_type(void __unused **state)
{
	assert_int_equal(load_config("GenericL2ProtocolType: L2\n"), 0);
	assert_int_equal(app_config.classes[GENERICL2_FRAME_TYPE].protocol_type,
			 GENERICL2_PROTOCOL_TYPE);

	assert_int_equal(load_config("GenericL2ProtocolType: EtherCAT\n"), 0);
	assert_int_equal(app_config.classes[GENERICL2_FRAME_TYPE].protocol_type,
			 ETHERCAT_PROTOCOL_TYPE);
}

static void test_type_socket_type(void __unused **state)
{
	const struct traffic_class_config *conf = &app_config.classes[TSN_HIGH_FRAME_TYPE];

	assert_int_equal(load_config("TsnHighSocketType: AF_PACKET\n"), 0);
	assert_int_equal(conf->socket_type, SOCKET_TYPE_AF_PACKET);

	assert_int_equal(load_config("TsnHighSocketType: AF_XDP\n"), 0);
	assert_int_equal(conf->socket_type, SOCKET_TYPE_AF_XDP);

	assert_int_equal(load_config("TsnHighSocketType: DPDK\n"), 0);
	assert_int_equal(conf->socket_type, SOCKET_TYPE_DPDK);
}

static void test_type_non_xdp_socket_type(void __unused **state)
{
	const struct traffic_class_config *conf = &app_config.classes[DCP_FRAME_TYPE];

	assert_int_equal(load_config("DcpSocketType: AF_PACKET\n"), 0);
	assert_int_equal(conf->socket_type, SOCKET_TYPE_AF_PACKET);
}

static void test_type_mem_options(void __unused **state)
{
	const struct traffic_class_config *conf = &app_config.classes[TSN_HIGH_FRAME_TYPE];
	struct xdp_mem_config resolved;

	/* Without XdpUnalignedMode, non-default chunk alignment stays aligned. */
	assert_int_equal(load_config("TsnHighMemChunkSize: 2K\n"
				     "TsnHighMemChunkAlignment: 4K\n"
				     "TsnHighMemBufferHeadroom: 64\n"
				     "TsnHighMemNumRxChunks: 512\n"
				     "TsnHighMemNumTxChunks: 256\n"
				     "TsnHighXdpNumRxDescs: 512\n"
				     "TsnHighXdpNumTxDescs: 256\n"
				     "TsnHighXdpNumFillDescs: 256\n"
				     "TsnHighXdpNumCompDescs: 128\n"),
			 0);
	assert_false(conf->xdp_unaligned_mode);
	assert_int_equal(conf->mem_chunk_size, 2048);
	assert_int_equal(conf->mem_chunk_alignment, 4096);
	assert_int_equal(conf->mem_buffer_headroom, 64);
	assert_int_equal(conf->mem_num_rx_chunks, 512);
	assert_int_equal(conf->mem_num_tx_chunks, 256);
	assert_int_equal(conf->xdp_num_rx_descs, 512);
	assert_int_equal(conf->xdp_num_tx_descs, 256);
	assert_int_equal(conf->xdp_num_fill_descs, 256);
	assert_int_equal(conf->xdp_num_comp_descs, 128);

	config_resolve_xdp_mem(conf, &resolved);
	assert_false(resolved.unaligned_chunks);
	assert_int_equal(resolved.xdp_num_rx_descs, 512);
	assert_int_equal(resolved.xdp_num_tx_descs, 256);
	assert_int_equal(resolved.xdp_num_fill_descs, 256);
	assert_int_equal(resolved.xdp_num_comp_descs, 128);

	assert_int_equal(load_config("TsnHighXdpUnalignedMode: true\n"), 0);
	assert_true(conf->xdp_unaligned_mode);
	config_resolve_xdp_mem(conf, &resolved);
	assert_true(resolved.unaligned_chunks);
}

/* ------------------------------------------------------------------------- */
/* Invalid values - one test per data type                                   */
/* ------------------------------------------------------------------------- */

static void test_invalid_bool(void __unused **state)
{
	assert_int_equal(load_config("TsnHighEnabled: maybe\n"), -EINVAL);
}

static void test_invalid_int(void __unused **state)
{
	assert_int_equal(load_config("TsnHighVid: notanumber\n"), -EINVAL);
	/* Trailing garbage is rejected */
	assert_int_equal(load_config("TsnHighVid: 100abc\n"), -EINVAL);
}

static void test_invalid_ulong(void __unused **state)
{
	assert_int_equal(load_config("TsnHighRxWorkloadSkipCount: foo\n"), -EINVAL);
}

static void test_invalid_time(void __unused **state)
{
	/* Unknown unit */
	assert_int_equal(load_config("ApplicationBaseCycleTimeNS: 5x\n"), -EINVAL);
	/* Not a number at all */
	assert_int_equal(load_config("ApplicationBaseCycleTimeNS: abc\n"), -EINVAL);
}

static void test_invalid_mac(void __unused **state)
{
	assert_int_equal(load_config("DebugMonitorDestination: zz:zz:zz:zz:zz:zz\n"), -EINVAL);
	assert_int_equal(load_config("DebugMonitorDestination: 11:22:33\n"), -EINVAL);
}

static void test_invalid_ether_type(void __unused **state)
{
	assert_int_equal(load_config("GenericL2EtherType: nothex\n"), -EINVAL);
}

static void test_invalid_security_mode(void __unused **state)
{
	assert_int_equal(load_config("TsnHighSecurityMode: bogus\n"), -EINVAL);
}

static void test_invalid_security_algorithm(void __unused **state)
{
	assert_int_equal(load_config("TsnHighSecurityAlgorithm: bogus\n"), -EINVAL);
}

static void test_invalid_cpu_list(void __unused **state)
{
	/* Negative CPUs are rejected */
	assert_int_equal(load_config("TsnHighRxWorkloadThreadCpu: -1\n"), -EINVAL);
}

static void test_invalid_clockid(void __unused **state)
{
	assert_int_equal(load_config("ApplicationClockId: CLOCK_FOO\n"), -EINVAL);
	/* Out of range aux clock */
	assert_int_equal(load_config("ApplicationClockId: CLOCK_AUX999\n"), -EINVAL);
}

static void test_invalid_protocol_type(void __unused **state)
{
	assert_int_equal(load_config("GenericL2ProtocolType: bogus\n"), -EINVAL);
}

static void test_invalid_log_level(void __unused **state)
{
	assert_int_equal(load_config("LogLevel: Warning\n"), 0);

	/* Unknown levels must not silently select the most verbose one. */
	assert_int_equal(load_config("LogLevel: Verbose\n"), -EINVAL);
	assert_int_equal(load_config("LogLevel: \"\"\n"), -EINVAL);

	/* The previous level is kept. */
	assert_int_equal(app_config.log_level, LOG_LEVEL_WARNING);
}

static void test_invalid_socket_type(void __unused **state)
{
	/* Setup defaults to even reach the socket checks in config_sanity_check() */
	assert_int_equal(config_set_defaults(false), 0);

	assert_int_equal(load_config("TsnHighSocketType: bogus\n"), -EINVAL);
	assert_int_equal(load_config("TsnHighSocketType: DPDK\n"), 0);
	assert_false(config_sanity_check(false));
}

/* Every option type has to print: the defaults set all of them, including the size options. */
static void test_print_values(void __unused **state)
{
	assert_int_equal(config_set_defaults(false), 0);
	config_print_values();
}

static void test_leading_whitespace_in_numbers(void __unused **state)
{
	const struct traffic_class_config *conf = &app_config.classes[TSN_HIGH_FRAME_TYPE];

	/* Quoted YAML scalars keep a leading tab or space: it is skipped, a minus sign behind it is
	 * still rejected (strtoull() would wrap it around). */
	assert_int_equal(load_config("TsnHighMemChunkSize: \"\t2048\"\n"), 0);
	assert_int_equal(conf->mem_chunk_size, 2048);
	assert_int_equal(load_config("TsnHighMemChunkSize: \" \t 4096\"\n"), 0);
	assert_int_equal(conf->mem_chunk_size, 4096);
	assert_int_equal(load_config("TsnHighMemChunkSize: \"\t-2048\"\n"), -EINVAL);
	assert_int_equal(load_config("TsnHighMemChunkSize: \" -2048\"\n"), -EINVAL);

	assert_int_equal(load_config("TsnHighRxWorkloadSkipCount: \"\t77\"\n"), 0);
	assert_int_equal(conf->rx_workload_skip_count, 77);
	assert_int_equal(load_config("TsnHighRxWorkloadSkipCount: \" \t5\"\n"), 0);
	assert_int_equal(conf->rx_workload_skip_count, 5);
	assert_int_equal(load_config("TsnHighRxWorkloadSkipCount: \"\t-5\"\n"), -EINVAL);
	assert_int_equal(load_config("TsnHighRxWorkloadSkipCount: \" -5\"\n"), -EINVAL);
}

static void test_invalid_mem_options(void __unused **state)
{
	assert_int_equal(load_config("TsnHighMemChunkSize: -2048\n"), -EINVAL);
	assert_int_equal(load_config("TsnHighMemChunkSize: 2X\n"), -EINVAL);
	assert_int_equal(load_config("TsnHighMemBufferAlignment: 64\n"), -ENOENT);
	assert_int_equal(load_config("TsnHighMaxBatchSize: 64\n"), -ENOENT);
	assert_int_equal(load_config("TsnHighMemRxRingSize: 512\n"), -ENOENT);
	assert_int_equal(load_config("DcpMemChunkSize: 2048\n"), -ENOENT);
	assert_int_equal(load_config("UdpHighMemChunkSize: 2048\n"), -ENOENT);
}

static void test_mem_sanity_checks(void __unused **state)
{
	const size_t page_size = mem_get_page_size();

	assert_int_equal(config_set_defaults(false), 0);
	assert_int_equal(app_config.classes[TSN_HIGH_FRAME_TYPE].mem_chunk_size, page_size);
	assert_int_equal(app_config.classes[TSN_HIGH_FRAME_TYPE].mem_chunk_alignment, page_size);
	assert_false(app_config.classes[TSN_HIGH_FRAME_TYPE].xdp_unaligned_mode);

	/* Non-power-of-2 chunk size is rejected */
	assert_int_equal(load_config("TsnHighMemChunkSize: 3072\n"), 0);
	assert_false(config_sanity_check(false));
	assert_int_equal(load_config("TsnHighMemChunkSize: 2048\n"), 0);
	assert_true(config_sanity_check(false));

	/* Chunk alignment must stay within [MemChunkSize, page_size] (0 is rejected) */
	assert_int_equal(load_config("TsnHighMemChunkAlignment: 0\n"), 0);
	assert_false(config_sanity_check(false));
	assert_int_equal(load_config("TsnHighMemChunkAlignment: 1024\n"), 0);
	assert_false(config_sanity_check(false));
	assert_int_equal(load_config("TsnHighMemChunkAlignment: 2048\n"), 0);
	assert_true(config_sanity_check(false));

	/* Headroom + XDP_PACKET_HEADROOM + FrameLength must fit in MemChunkSize (no wrap) */
#if SIZE_MAX == UINT64_MAX
	assert_int_equal(load_config("TsnHighMemBufferHeadroom: 18446744073709551615\n"), 0);
	assert_false(config_sanity_check(false));
#endif
	assert_int_equal(load_config("TsnHighMemBufferHeadroom: 1900\n"), 0);
	assert_false(config_sanity_check(false));
	assert_int_equal(load_config("TsnHighMemBufferHeadroom: 64\n"), 0);
	assert_true(config_sanity_check(false));

	/* Explicit XdpUnalignedMode passes with AF_XDP */
	assert_int_equal(load_config("TsnHighXdpUnalignedMode: true\n"), 0);
	assert_true(config_sanity_check(false));

	/* MemNumRxChunks < XdpNumFillDescs is rejected, even when XdpNumRxDescs is valid */
	assert_int_equal(load_config("TsnHighMemNumRxChunks: 256\n"
				     "TsnHighXdpNumRxDescs: 256\n"
				     "TsnHighXdpNumFillDescs: 512\n"),
			 0);
	assert_false(config_sanity_check(false));
	assert_int_equal(load_config("TsnHighXdpNumFillDescs: 256\n"), 0);
	assert_true(config_sanity_check(false));

	/* AF_PACKET rejects AF_XDP-only Xdp* / Mem* overrides */
	assert_int_equal(load_config("TsnHighSocketType: AF_PACKET\n"), 0);
	assert_false(config_sanity_check(false));
}

/*
 * Without any Mem* / XdpNum*Descs / XdpUnalignedMode option the UMEM layout has to be the one
 * which was hardcoded before the options became configurable: 4096 Rx and 4096 Tx chunks of one
 * page each, 4096 descriptors on every ring, aligned chunks, no headroom. Existing configurations
 * rely on this.
 */
static void test_mem_defaults_match_legacy_layout(void __unused **state)
{
	const enum stat_frame_type types[] = {TSN_HIGH_FRAME_TYPE, TSN_LOW_FRAME_TYPE,
					      RTC_FRAME_TYPE};
	const size_t page_size = mem_get_page_size();
	struct xdp_mem_config resolved;
	size_t i;

	assert_int_equal(config_set_defaults(false), 0);

	for (i = 0; i < ARRAY_SIZE(types); i++) {
		config_resolve_xdp_mem(&app_config.classes[types[i]], &resolved);

		assert_int_equal(resolved.num_rx_chunks, 4096);
		assert_int_equal(resolved.num_tx_chunks, 4096);
		assert_int_equal(resolved.xdp_num_rx_descs, 4096);
		assert_int_equal(resolved.xdp_num_tx_descs, 4096);
		assert_int_equal(resolved.xdp_num_fill_descs, 4096);
		assert_int_equal(resolved.xdp_num_comp_descs, 4096);
		assert_int_equal(resolved.chunk_size, page_size);
		assert_int_equal(resolved.chunk_alignment, page_size);
		assert_int_equal(resolved.buffer_headroom, 0);
		assert_false(resolved.unaligned_chunks);
	}
}

static const char *const rt_classes[] = {"TsnHigh", "TsnLow", "Rtc", "GenericL2"};
#define NUM_RT ARRAY_SIZE(rt_classes)

static int load_opt(const char *cls, const char *opt, const char *val)
{
	char yaml[160];

	snprintf(yaml, sizeof(yaml), "%s%s: %s\n", cls, opt, val);
	return load_config(yaml);
}

static int load_optz(const char *cls, const char *opt, size_t val)
{
	char num[32];

	snprintf(num, sizeof(num), "%zu", val);
	return load_opt(cls, opt, num);
}

static void fresh(bool mirror, const char *cls)
{
	teardown(NULL);
	setup(NULL);
	assert_int_equal(config_set_defaults(mirror), 0);
	if (!strcmp(cls, "GenericL2"))
		assert_int_equal(load_opt(cls, "SocketType", "AF_XDP"), 0);
	assert_true(config_sanity_check(mirror));
}

static void test_mem_chunk_size_alignment_bounds_all_classes(void __unused **state)
{
	const size_t page = mem_get_page_size();
	size_t i;

	for (i = 0; i < NUM_RT; i++) {
		const char *c = rt_classes[i];

		fresh(false, c);

		/* chunk size: below min, at min, page, above page */
		assert_int_equal(load_optz(c, "MemChunkSize", 1024), 0);
		assert_false(config_sanity_check(false));
		assert_int_equal(load_optz(c, "MemChunkSize", 2048), 0);
		assert_true(config_sanity_check(false));
		assert_int_equal(load_optz(c, "MemChunkSize", page), 0);
		assert_true(config_sanity_check(false));
		assert_int_equal(load_optz(c, "MemChunkSize", page * 2), 0);
		assert_false(config_sanity_check(false));
		assert_int_equal(load_optz(c, "MemChunkSize", 0), 0);
		assert_false(config_sanity_check(false));
		assert_int_equal(load_optz(c, "MemChunkSize", page), 0);

		/* alignment: page * 2 and non power of 2 rejected, == chunk size accepted */
		assert_int_equal(load_optz(c, "MemChunkAlignment", page * 2), 0);
		assert_false(config_sanity_check(false));
		assert_int_equal(load_optz(c, "MemChunkSize", 2048), 0);
		assert_int_equal(load_optz(c, "MemChunkAlignment", 3072), 0);
		assert_false(config_sanity_check(false));
		assert_int_equal(load_optz(c, "MemChunkAlignment", 2048), 0);
		assert_true(config_sanity_check(false));
	}
	teardown(NULL);
	setup(NULL);
}

static void test_mem_frame_headroom_vs_chunk_boundaries(void __unused **state)
{
	const size_t page = mem_get_page_size();
	size_t i;

	for (i = 0; i < NUM_RT; i++) {
		const char *c = rt_classes[i];

		fresh(false, c);

		/* default chunk (page): FrameLength limit is page - XDP_PACKET_HEADROOM (256) */
		assert_int_equal(load_optz(c, "FrameLength", page - 256), 0);
		assert_true(config_sanity_check(false));
		assert_int_equal(load_optz(c, "FrameLength", page - 255), 0);
		assert_false(config_sanity_check(false));

		/* chunk 2048 */
		assert_int_equal(load_optz(c, "MemChunkSize", 2048), 0);
		assert_int_equal(load_optz(c, "MemChunkAlignment", 2048), 0);
		assert_int_equal(load_optz(c, "FrameLength", 2048 - 256), 0);
		assert_true(config_sanity_check(false));
		assert_int_equal(load_optz(c, "FrameLength", 2048 - 255), 0);
		assert_false(config_sanity_check(false));
		assert_int_equal(load_optz(c, "FrameLength", 2048), 0);
		assert_false(config_sanity_check(false));
		assert_int_equal(load_optz(c, "FrameLength", 2049), 0);
		assert_false(config_sanity_check(false));

		/* headroom limit: 2048 - 256 - 128 */
		assert_int_equal(load_optz(c, "FrameLength", 128), 0);
		assert_int_equal(load_optz(c, "MemBufferHeadroom", 1664), 0);
		assert_true(config_sanity_check(false));
		assert_int_equal(load_optz(c, "MemBufferHeadroom", 1665), 0);
		assert_false(config_sanity_check(false));
		assert_int_equal(load_optz(c, "MemBufferHeadroom", 2048), 0);
		assert_false(config_sanity_check(false));
		assert_int_equal(load_optz(c, "MemBufferHeadroom", 2049), 0);
		assert_false(config_sanity_check(false));
	}
	teardown(NULL);
	setup(NULL);
}

static void test_mem_tx_metadata_headroom(void __unused **state)
{
	struct xdp_mem_config resolved;

	if (!config_have_xdp_tx_time())
		return;

	fresh(false, "TsnHigh");
	assert_int_equal(load_opt("TsnHigh", "TxTimeEnabled", "true"), 0);
	config_resolve_xdp_mem(&app_config.classes[TSN_HIGH_FRAME_TYPE], &resolved);
	assert_int_equal(resolved.tx_metadata_len, 24);
	assert_true(config_sanity_check(false));

	assert_int_equal(load_optz("TsnHigh", "MemChunkSize", 2048), 0);
	assert_int_equal(load_optz("TsnHigh", "MemChunkAlignment", 2048), 0);
	/* meta (32) > chunk - headroom (16) */
	assert_int_equal(load_optz("TsnHigh", "MemBufferHeadroom", 2048 - 16), 0);
	assert_false(config_sanity_check(false));
	/* meta (24) == chunk - headroom (24): passes the first rule, caught by the frame rule */
	assert_int_equal(load_optz("TsnHigh", "MemBufferHeadroom", 2048 - 24), 0);
	assert_false(config_sanity_check(false));
	assert_int_equal(load_optz("TsnHigh", "MemBufferHeadroom", 1664), 0);
	assert_true(config_sanity_check(false));
	assert_int_equal(load_optz("TsnHigh", "MemBufferHeadroom", 1665), 0);
	assert_false(config_sanity_check(false));
}

static void test_mem_ring_descs_validation(void __unused **state)
{
	size_t i;

	for (i = 0; i < NUM_RT; i++) {
		const char *c = rt_classes[i];
		static const char *const ring[] = {"XdpNumRxDescs", "XdpNumTxDescs",
						   "XdpNumFillDescs", "XdpNumCompDescs"};
		size_t r;

		for (r = 0; r < ARRAY_SIZE(ring); r++) {
			fresh(false, c);
			assert_int_equal(load_optz(c, ring[r], 3), 0);
			assert_false(config_sanity_check(false));
			assert_int_equal(load_optz(c, ring[r], 0), 0);
			assert_true(config_sanity_check(false));
#if SIZE_MAX == UINT64_MAX
			assert_int_equal(load_optz(c, ring[r], (size_t)1 << 32), 0);
			assert_false(config_sanity_check(false));
#endif
			assert_int_equal(load_optz(c, ring[r], 1024), 0);
			assert_true(config_sanity_check(false));
		}
	}
	teardown(NULL);
	setup(NULL);

	/* 2^31 is the largest accepted ring size */
	fresh(false, "TsnHigh");
	assert_int_equal(load_optz("TsnHigh", "XdpNumRxDescs", (size_t)1 << 31), 0);
	assert_true(config_sanity_check(false));
	assert_int_equal(load_optz("TsnHigh", "XdpNumRxDescs", 0), 0);

	/* Fill ring larger than the Rx chunks (default 4096) */
	assert_int_equal(load_optz("TsnHigh", "XdpNumFillDescs", 4096), 0);
	assert_true(config_sanity_check(false));
	assert_int_equal(load_optz("TsnHigh", "XdpNumFillDescs", 8192), 0);
	assert_false(config_sanity_check(false));
}

static void test_mem_chunks_vs_frames_per_cycle(void __unused **state)
{
	int m;

	for (m = 0; m <= 1; m++) {
		const bool mirror = m;

		fresh(mirror, "TsnHigh");
		assert_int_equal(load_opt("TsnHigh", "Enabled", "true"), 0);
		assert_int_equal(load_optz("TsnHigh", "NumFramesPerCycle", 32), 0);
		assert_true(config_sanity_check(mirror));

		/* Rx side applies to both reference and mirror */
		assert_int_equal(load_optz("TsnHigh", "MemNumRxChunks", 31), 0);
		assert_false(config_sanity_check(mirror));
		assert_int_equal(load_optz("TsnHigh", "MemNumRxChunks", 32), 0);
		assert_true(config_sanity_check(mirror));

		/*
		 * The Tx and completion rings have to hold the frames of a cycle for the reference
		 * and for the mirror (it re-transmits the received frames through them). 31 Tx
		 * chunks derive a Tx ring of 16.
		 */
		assert_int_equal(load_optz("TsnHigh", "MemNumTxChunks", 31), 0);
		assert_false(config_sanity_check(mirror));
		assert_int_equal(load_optz("TsnHigh", "MemNumTxChunks", 32), 0);
		assert_true(config_sanity_check(mirror));
		assert_int_equal(load_optz("TsnHigh", "XdpNumTxDescs", 16), 0);
		assert_false(config_sanity_check(mirror));
		assert_int_equal(load_optz("TsnHigh", "XdpNumTxDescs", 32), 0);
		assert_true(config_sanity_check(mirror));
		assert_int_equal(load_optz("TsnHigh", "XdpNumCompDescs", 16), 0);
		assert_false(config_sanity_check(mirror));
		assert_int_equal(load_optz("TsnHigh", "XdpNumCompDescs", 32), 0);
		assert_true(config_sanity_check(mirror));

		/* A disabled class is not checked */
		assert_int_equal(load_opt("TsnHigh", "Enabled", "false"), 0);
		assert_int_equal(load_optz("TsnHigh", "MemNumRxChunks", 8), 0);
		assert_int_equal(load_optz("TsnHigh", "XdpNumFillDescs", 8), 0);
		assert_true(config_sanity_check(mirror));
	}
	teardown(NULL);
	setup(NULL);
}

static void test_mem_derived_rings_checked_against_frames(void __unused **state)
{
	struct xdp_mem_config resolved;

	/* The derived Rx ring (largest power of 2 <= chunks) is checked, not only explicit ones. */
	fresh(false, "TsnHigh");
	assert_int_equal(load_opt("TsnHigh", "Enabled", "true"), 0);
	assert_int_equal(load_optz("TsnHigh", "NumFramesPerCycle", 40), 0);
	assert_int_equal(load_optz("TsnHigh", "MemNumRxChunks", 40), 0);
	config_resolve_xdp_mem(&app_config.classes[TSN_HIGH_FRAME_TYPE], &resolved);
	assert_int_equal(resolved.xdp_num_rx_descs, 32);
	assert_false(config_sanity_check(false));

	/* Explicit Rx and Fill rings of 64 need 64 Rx chunks. */
	assert_int_equal(load_optz("TsnHigh", "XdpNumRxDescs", 64), 0);
	assert_int_equal(load_optz("TsnHigh", "XdpNumFillDescs", 64), 0);
	assert_false(config_sanity_check(false));
	assert_int_equal(load_optz("TsnHigh", "MemNumRxChunks", 64), 0);
	assert_true(config_sanity_check(false));

	/* Explicit Rx and Fill rings smaller than the frames per cycle */
	assert_int_equal(load_optz("TsnHigh", "XdpNumRxDescs", 32), 0);
	assert_false(config_sanity_check(false));
	assert_int_equal(load_optz("TsnHigh", "XdpNumRxDescs", 64), 0);
	assert_int_equal(load_optz("TsnHigh", "XdpNumFillDescs", 32), 0);
	assert_false(config_sanity_check(false));

	/* The resolved default of 4096 is checked against the frames per cycle as well. */
	fresh(false, "TsnHigh");
	assert_int_equal(load_opt("TsnHigh", "Enabled", "true"), 0);
	assert_int_equal(load_optz("TsnHigh", "NumFramesPerCycle", 4096), 0);
	assert_true(config_sanity_check(false));
	assert_int_equal(load_optz("TsnHigh", "NumFramesPerCycle", 4097), 0);
	assert_false(config_sanity_check(false));
	teardown(NULL);
	setup(NULL);
}

static void test_mem_tx_chunks_cover_tx_ring(void __unused **state)
{
	struct xdp_mem_config resolved;

	fresh(false, "TsnHigh");
	assert_int_equal(load_opt("TsnHigh", "Enabled", "true"), 0);

	/* A Tx ring holding more entries than there are Tx chunks would reuse queued chunks. */
	assert_int_equal(load_optz("TsnHigh", "MemNumTxChunks", 64), 0);
	assert_int_equal(load_optz("TsnHigh", "XdpNumTxDescs", 128), 0);
	assert_false(config_sanity_check(false));
	assert_int_equal(load_optz("TsnHigh", "XdpNumTxDescs", 64), 0);
	assert_true(config_sanity_check(false));
	assert_int_equal(load_optz("TsnHigh", "XdpNumTxDescs", 32), 0);
	assert_true(config_sanity_check(false));

	/* Derived Tx and completion rings are the largest power of 2 not above the chunk count. */
	assert_int_equal(load_optz("TsnHigh", "XdpNumTxDescs", 0), 0);
	assert_int_equal(load_optz("TsnHigh", "MemNumTxChunks", 100), 0);
	config_resolve_xdp_mem(&app_config.classes[TSN_HIGH_FRAME_TYPE], &resolved);
	assert_int_equal(resolved.xdp_num_tx_descs, 64);
	assert_int_equal(resolved.xdp_num_comp_descs, 64);
	assert_true(config_sanity_check(false));

	/* MemNumTxChunks defaults to 4096: a larger Tx ring needs chunks of its own. */
	assert_int_equal(load_optz("TsnHigh", "MemNumTxChunks", 0), 0);
	assert_int_equal(load_optz("TsnHigh", "XdpNumTxDescs", 8192), 0);
	config_resolve_xdp_mem(&app_config.classes[TSN_HIGH_FRAME_TYPE], &resolved);
	assert_int_equal(resolved.num_tx_chunks, 4096);
	assert_false(config_sanity_check(false));
	assert_int_equal(load_optz("TsnHigh", "MemNumTxChunks", 8192), 0);
	assert_true(config_sanity_check(false));

	/* The mirror re-transmits the Rx chunks: its Tx chunks are not used and not checked. */
	fresh(true, "TsnHigh");
	assert_int_equal(load_opt("TsnHigh", "Enabled", "true"), 0);
	assert_int_equal(load_optz("TsnHigh", "MemNumTxChunks", 8), 0);
	assert_int_equal(load_optz("TsnHigh", "XdpNumTxDescs", 64), 0);
	assert_int_equal(load_optz("TsnHigh", "XdpNumCompDescs", 64), 0);
	assert_true(config_sanity_check(true));
	/* ... but its Tx ring has to hold the frames of a cycle. */
	assert_int_equal(load_optz("TsnHigh", "NumFramesPerCycle", 65), 0);
	assert_false(config_sanity_check(true));
	teardown(NULL);
	setup(NULL);
}

static void test_mem_headroom_not_cache_line_aligned(void __unused **state)
{
	/* Documents the current behaviour: only the Tx data offset is rounded to a cache line. */
	fresh(true, "TsnHigh");
	assert_int_equal(load_optz("TsnHigh", "MemBufferHeadroom", 13), 0);
	assert_true(config_sanity_check(true));
	teardown(NULL);
	setup(NULL);
}

static void test_mem_overflow_and_negative_counts(void __unused **state)
{
#if SIZE_MAX == UINT64_MAX
	fresh(false, "TsnHigh");
	/* Explicit rings so that only the chunk counts can reject */
	assert_int_equal(load_optz("TsnHigh", "XdpNumRxDescs", 4096), 0);
	assert_int_equal(load_optz("TsnHigh", "XdpNumFillDescs", 4096), 0);
	assert_int_equal(load_opt("TsnHigh", "MemNumRxChunks", "18446744073709551615"), 0);
	assert_int_equal(load_optz("TsnHigh", "MemNumTxChunks", 1), 0);
	assert_false(config_sanity_check(false));

	/* next power of two of the Tx chunks does not fit -> derived Tx ring is 0 */
	fresh(false, "TsnHigh");
	assert_int_equal(load_opt("TsnHigh", "MemNumTxChunks", "9223372036854775809"), 0);
	assert_false(config_sanity_check(false));

#endif
}

static void test_mem_negative_sizes_rejected(void __unused **state)
{
	/* strtoull() wraps negative numbers: they must be rejected by the parser. */
	fresh(false, "TsnHigh");
	assert_int_equal(load_opt("TsnHigh", "XdpNumRxDescs", "-1"), -EINVAL);
	assert_int_equal(load_opt("TsnHigh", "MemNumRxChunks", "-1"), -EINVAL);
	assert_int_equal(load_opt("TsnHigh", "MemNumTxChunks", "\" -8\""), -EINVAL);
	assert_int_equal(load_opt("TsnHigh", "NumFramesPerCycle", "-1"), -EINVAL);
	assert_int_equal(load_opt("TsnHigh", "FrameLength", "-128"), -EINVAL);
	assert_true(config_sanity_check(false));
	teardown(NULL);
	setup(NULL);
}

static void test_mem_resolve_all_branches(void __unused **state)
{
	const size_t page = mem_get_page_size();
	struct traffic_class_config conf;
	struct xdp_mem_config r;

	memset(&conf, 0, sizeof(conf));
	config_resolve_xdp_mem(&conf, &r);
	assert_int_equal(r.chunk_size, page);
	assert_int_equal(r.chunk_alignment, page);
	assert_int_equal(r.num_rx_chunks, 4096);
	assert_int_equal(r.num_tx_chunks, 4096);
	assert_int_equal(r.xdp_num_rx_descs, 4096);
	assert_int_equal(r.xdp_num_fill_descs, 4096);
	assert_int_equal(r.xdp_num_tx_descs, 4096);
	assert_int_equal(r.xdp_num_comp_descs, 4096);

	conf.mem_num_rx_chunks = 1000;
	config_resolve_xdp_mem(&conf, &r);
	assert_int_equal(r.xdp_num_rx_descs, 512);
	assert_int_equal(r.xdp_num_fill_descs, 512);
	conf.xdp_num_rx_descs = 128;
	config_resolve_xdp_mem(&conf, &r);
	assert_int_equal(r.xdp_num_rx_descs, 128);
	assert_int_equal(r.xdp_num_fill_descs, 128);
	conf.xdp_num_rx_descs = 1024;
	config_resolve_xdp_mem(&conf, &r);
	assert_int_equal(r.xdp_num_rx_descs, 1024);
	assert_int_equal(r.xdp_num_fill_descs, 512); /* capped */

	memset(&conf, 0, sizeof(conf));
	conf.mem_num_tx_chunks = 100;
	config_resolve_xdp_mem(&conf, &r);
	assert_int_equal(r.num_tx_chunks, 100);
	assert_int_equal(r.xdp_num_tx_descs, 64);
	assert_int_equal(r.xdp_num_comp_descs, 64);
	conf.xdp_num_tx_descs = 256;
	conf.xdp_num_comp_descs = 64;
	config_resolve_xdp_mem(&conf, &r);
	assert_int_equal(r.xdp_num_tx_descs, 256);
	assert_int_equal(r.xdp_num_comp_descs, 64);

	memset(&conf, 0, sizeof(conf));
	conf.xdp_num_tx_descs = 512;
	config_resolve_xdp_mem(&conf, &r);
	assert_int_equal(r.num_tx_chunks, 4096); /* independent of the Tx ring */
	assert_int_equal(r.xdp_num_tx_descs, 512);
	assert_int_equal(r.xdp_num_comp_descs, 512);

	conf.xdp_unaligned_mode = true;
	conf.mem_buffer_headroom = 64;
	config_resolve_xdp_mem(&conf, &r);
	assert_true(r.unaligned_chunks);
	assert_int_equal(r.buffer_headroom, 64);

	if (config_have_xdp_tx_time()) {
		conf.tx_time_enabled = true;
		config_resolve_xdp_mem(&conf, &r);
		assert_int_equal(r.tx_metadata_len, 24);
	}
}

static void test_mem_size_parser(void __unused **state)
{
	const struct traffic_class_config *conf = &app_config.classes[TSN_HIGH_FRAME_TYPE];
	static const struct {
		const char *s;
		size_t v;
	} ok[] = {{"2k", 2048},          {"2KB", 2048},
		  {"2kiB", 2048},        {"1M", 1048576},
		  {"1mb", 1048576},      {"1MiB", 1048576},
		  {"\" 2048\"", 2048},   {"0", 0},
		  {"+64", 64},           {"1G", 1073741824UL},
		  {"1gb", 1073741824UL}, {"1GiB", 1073741824UL}};
	size_t i;

	for (i = 0; i < ARRAY_SIZE(ok); i++) {
		assert_int_equal(load_opt("TsnHigh", "MemChunkSize", ok[i].s), 0);
		assert_int_equal(conf->mem_chunk_size, ok[i].v);
	}

	assert_int_equal(load_opt("TsnHigh", "MemChunkSize", "K"), -EINVAL);
	assert_int_equal(load_opt("TsnHigh", "MemChunkSize", "2 K"), -EINVAL);
	assert_int_equal(load_opt("TsnHigh", "MemChunkSize", "\" -2048\""), -EINVAL);
	assert_int_equal(load_opt("TsnHigh", "MemChunkSize", "99999999999999999999"), -EINVAL);
	assert_int_equal(load_opt("TsnHigh", "MemChunkSize", "18446744073709551615K"), -EINVAL);
	assert_int_equal(load_opt("TsnHigh", "MemChunkSize", "17592186044416G"),
			 -EINVAL); /* 2^44 G */
}

static void test_mem_per_option_af_packet_rejected(void __unused **state)
{
	static const struct {
		const char *opt;
		const char *val;
	} ov[] = {{"XdpUnalignedMode", "true"},  {"XdpNumRxDescs", "1"},
		  {"XdpNumTxDescs", "1"},        {"XdpNumFillDescs", "1"},
		  {"XdpNumCompDescs", "1"},      {"MemChunkSize", "2048"},
		  {"MemChunkAlignment", "2048"}, {"MemBufferHeadroom", "1"},
		  {"MemNumRxChunks", "1"},       {"MemNumTxChunks", "1"}};
	const size_t page = mem_get_page_size();
	size_t i, o;

	for (i = 0; i < NUM_RT; i++) {
		for (o = 0; o < ARRAY_SIZE(ov); o++) {
			fresh(false, rt_classes[i]);
			assert_int_equal(load_opt(rt_classes[i], "SocketType", "AF_PACKET"), 0);
			assert_true(config_sanity_check(false));
			assert_int_equal(load_opt(rt_classes[i], ov[o].opt, ov[o].val), 0);
			assert_false(config_sanity_check(false));
		}
		/* explicit value equal to the default is not an override */
		fresh(false, rt_classes[i]);
		assert_int_equal(load_opt(rt_classes[i], "SocketType", "AF_PACKET"), 0);
		assert_int_equal(load_optz(rt_classes[i], "MemChunkSize", page), 0);
		assert_int_equal(load_optz(rt_classes[i], "MemChunkAlignment", page), 0);
		assert_true(config_sanity_check(false));
		/* the same options are ok with AF_XDP */
		fresh(false, rt_classes[i]);
		assert_int_equal(load_opt(rt_classes[i], "XdpUnalignedMode", "true"), 0);
		assert_true(config_sanity_check(false));
	}
	teardown(NULL);
	setup(NULL);

	/* classes outside of TC_RT do not know the options */
	assert_int_equal(load_opt("Rta", "MemChunkSize", "2048"), -ENOENT);
	assert_int_equal(load_opt("Rta", "XdpNumRxDescs", "16"), -ENOENT);
	assert_int_equal(load_opt("Rta", "XdpUnalignedMode", "true"), -ENOENT);
	assert_int_equal(load_opt("Lldp", "XdpNumTxDescs", "16"), -ENOENT);
	assert_int_equal(load_opt("UdpLow", "MemNumRxChunks", "16"), -ENOENT);
	assert_int_equal(load_opt("Dcp", "MemBufferHeadroom", "64"), -ENOENT);
	assert_int_equal(load_opt("UdpHigh", "XdpUnalignedMode", "true"), -ENOENT);
}

static void test_mem_tx_metadata_len(void __unused **state)
{
	struct traffic_class_config conf;
	struct xdp_mem_config r;
	const bool have_meta = config_have_xdp_tx_time() || config_have_tx_timestamp();

	memset(&conf, 0, sizeof(conf));

	/* Neither Tx launch time nor Tx HW timestamp: no metadata in front of the frames. */
	config_resolve_xdp_mem(&conf, &r);
	assert_int_equal(r.tx_metadata_len, 0);

	/* struct xsk_tx_metadata (24 bytes) for either feature, when the build supports it. */
	conf.tx_time_enabled = true;
	config_resolve_xdp_mem(&conf, &r);
	assert_int_equal(r.tx_metadata_len, config_have_xdp_tx_time() ? 24 : 0);

	conf.tx_time_enabled = false;
	conf.tx_hwtstamp_enabled = true;
	config_resolve_xdp_mem(&conf, &r);
	assert_int_equal(r.tx_metadata_len, have_meta ? 24 : 0);

	conf.tx_time_enabled = true;
	config_resolve_xdp_mem(&conf, &r);
	assert_int_equal(r.tx_metadata_len, have_meta ? 24 : 0);

	/* Launch time exists for TsnHigh, TsnLow and GenericL2 only. */
	assert_int_equal(load_opt("Rtc", "TxTimeEnabled", "true"), -ENOENT);
	assert_int_equal(load_opt("Rtc", "TxTimeStampEnabled", "true"), 0);
	assert_int_equal(load_opt("TsnLow", "TxTimeEnabled", "true"), 0);
}

static void test_mem_tx_metadata_changes_layout(void __unused **state)
{
	struct xdp_mem_config r;
	size_t i;

	if (!config_have_xdp_tx_time())
		return;

	/* Launch time on all the classes that have it, with and without headroom. */
	for (i = 0; i < 2; i++) {
		const char *c = rt_classes[i];

		fresh(false, c);
		assert_int_equal(load_opt(c, "Enabled", "true"), 0);
		assert_int_equal(load_opt(c, "TxTimeEnabled", "true"), 0);
		assert_true(config_sanity_check(false));

		assert_int_equal(load_opt(c, "XdpUnalignedMode", "true"), 0);
		assert_int_equal(load_optz(c, "MemChunkSize", 2048), 0);
		assert_int_equal(load_optz(c, "MemChunkAlignment", 2048), 0);
		assert_int_equal(load_optz(c, "MemBufferHeadroom", 64), 0);
		assert_true(config_sanity_check(false));
		config_resolve_xdp_mem(
			&app_config.classes[i == 0 ? TSN_HIGH_FRAME_TYPE : TSN_LOW_FRAME_TYPE], &r);
		assert_true(r.unaligned_chunks);
		assert_int_equal(r.buffer_headroom, 64);
		assert_int_equal(r.tx_metadata_len, 24);
	}

	/* Headroom plus metadata may not fill the chunk: 2008 + 24 + 64 bytes left is too much. */
	assert_int_equal(load_optz("TsnLow", "MemBufferHeadroom", 2048 - 24), 0);
	assert_false(config_sanity_check(false));
	teardown(NULL);
	setup(NULL);
}

static void test_mem_small_frames(void __unused **state)
{
	/*
	 * Smallest frame: VLAN Ethernet header (18) + frame id (2) + meta data (16) + the payload
	 * pattern (default "Payload! :-)": 12 bytes).
	 */
	const size_t min_frame = 18 + 2 + 16 + strlen("Payload! :-)");
	size_t i;

	for (i = 0; i < 3; i++) {
		const char *c = rt_classes[i];

		fresh(false, c);
		assert_int_equal(load_opt(c, "Enabled", "true"), 0);

		assert_int_equal(load_optz(c, "FrameLength", 64), 0);
		assert_true(config_sanity_check(false));
		assert_int_equal(load_optz(c, "FrameLength", min_frame), 0);
		assert_true(config_sanity_check(false));
		assert_int_equal(load_optz(c, "FrameLength", min_frame - 1), 0);
		assert_false(config_sanity_check(false));

		/* 64 byte frames with small chunks, headroom and small rings. */
		assert_int_equal(load_optz(c, "FrameLength", 64), 0);
		assert_int_equal(load_opt(c, "XdpUnalignedMode", "true"), 0);
		assert_int_equal(load_optz(c, "MemChunkSize", 2048), 0);
		assert_int_equal(load_optz(c, "MemChunkAlignment", 2048), 0);
		assert_int_equal(load_optz(c, "MemBufferHeadroom", 64), 0);
		assert_int_equal(load_optz(c, "NumFramesPerCycle", 32), 0);
		assert_int_equal(load_optz(c, "XdpNumRxDescs", 256), 0);
		assert_int_equal(load_optz(c, "XdpNumFillDescs", 256), 0);
		assert_int_equal(load_optz(c, "MemNumRxChunks", 256), 0);
		assert_int_equal(load_optz(c, "MemNumTxChunks", 64), 0);
		assert_int_equal(load_optz(c, "XdpNumTxDescs", 64), 0);
		assert_int_equal(load_optz(c, "XdpNumCompDescs", 64), 0);
		assert_true(config_sanity_check(false));
	}
	teardown(NULL);
	setup(NULL);
}

static void test_mem_skb_and_copy_mode_flags(void __unused **state)
{
	size_t i;

	/*
	 * Skb (generic XDP) and copy mode use the UMEM like the zero-copy mode does: the memory
	 * options are accepted for them as well.
	 */
	for (i = 0; i < NUM_RT; i++) {
		const char *c = rt_classes[i];

		fresh(false, c);
		assert_int_equal(load_opt(c, "XdpSkbMode", "true"), 0);
		assert_int_equal(load_opt(c, "XdpZcMode", "false"), 0);
		assert_int_equal(load_opt(c, "XdpBusyPollMode", "false"), 0);
		assert_int_equal(load_opt(c, "XdpUnalignedMode", "true"), 0);
		assert_int_equal(load_optz(c, "MemChunkSize", 2048), 0);
		assert_int_equal(load_optz(c, "MemChunkAlignment", 2048), 0);
		assert_int_equal(load_optz(c, "MemBufferHeadroom", 64), 0);
		assert_true(config_sanity_check(false));

		/* copy mode: native XDP, no zero copy */
		assert_int_equal(load_opt(c, "XdpSkbMode", "false"), 0);
		assert_true(config_sanity_check(false));
	}
	teardown(NULL);
	setup(NULL);
}

static void test_mem_simulated_page_sizes(void __unused **state)
{
	static const long page_sizes[] = {4096, 16384, 65536};
	size_t i;

	for (i = 0; i < ARRAY_SIZE(page_sizes); i++) {
		const size_t page = page_sizes[i];
		struct xdp_mem_config r;

		test_set_page_size(page_sizes[i]);
		fresh(false, "TsnHigh");
		assert_int_equal(mem_get_page_size(), page);

		/* The default chunk size and alignment are the page size. */
		assert_int_equal(app_config.classes[TSN_HIGH_FRAME_TYPE].mem_chunk_size, page);
		assert_int_equal(app_config.classes[TSN_HIGH_FRAME_TYPE].mem_chunk_alignment, page);
		config_resolve_xdp_mem(&app_config.classes[TSN_HIGH_FRAME_TYPE], &r);
		assert_int_equal(r.chunk_size, page);
		assert_int_equal(r.chunk_alignment, page);

		/* Chunk sizes between the minimum and the page size, powers of 2 only. */
		assert_int_equal(load_optz("TsnHigh", "MemChunkSize", page * 2), 0);
		assert_false(config_sanity_check(false));
		assert_int_equal(load_optz("TsnHigh", "MemChunkSize", page / 2), 0);
		assert_true(config_sanity_check(false));
		assert_int_equal(load_optz("TsnHigh", "MemChunkSize", page / 2 + 1024), 0);
		assert_false(config_sanity_check(false));
		assert_int_equal(load_optz("TsnHigh", "MemChunkSize", page / 2), 0);

		/* The alignment is a power of 2 between the chunk size and the page size. */
		assert_int_equal(load_optz("TsnHigh", "MemChunkAlignment", page / 2), 0);
		assert_true(config_sanity_check(false));
		assert_int_equal(load_optz("TsnHigh", "MemChunkAlignment", page / 4), 0);
		assert_false(config_sanity_check(false));
		assert_int_equal(load_optz("TsnHigh", "MemChunkAlignment", page * 2), 0);
		assert_false(config_sanity_check(false));
		assert_int_equal(load_optz("TsnHigh", "MemChunkSize", 2048), 0);
		assert_int_equal(load_optz("TsnHigh", "MemChunkAlignment", page), 0);
		assert_true(config_sanity_check(false));
	}

	test_set_page_size(0);
	fresh(false, "TsnHigh");
	assert_int_equal(app_config.classes[TSN_HIGH_FRAME_TYPE].mem_chunk_size,
			 (size_t)sysconf(_SC_PAGE_SIZE));
	teardown(NULL);
	setup(NULL);
}

/* ------------------------------------------------------------------------- */
/* Structural / file level errors                                            */
/* ------------------------------------------------------------------------- */

static void test_unknown_global_option(void __unused **state)
{
	assert_int_equal(load_config("ThisOptionDoesNotExist: 42\n"), -ENOENT);
}

static void test_unknown_class_option(void __unused **state)
{
	/* Valid traffic class prefix, but unknown suffix */
	assert_int_equal(load_config("TsnHighNoSuchThing: 1\n"), -ENOENT);
}

static void test_option_on_wrong_traffic_class(void __unused **state)
{
	/* Setup defaults to even reach the socket checks in config_sanity_check() */
	assert_int_equal(config_set_defaults(false), 0);

	/*
	 * Xdp is valid for XDP capable traffic classes. DCP is not
	 * one of them, hence this must be rejected.
	 */
	assert_int_equal(load_config("DcpSocketType: AF_XDP\n"), 0);
	assert_false(config_sanity_check(false));
}

static void test_malformed_yaml(void __unused **state)
{
	/* Unterminated quoted scalar -> libyaml scanner error */
	assert_int_equal(load_config("TsnHighVid: \"unterminated\n"), -EINVAL);
}

static void test_empty_file(void __unused **state)
{
	/* An empty file is valid, it simply sets nothing. */
	assert_int_equal(load_config(""), 0);
}

static void test_nonexistent_file(void __unused **state)
{
	assert_int_equal(config_read_from_file("/nonexistent/path/to/config.yaml"), -EIO);
}

static void test_null_file(void __unused **state)
{
	assert_int_equal(config_read_from_file(NULL), -EINVAL);
}

/* ------------------------------------------------------------------------- */
/* Combined parsing and defaults                                             */
/* ------------------------------------------------------------------------- */

static void test_nested_yaml_multiple_classes(void __unused **state)
{
	static const char *yaml = "Application:\n"
				  "  ApplicationClockId: CLOCK_TAI\n"
				  "  ApplicationBaseCycleTimeNS: 1ms\n"
				  "TSNHigh:\n"
				  "  TsnHighEnabled: true\n"
				  "  TsnHighVid: 200\n"
				  "  TsnHighNumFramesPerCycle: 32\n"
				  "TSNLow:\n"
				  "  TsnLowEnabled: false\n"
				  "  TsnLowVid: 300\n";

	assert_int_equal(load_config(yaml), 0);
	assert_int_equal(app_config.application_clock_id, CLOCK_TAI);
	assert_int_equal(app_config.application_base_cycle_time_ns, 1000000ULL);
	assert_true(app_config.classes[TSN_HIGH_FRAME_TYPE].enabled);
	assert_int_equal(app_config.classes[TSN_HIGH_FRAME_TYPE].vid, 200);
	assert_int_equal(app_config.classes[TSN_HIGH_FRAME_TYPE].num_frames_per_cycle, 32);
	assert_false(app_config.classes[TSN_LOW_FRAME_TYPE].enabled);
	assert_int_equal(app_config.classes[TSN_LOW_FRAME_TYPE].vid, 300);
}

static void test_string_default_is_replaced(void __unused **state)
{
	/*
	 * config_set_defaults() allocates default strings. Parsing a file that
	 * overrides them must free the default and store the new value (checked
	 * indirectly by running under ASAN).
	 */
	assert_int_equal(config_set_defaults(false), 0);
	assert_non_null(app_config.log_file);

	assert_int_equal(load_config("LogFile: test.log\n"), 0);
	assert_string_equal(app_config.log_file, "test.log");
}

static void test_defaults_pass_sanity_check(void __unused **state)
{
	assert_int_equal(config_set_defaults(false), 0);
	assert_int_equal(app_config.log_level, LOG_LEVEL_INFO);
	assert_true(config_sanity_check(false));
}

static void test_xdp_skb_and_zc_mode_exclusive(void __unused **state)
{
	assert_int_equal(config_set_defaults(false), 0);

	/* Generic XDP (skb mode) has no zero-copy: both modes together are rejected. */
	assert_int_equal(load_config("TsnHighEnabled: true\n"
				     "TsnHighXdpSkbMode: true\n"
				     "TsnHighXdpZcMode: true\n"),
			 0);
	assert_false(config_sanity_check(false));

	/* skb mode alone, native copy mode and zero copy mode are fine. */
	assert_int_equal(load_config("TsnHighXdpZcMode: false\n"), 0);
	assert_true(config_sanity_check(false));
	assert_int_equal(load_config("TsnHighXdpSkbMode: false\n"), 0);
	assert_true(config_sanity_check(false));
	assert_int_equal(load_config("TsnHighXdpZcMode: true\n"), 0);
	assert_true(config_sanity_check(false));

	/* Disabled classes are not checked. */
	assert_int_equal(load_config("TsnHighXdpSkbMode: true\n"
				     "TsnHighEnabled: false\n"),
			 0);
	assert_true(config_sanity_check(false));
}

static void test_num_frames_per_cycle_limit(void __unused **state)
{
	assert_int_equal(config_set_defaults(false), 0);

	/* The AF_XDP rings and chunks have to hold all the frames of a cycle. */
	assert_int_equal(load_config("TsnHighEnabled: true\n"
				     "TsnHighNumFramesPerCycle: 65536\n"
				     "TsnHighMemNumRxChunks: 65536\n"
				     "TsnHighMemNumTxChunks: 65536\n"
				     "TsnHighXdpNumRxDescs: 65536\n"
				     "TsnHighXdpNumTxDescs: 65536\n"
				     "TsnHighXdpNumFillDescs: 65536\n"
				     "TsnHighXdpNumCompDescs: 65536\n"),
			 0);
	assert_true(config_sanity_check(false));

	assert_int_equal(load_config("TsnHighNumFramesPerCycle: 65537\n"), 0);
	assert_false(config_sanity_check(false));

	/* Disabled classes are not checked. */
	assert_int_equal(load_config("TsnHighEnabled: false\n"), 0);
	assert_true(config_sanity_check(false));
}

static void test_num_frames_per_cycle_limit_ethercat(void __unused **state)
{
	assert_int_equal(config_set_defaults(false), 0);

	/* EtherCAT frames carry no meta data, hence the limit does not apply. */
	assert_int_equal(load_config("GenericL2Enabled: true\n"
				     "GenericL2ProtocolType: EtherCAT\n"
				     "GenericL2NumFramesPerCycle: 100000\n"),
			 0);
	assert_true(config_sanity_check(false));

	assert_int_equal(load_config("GenericL2ProtocolType: L2\n"), 0);
	assert_false(config_sanity_check(false));

	assert_int_equal(load_config("GenericL2NumFramesPerCycle: 65536\n"), 0);
	assert_true(config_sanity_check(false));
}

int main(void)
{
	const struct CMUnitTest tests[] = {
		/* Data types */
		cmocka_unit_test_setup_teardown(test_type_bool, setup, teardown),
		cmocka_unit_test_setup_teardown(test_type_int, setup, teardown),
		cmocka_unit_test_setup_teardown(test_type_ulong, setup, teardown),
		cmocka_unit_test_setup_teardown(test_type_size, setup, teardown),
		cmocka_unit_test_setup_teardown(test_type_time, setup, teardown),
		cmocka_unit_test_setup_teardown(test_type_string, setup, teardown),
		cmocka_unit_test_setup_teardown(test_type_log_level, setup, teardown),
		cmocka_unit_test_setup_teardown(test_type_payload, setup, teardown),
		cmocka_unit_test_setup_teardown(test_type_interface, setup, teardown),
		cmocka_unit_test_setup_teardown(test_type_interface_truncation, setup, teardown),
		cmocka_unit_test_setup_teardown(test_type_mac, setup, teardown),
		cmocka_unit_test_setup_teardown(test_type_ether_type, setup, teardown),
		cmocka_unit_test_setup_teardown(test_type_security_mode, setup, teardown),
		cmocka_unit_test_setup_teardown(test_type_security_algorithm, setup, teardown),
		cmocka_unit_test_setup_teardown(test_type_cpu_list, setup, teardown),
		cmocka_unit_test_setup_teardown(test_type_clockid, setup, teardown),
		cmocka_unit_test_setup_teardown(test_type_protocol_type, setup, teardown),
		cmocka_unit_test_setup_teardown(test_type_socket_type, setup, teardown),
		cmocka_unit_test_setup_teardown(test_type_non_xdp_socket_type, setup, teardown),
		cmocka_unit_test_setup_teardown(test_type_mem_options, setup, teardown),

		/* Invalid values */
		cmocka_unit_test_setup_teardown(test_invalid_bool, setup, teardown),
		cmocka_unit_test_setup_teardown(test_invalid_int, setup, teardown),
		cmocka_unit_test_setup_teardown(test_invalid_ulong, setup, teardown),
		cmocka_unit_test_setup_teardown(test_invalid_time, setup, teardown),
		cmocka_unit_test_setup_teardown(test_invalid_mac, setup, teardown),
		cmocka_unit_test_setup_teardown(test_invalid_ether_type, setup, teardown),
		cmocka_unit_test_setup_teardown(test_invalid_security_mode, setup, teardown),
		cmocka_unit_test_setup_teardown(test_invalid_security_algorithm, setup, teardown),
		cmocka_unit_test_setup_teardown(test_invalid_cpu_list, setup, teardown),
		cmocka_unit_test_setup_teardown(test_invalid_clockid, setup, teardown),
		cmocka_unit_test_setup_teardown(test_invalid_protocol_type, setup, teardown),
		cmocka_unit_test_setup_teardown(test_invalid_log_level, setup, teardown),
		cmocka_unit_test_setup_teardown(test_invalid_socket_type, setup, teardown),
		cmocka_unit_test_setup_teardown(test_leading_whitespace_in_numbers, setup,
						teardown),
		cmocka_unit_test_setup_teardown(test_print_values, setup, teardown),
		cmocka_unit_test_setup_teardown(test_invalid_mem_options, setup, teardown),
		cmocka_unit_test_setup_teardown(test_mem_sanity_checks, setup, teardown),
		cmocka_unit_test_setup_teardown(test_mem_defaults_match_legacy_layout, setup,
						teardown),

		cmocka_unit_test_setup_teardown(test_mem_chunk_size_alignment_bounds_all_classes,
						setup, teardown),
		cmocka_unit_test_setup_teardown(test_mem_frame_headroom_vs_chunk_boundaries, setup,
						teardown),
		cmocka_unit_test_setup_teardown(test_mem_tx_metadata_headroom, setup, teardown),
		cmocka_unit_test_setup_teardown(test_mem_ring_descs_validation, setup, teardown),
		cmocka_unit_test_setup_teardown(test_mem_chunks_vs_frames_per_cycle, setup,
						teardown),
		cmocka_unit_test_setup_teardown(test_mem_derived_rings_checked_against_frames,
						setup, teardown),
		cmocka_unit_test_setup_teardown(test_mem_tx_chunks_cover_tx_ring, setup, teardown),
		cmocka_unit_test_setup_teardown(test_mem_headroom_not_cache_line_aligned, setup,
						teardown),
		cmocka_unit_test_setup_teardown(test_mem_overflow_and_negative_counts, setup,
						teardown),
		cmocka_unit_test_setup_teardown(test_mem_negative_sizes_rejected, setup, teardown),
		cmocka_unit_test_setup_teardown(test_mem_resolve_all_branches, setup, teardown),
		cmocka_unit_test_setup_teardown(test_mem_size_parser, setup, teardown),
		cmocka_unit_test_setup_teardown(test_mem_per_option_af_packet_rejected, setup,
						teardown),
		cmocka_unit_test_setup_teardown(test_mem_tx_metadata_len, setup, teardown),
		cmocka_unit_test_setup_teardown(test_mem_tx_metadata_changes_layout, setup,
						teardown),
		cmocka_unit_test_setup_teardown(test_mem_small_frames, setup, teardown),
		cmocka_unit_test_setup_teardown(test_mem_skb_and_copy_mode_flags, setup, teardown),
		cmocka_unit_test_setup_teardown(test_mem_simulated_page_sizes, setup, teardown),

		/* Structural / file level errors */
		cmocka_unit_test_setup_teardown(test_unknown_global_option, setup, teardown),
		cmocka_unit_test_setup_teardown(test_unknown_class_option, setup, teardown),
		cmocka_unit_test_setup_teardown(test_option_on_wrong_traffic_class, setup,
						teardown),
		cmocka_unit_test_setup_teardown(test_malformed_yaml, setup, teardown),
		cmocka_unit_test_setup_teardown(test_empty_file, setup, teardown),
		cmocka_unit_test_setup_teardown(test_nonexistent_file, setup, teardown),
		cmocka_unit_test_setup_teardown(test_null_file, setup, teardown),

		/* Combined */
		cmocka_unit_test_setup_teardown(test_nested_yaml_multiple_classes, setup, teardown),
		cmocka_unit_test_setup_teardown(test_string_default_is_replaced, setup, teardown),
		cmocka_unit_test_setup_teardown(test_defaults_pass_sanity_check, setup, teardown),
		cmocka_unit_test_setup_teardown(test_xdp_skb_and_zc_mode_exclusive, setup,
						teardown),
		cmocka_unit_test_setup_teardown(test_num_frames_per_cycle_limit, setup, teardown),
		cmocka_unit_test_setup_teardown(test_num_frames_per_cycle_limit_ethercat, setup,
						teardown),
	};

	return cmocka_run_group_tests(tests, NULL, NULL);
}
