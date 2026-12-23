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
#include "xdp.h"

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

	assert_int_equal(load_config("ApplicationSamples: 5000\n"), 0);
	assert_int_equal(app_config.application_samples, 5000);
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

	/* A non-default MemChunkAlignment does not enable the AF_XDP unaligned mode. */
	assert_int_equal(load_config("TsnHighMemChunkSize: 2KiB\n"
				     "TsnHighMemNumChunks: 512\n"
				     "TsnHighMemChunkAlignment: 4KiB\n"
				     "TsnHighMemBufferHeadroom: 64\n"
				     "TsnHighXdpNumFillDescs: 256\n"
				     "TsnHighXdpNumRxDescs: 512\n"
				     "TsnHighXdpNumTxDescs: 256\n"
				     "TsnHighXdpNumCompDescs: 128\n"),
			 0);
	assert_false(conf->xdp_unaligned_mode);
	assert_int_equal(conf->mem_chunk_size, 2048);
	assert_int_equal(conf->mem_num_chunks, 512);
	assert_int_equal(conf->mem_chunk_alignment, 4096);
	assert_int_equal(conf->mem_buffer_headroom, 64);
	assert_int_equal(conf->xdp_num_fill_descs, 256);
	assert_int_equal(conf->xdp_num_rx_descs, 512);
	assert_int_equal(conf->xdp_num_tx_descs, 256);
	assert_int_equal(conf->xdp_num_comp_descs, 128);

	config_resolve_xdp_mem(conf, &resolved);
	assert_false(resolved.xdp_unaligned_mode);
	assert_int_equal(resolved.chunk_size, 2048);
	assert_int_equal(resolved.num_chunks, 512);
	assert_int_equal(resolved.chunk_alignment, 4096);
	assert_int_equal(resolved.buffer_headroom, 64);
	assert_int_equal(resolved.xdp_num_fill_descs, 256);
	assert_int_equal(resolved.xdp_num_rx_descs, 512);
	assert_int_equal(resolved.xdp_num_tx_descs, 256);
	assert_int_equal(resolved.xdp_num_comp_descs, 128);
	assert_int_equal(resolved.num_rx_chunks, 256);
	assert_int_equal(resolved.num_tx_chunks, 256);

	assert_int_equal(load_config("TsnHighXdpUnalignedMode: true\n"), 0);
	assert_true(conf->xdp_unaligned_mode);
	config_resolve_xdp_mem(conf, &resolved);
	assert_true(resolved.xdp_unaligned_mode);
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
	assert_int_equal(load_config("TsnHighRxWorkloadSkipCount: -1\n"), -EINVAL);
	assert_int_equal(load_config("TsnHighNumFramesPerCycle: -1\n"), -EINVAL);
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
	/* The socket type checks apply to inactive classes, too. */
	assert_false(config_sanity_check(false));
	assert_int_equal(load_config("TsnHighEnabled: true\n"), 0);
	assert_false(config_sanity_check(false));
}

/*
 * Every option type has to print: the defaults set all of them, including the size options. The
 * UMEM sizing options print as not set, then with their values once set.
 */
static void test_print_values(void __unused **state)
{
	assert_int_equal(config_set_defaults(false), 0);
	config_print_values();
	assert_int_equal(load_config("TsnHighEnabled: true\n"
				     "TsnHighMemChunkSize: 2KiB\n"
				     "TsnHighMemBufferHeadroom: 64\n"),
			 0);
	config_print_values();
}

static void test_leading_whitespace_in_numbers(void __unused **state)
{
	const struct traffic_class_config *conf = &app_config.classes[TSN_HIGH_FRAME_TYPE];

	/* Quoted YAML scalars keep a leading tab or space: it is skipped, a minus sign behind it is
	 * still rejected (strtoull() would wrap it around). */
	assert_int_equal(load_config("TsnHighMemChunkSize: \"\t2KiB\"\n"), 0);
	assert_int_equal(conf->mem_chunk_size, 2048);
	assert_int_equal(load_config("TsnHighMemChunkSize: \" \t 4KiB\"\n"), 0);
	assert_int_equal(conf->mem_chunk_size, 4096);
	assert_int_equal(load_config("TsnHighMemChunkSize: \"\t-2KiB\"\n"), -EINVAL);
	assert_int_equal(load_config("TsnHighMemChunkSize: \" -2KiB\"\n"), -EINVAL);

	assert_int_equal(load_config("TsnHighRxWorkloadSkipCount: \"\t77\"\n"), 0);
	assert_int_equal(conf->rx_workload_skip_count, 77);
	assert_int_equal(load_config("TsnHighRxWorkloadSkipCount: \" \t5\"\n"), 0);
	assert_int_equal(conf->rx_workload_skip_count, 5);
	assert_int_equal(load_config("TsnHighRxWorkloadSkipCount: \"\t-5\"\n"), -EINVAL);
	assert_int_equal(load_config("TsnHighRxWorkloadSkipCount: \" -5\"\n"), -EINVAL);
}

static void test_invalid_mem_options(void __unused **state)
{
	assert_int_equal(load_config("TsnHighMemChunkSize: -2KiB\n"), -EINVAL);
	assert_int_equal(load_config("TsnHighMemChunkSize: 2X\n"), -EINVAL);
	/* No unit: a bare byte count is rejected. */
	assert_int_equal(load_config("TsnHighMemChunkSize: 2048\n"), -EINVAL);
	assert_int_equal(load_config("TsnHighMemBufferAlignment: 64\n"), -ENOENT);
	assert_int_equal(load_config("TsnHighMaxBatchSize: 64\n"), -ENOENT);
	assert_int_equal(load_config("TsnHighMemRxRingSize: 512\n"), -ENOENT);
	/* There is one chunk count, MemNumChunks: the Rx and Tx chunks follow from it. */
	assert_int_equal(load_config("TsnHighMemNumRxChunks: 512\n"), -ENOENT);
	assert_int_equal(load_config("TsnHighMemNumTxChunks: 512\n"), -ENOENT);
	assert_int_equal(load_config("DcpMemChunkSize: 2KiB\n"), -ENOENT);
	assert_int_equal(load_config("UdpHighMemChunkSize: 2KiB\n"), -ENOENT);
	assert_int_equal(load_config("LldpMemNumChunks: 8192\n"), -ENOENT);
}

static const char *const xdp_classes[] = {"TsnHigh", "TsnLow", "Rtc", "Rta", "GenericL2"};
#define NUM_XDP ARRAY_SIZE(xdp_classes)

/* The sizing options, all or nothing, in the order of the documentation. */
static const char *const sizing_options[] = {
	"MemChunkSize",    "MemNumChunks",  "MemChunkAlignment", "MemBufferHeadroom",
	"XdpNumFillDescs", "XdpNumRxDescs", "XdpNumTxDescs",     "XdpNumCompDescs",
};

/* A full customization: a value for each sizing option, in the same order. */
struct sizing {
	size_t chunk, num_chunks, alignment, headroom, fill, rx, tx, comp;
};

/* The full customization equal to the default sizing. */
static const struct sizing default_sizing = {4096, 8192, 4096, 0, 4096, 4096, 4096, 4096};

static int load_opt(const char *cls, const char *opt, const char *val)
{
	char yaml[160];

	snprintf(yaml, sizeof(yaml), "%s%s: %s\n", cls, opt, val);
	return load_config(yaml);
}

static int load_optz(const char *cls, const char *opt, size_t val)
{
	char num[32];

	/* MemChunkSize and MemChunkAlignment need a unit, the other options take plain numbers. */
	if (!strncmp(opt, "MemChunk", strlen("MemChunk"))) {
		assert_int_equal(val % 1024, 0);
		snprintf(num, sizeof(num), "%zuKiB", val / 1024);
	} else {
		snprintf(num, sizeof(num), "%zu", val);
	}
	return load_opt(cls, opt, num);
}

/* Load all the sizing options of a class at once. */
static int load_sizing(const char *cls, const struct sizing *s)
{
	const size_t values[] = {s->chunk, s->num_chunks, s->alignment, s->headroom,
				 s->fill,  s->rx,         s->tx,        s->comp};
	size_t i;
	int ret;

	for (i = 0; i < ARRAY_SIZE(sizing_options); i++) {
		ret = load_optz(cls, sizing_options[i], values[i]);
		if (ret)
			return ret;
	}

	return 0;
}

/* A traffic class configuration without any sizing option, as config_set_defaults() leaves it. */
static void unset_sizing(struct traffic_class_config *conf)
{
	conf->mem_chunk_size = CONFIG_MEM_UNSET;
	conf->mem_num_chunks = CONFIG_MEM_UNSET;
	conf->mem_chunk_alignment = CONFIG_MEM_UNSET;
	conf->mem_buffer_headroom = CONFIG_MEM_UNSET;
	conf->xdp_num_fill_descs = CONFIG_MEM_UNSET;
	conf->xdp_num_rx_descs = CONFIG_MEM_UNSET;
	conf->xdp_num_tx_descs = CONFIG_MEM_UNSET;
	conf->xdp_num_comp_descs = CONFIG_MEM_UNSET;
}

static void fresh(bool mirror, const char *cls)
{
	teardown(NULL);
	setup(NULL);
	assert_int_equal(config_set_defaults(mirror), 0);
	if (!strcmp(cls, "GenericL2"))
		assert_int_equal(load_opt(cls, "SocketType", "AF_XDP"), 0);
	/* The AF_XDP checks only apply to active classes: no socket is created for the others. */
	assert_int_equal(load_opt(cls, "Enabled", "true"), 0);
	assert_true(config_sanity_check(mirror));
}

static void fresh_done(void)
{
	teardown(NULL);
	setup(NULL);
}

/* The rules of a single sizing option are checked when it is parsed: a wrong value is not stored.
 */
static void test_mem_parse_checks(void __unused **state)
{
	static const char *const rings[] = {"XdpNumFillDescs", "XdpNumRxDescs", "XdpNumTxDescs",
					    "XdpNumCompDescs"};
	const struct traffic_class_config *conf = &app_config.classes[TSN_HIGH_FRAME_TYPE];
	const size_t page = mem_get_base_page_size();
	size_t r;

	assert_int_equal(config_set_defaults(false), 0);

	/* MemChunkSize: a power of 2 from 2 KiB to the base page size */
	assert_int_equal(load_optz("TsnHigh", "MemChunkSize", 0), -EINVAL);
	assert_int_equal(load_optz("TsnHigh", "MemChunkSize", 1024), -EINVAL);
	assert_int_equal(load_optz("TsnHigh", "MemChunkSize", 3072), -EINVAL);
	assert_int_equal(load_optz("TsnHigh", "MemChunkSize", page * 2), -EINVAL);
	assert_int_equal(conf->mem_chunk_size, CONFIG_MEM_UNSET);
	assert_int_equal(load_optz("TsnHigh", "MemChunkSize", 2048), 0);
	assert_int_equal(load_optz("TsnHigh", "MemChunkSize", page), 0);
	assert_int_equal(conf->mem_chunk_size, page);

	/* MemNumChunks: from 1 to 2^32 - 1 */
	assert_int_equal(load_optz("TsnHigh", "MemNumChunks", 0), -EINVAL);
#if SIZE_MAX == UINT64_MAX
	assert_int_equal(load_optz("TsnHigh", "MemNumChunks", (size_t)UINT32_MAX + 1), -EINVAL);
	assert_int_equal(load_opt("TsnHigh", "MemNumChunks", "18446744073709551615"), -EINVAL);
#endif
	assert_int_equal(conf->mem_num_chunks, CONFIG_MEM_UNSET);
	assert_int_equal(load_optz("TsnHigh", "MemNumChunks", 1), 0);
	assert_int_equal(load_optz("TsnHigh", "MemNumChunks", UINT32_MAX), 0);
	assert_int_equal(conf->mem_num_chunks, UINT32_MAX);

	/* MemChunkAlignment: a power of 2 up to the base page size (not below MemChunkSize: later)
	 */
	assert_int_equal(load_optz("TsnHigh", "MemChunkAlignment", 0), -EINVAL);
	assert_int_equal(load_optz("TsnHigh", "MemChunkAlignment", 3072), -EINVAL);
	assert_int_equal(load_optz("TsnHigh", "MemChunkAlignment", page * 2), -EINVAL);
	assert_int_equal(conf->mem_chunk_alignment, CONFIG_MEM_UNSET);
	assert_int_equal(load_optz("TsnHigh", "MemChunkAlignment", 1024), 0);
	assert_int_equal(load_optz("TsnHigh", "MemChunkAlignment", page), 0);
	assert_int_equal(conf->mem_chunk_alignment, page);

	/* MemBufferHeadroom: up to the base page size - XDP_PACKET_HEADROOM */
	assert_int_equal(load_optz("TsnHigh", "MemBufferHeadroom", page - 255), -EINVAL);
#if SIZE_MAX == UINT64_MAX
	assert_int_equal(load_opt("TsnHigh", "MemBufferHeadroom", "18446744073709551615"), -EINVAL);
#endif
	assert_int_equal(conf->mem_buffer_headroom, CONFIG_MEM_UNSET);
	assert_int_equal(load_optz("TsnHigh", "MemBufferHeadroom", 0), 0);
	assert_int_equal(load_optz("TsnHigh", "MemBufferHeadroom", page - 256), 0);
	assert_int_equal(conf->mem_buffer_headroom, page - 256);

	/* The rings: a power of 2 from 1 to 2^31, the kernel takes 32 bits */
	for (r = 0; r < ARRAY_SIZE(rings); r++) {
		assert_int_equal(load_optz("TsnHigh", rings[r], 0), -EINVAL);
		assert_int_equal(load_optz("TsnHigh", rings[r], 3), -EINVAL);
#if SIZE_MAX == UINT64_MAX
		assert_int_equal(load_optz("TsnHigh", rings[r], (size_t)1 << 32), -EINVAL);
#endif
		assert_int_equal(load_optz("TsnHigh", rings[r], 1), 0);
		assert_int_equal(load_optz("TsnHigh", rings[r], (size_t)1 << 31), 0);
	}
	assert_int_equal(conf->xdp_num_fill_descs, (size_t)1 << 31);
	assert_int_equal(conf->xdp_num_comp_descs, (size_t)1 << 31);
}

static void test_mem_default_or_full_sizing(void __unused **state)
{
	const struct traffic_class_config *conf = &app_config.classes[TSN_HIGH_FRAME_TYPE];
	const size_t values[] = {2048, 512, 2048, 0, 256, 256, 256, 256};
	size_t i, o;

	/* Without any sizing option the default sizing applies. */
	fresh(false, "TsnHigh");
	assert_int_equal(conf->mem_chunk_size, CONFIG_MEM_UNSET);
	assert_int_equal(conf->mem_num_chunks, CONFIG_MEM_UNSET);
	assert_int_equal(conf->mem_buffer_headroom, CONFIG_MEM_UNSET);

	for (i = 0; i < NUM_XDP; i++) {
		const char *c = xdp_classes[i];

		/* A single sizing option is a partial set: rejected. */
		for (o = 0; o < ARRAY_SIZE(sizing_options); o++) {
			fresh(false, c);
			assert_int_equal(load_optz(c, sizing_options[o], values[o]), 0);
			assert_false(config_sanity_check(false));
		}

		/* All of them but one: rejected as well. */
		for (o = 0; o < ARRAY_SIZE(sizing_options); o++) {
			size_t k;

			fresh(false, c);
			for (k = 0; k < ARRAY_SIZE(sizing_options); k++)
				if (k != o)
					assert_int_equal(load_optz(c, sizing_options[k], values[k]),
							 0);
			assert_false(config_sanity_check(false));
			/* The missing one completes the set. */
			assert_int_equal(load_optz(c, sizing_options[o], values[o]), 0);
			assert_true(config_sanity_check(false));
		}

		/* XdpUnalignedMode is independent: with the default sizing and with a full one. */
		fresh(false, c);
		assert_int_equal(load_opt(c, "XdpUnalignedMode", "true"), 0);
		assert_true(config_sanity_check(false));
		assert_int_equal(load_sizing(c, &default_sizing), 0);
		assert_true(config_sanity_check(false));
		assert_int_equal(load_opt(c, "XdpUnalignedMode", "false"), 0);
		assert_true(config_sanity_check(false));
	}

	/* A disabled class is not checked: a partial set does not matter. */
	fresh(false, "TsnHigh");
	assert_int_equal(load_optz("TsnHigh", "MemBufferHeadroom", 64), 0);
	assert_false(config_sanity_check(false));
	assert_int_equal(load_opt("TsnHigh", "Enabled", "false"), 0);
	assert_true(config_sanity_check(false));
	fresh_done();
}

/*
 * Without any sizing option the UMEM is sized as it was before the options became configurable:
 * 8192 chunks of 4096 bytes, aligned to 4096 bytes, no headroom, 4096 descriptors on every ring:
 * 4096 Rx and 4096 Tx chunks. Existing configurations rely on these numbers. The mirror does not
 * use its Tx chunks: it transmits from the Rx chunks.
 */
static void test_mem_default_sizing(void __unused **state)
{
	const enum stat_frame_type types[] = {TSN_HIGH_FRAME_TYPE, TSN_LOW_FRAME_TYPE,
					      RTC_FRAME_TYPE, RTA_FRAME_TYPE, GENERICL2_FRAME_TYPE};
	struct xdp_mem_config resolved;
	size_t i;
	int m;

	for (m = 0; m <= 1; m++) {
		assert_int_equal(config_set_defaults(m), 0);

		for (i = 0; i < ARRAY_SIZE(types); i++) {
			config_resolve_xdp_mem(&app_config.classes[types[i]], &resolved);

			assert_int_equal(resolved.chunk_size, 4096);
			assert_int_equal(resolved.num_chunks, 8192);
			assert_int_equal(resolved.num_rx_chunks, 4096);
			assert_int_equal(resolved.num_tx_chunks, 4096);
			assert_int_equal(resolved.chunk_alignment, 4096);
			assert_int_equal(resolved.buffer_headroom, 0);
			assert_false(resolved.xdp_unaligned_mode);
			assert_int_equal(resolved.xdp_num_fill_descs, 4096);
			assert_int_equal(resolved.xdp_num_rx_descs, 4096);
			assert_int_equal(resolved.xdp_num_tx_descs, 4096);
			assert_int_equal(resolved.xdp_num_comp_descs, 4096);
		}
		fresh_done();
	}
}

static void test_mem_chunk_size_alignment_bounds_all_classes(void __unused **state)
{
	const size_t page = mem_get_base_page_size();
	size_t i;

	for (i = 0; i < NUM_XDP; i++) {
		const char *c = xdp_classes[i];
		struct sizing s = default_sizing;

		fresh(false, c);

		/* MemChunkSize: the minimum and the base page size are accepted */
		s.chunk = 2048;
		s.alignment = 2048;
		assert_int_equal(load_sizing(c, &s), 0);
		assert_true(config_sanity_check(false));
		s.chunk = page;
		s.alignment = page;
		assert_int_equal(load_sizing(c, &s), 0);
		assert_true(config_sanity_check(false));

		/* Below the minimum, not a power of 2 or above the page: rejected when parsed */
		assert_int_equal(load_optz(c, "MemChunkSize", 1024), -EINVAL);
		assert_int_equal(load_optz(c, "MemChunkSize", 3072), -EINVAL);
		assert_int_equal(load_optz(c, "MemChunkSize", page * 2), -EINVAL);
		assert_true(config_sanity_check(false));

		/* MemChunkAlignment below MemChunkSize: rejected with the other options */
		assert_int_equal(load_optz(c, "MemChunkAlignment", page / 2), 0);
		assert_false(config_sanity_check(false));
		assert_int_equal(load_optz(c, "MemChunkSize", page / 2), 0);
		assert_true(config_sanity_check(false));

		/* Not a power of 2 or above the page: rejected when parsed */
		assert_int_equal(load_optz(c, "MemChunkAlignment", 3072), -EINVAL);
		assert_int_equal(load_optz(c, "MemChunkAlignment", page * 2), -EINVAL);
		assert_true(config_sanity_check(false));
	}
	fresh_done();
}

static void test_mem_frame_headroom_vs_chunk_boundaries(void __unused **state)
{
	const size_t chunk = MEM_DEFAULT_CHUNK_SIZE;
	size_t i;

	for (i = 0; i < NUM_XDP; i++) {
		const char *c = xdp_classes[i];
		struct sizing s = default_sizing;

		fresh(false, c);

		/* default sizing: FrameLength limit is chunk - XDP_PACKET_HEADROOM (256) */
		assert_int_equal(load_optz(c, "FrameLength", chunk - 256), 0);
		assert_true(config_sanity_check(false));
		assert_int_equal(load_optz(c, "FrameLength", chunk - 255), 0);
		assert_false(config_sanity_check(false));

		/* chunk 2048 */
		s.chunk = 2048;
		s.alignment = 2048;
		assert_int_equal(load_sizing(c, &s), 0);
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
		/* No byte of data left behind the headroom: rejected, as by mem_pool_create(). */
		assert_int_equal(load_optz(c, "MemBufferHeadroom", 2048 - 256), 0);
		assert_false(config_sanity_check(false));
		assert_int_equal(load_optz(c, "MemBufferHeadroom", 2049), 0);
		assert_false(config_sanity_check(false));
	}
	fresh_done();
}

/*
 * The Tx metadata sits in XDP_PACKET_HEADROOM, in front of the frame, like the Rx metadata: it
 * changes neither the place of the frame nor the limits of the layout.
 */
static void test_mem_tx_metadata_keeps_layout(void __unused **state)
{
	const struct sizing s = {2048, 8192, 2048, 64, 4096, 4096, 4096, 4096};
	struct xdp_mem_config r;
	size_t i;

	if (!config_have_xdp_tx_time())
		return;

	/* Launch time on all the classes that have it. */
	for (i = 0; i < 2; i++) {
		const char *c = xdp_classes[i];
		const enum stat_frame_type type = i == 0 ? TSN_HIGH_FRAME_TYPE : TSN_LOW_FRAME_TYPE;

		fresh(false, c);
		assert_int_equal(load_opt(c, "TxTimeEnabled", "true"), 0);
		config_resolve_xdp_mem(&app_config.classes[type], &r);
		assert_int_equal(r.tx_metadata_len, 24);
		assert_true(config_sanity_check(false));

		assert_int_equal(load_opt(c, "XdpUnalignedMode", "true"), 0);
		assert_int_equal(load_sizing(c, &s), 0);
		assert_true(config_sanity_check(false));
		config_resolve_xdp_mem(&app_config.classes[type], &r);
		assert_true(r.xdp_unaligned_mode);
		assert_int_equal(r.buffer_headroom, 64);
		assert_int_equal(r.tx_metadata_len, 24);

		/* The same headroom limit as without metadata: 2048 - 256 - 128 */
		assert_int_equal(load_optz(c, "MemBufferHeadroom", 1664), 0);
		assert_true(config_sanity_check(false));
		assert_int_equal(load_optz(c, "MemBufferHeadroom", 1665), 0);
		assert_false(config_sanity_check(false));
	}
	fresh_done();
}

/*
 * The kernel counts the UMEM in chunks of MemChunkSize, in 32 bits: MemNumChunks x
 * MemChunkAlignment / MemChunkSize must not exceed 2^32 - 1.
 */
static void test_mem_kernel_chunk_limit(void __unused **state)
{
	struct sizing s = {2048, (size_t)1 << 31, 4096, 0, 4096, 4096, 4096, 4096};
	int m;

	/* 2^31 chunks of 2 KiB aligned to 4 KiB: 2^32 chunks for the kernel */
	fresh(false, "TsnHigh");
	assert_int_equal(load_sizing("TsnHigh", &s), 0);
	assert_false(config_sanity_check(false));
	assert_int_equal(load_optz("TsnHigh", "MemNumChunks", ((size_t)1 << 31) - 1), 0);
	assert_true(config_sanity_check(false));

	/* Aligned to their size: up to 2^32 - 1 chunks */
	assert_int_equal(load_optz("TsnHigh", "MemChunkAlignment", 2048), 0);
	assert_int_equal(load_optz("TsnHigh", "MemNumChunks", UINT32_MAX), 0);
	assert_true(config_sanity_check(false));

	/*
	 * Fill and Tx rings of 2^31 entries: the reference needs 2^32 chunks, one more than the
	 * kernel takes. The mirror does not need the Tx chunks.
	 */
	for (m = 0; m <= 1; m++) {
		s = (struct sizing){2048, UINT32_MAX,      2048, 0, (size_t)1 << 31,
				    4096, (size_t)1 << 31, 4096};
		fresh(m, "TsnHigh");
		assert_int_equal(load_sizing("TsnHigh", &s), 0);
		assert_true(config_sanity_check(m) == m);
		assert_int_equal(load_optz("TsnHigh", "XdpNumTxDescs", (size_t)1 << 30), 0);
		assert_true(config_sanity_check(m));
	}
	fresh_done();
}

static void test_mem_rings_vs_frames_per_cycle(void __unused **state)
{
	int m;

	for (m = 0; m <= 1; m++) {
		const bool mirror = m;
		/*
		 * The mirror gives a received chunk back to the Fill ring only once its Tx
		 * completion is seen, normally one cycle later: its Fill, Tx and Completion rings
		 * have to hold the frames of two cycles. The Rx ring holds one cycle.
		 */
		const size_t need = mirror ? 64 : 32;
		const struct sizing s = {2048, 2 * need, 2048, 0, need, 32, need, need};

		fresh(mirror, "TsnHigh");
		assert_int_equal(load_optz("TsnHigh", "NumFramesPerCycle", 32), 0);
		assert_int_equal(load_sizing("TsnHigh", &s), 0);
		assert_true(config_sanity_check(mirror));

		assert_int_equal(load_optz("TsnHigh", "XdpNumFillDescs", need / 2), 0);
		assert_false(config_sanity_check(mirror));
		assert_int_equal(load_optz("TsnHigh", "XdpNumFillDescs", need), 0);

		assert_int_equal(load_optz("TsnHigh", "XdpNumRxDescs", 16), 0);
		assert_false(config_sanity_check(mirror));
		assert_int_equal(load_optz("TsnHigh", "XdpNumRxDescs", 32), 0);

		assert_int_equal(load_optz("TsnHigh", "XdpNumTxDescs", need / 2), 0);
		assert_false(config_sanity_check(mirror));
		assert_int_equal(load_optz("TsnHigh", "XdpNumTxDescs", need), 0);

		assert_int_equal(load_optz("TsnHigh", "XdpNumCompDescs", need / 2), 0);
		assert_false(config_sanity_check(mirror));
		assert_int_equal(load_optz("TsnHigh", "XdpNumCompDescs", need), 0);
		assert_true(config_sanity_check(mirror));

		/* A disabled class is not checked */
		assert_int_equal(load_opt("TsnHigh", "Enabled", "false"), 0);
		assert_int_equal(load_optz("TsnHigh", "XdpNumFillDescs", 8), 0);
		assert_true(config_sanity_check(mirror));

		/* The default sizing holds 4096 frames per cycle, 2048 on the mirror. */
		fresh(mirror, "TsnHigh");
		assert_int_equal(load_optz("TsnHigh", "NumFramesPerCycle", 4096 / need * 32), 0);
		assert_true(config_sanity_check(mirror));
		assert_int_equal(load_optz("TsnHigh", "NumFramesPerCycle", 4096 / need * 32 + 1),
				 0);
		assert_false(config_sanity_check(mirror));
	}
	fresh_done();
}

/*
 * MemNumChunks is split into the Rx chunks, as many as the Fill ring entries, and the Tx chunks,
 * the rest. The reference needs at least as many Tx chunks as Tx ring entries, the mirror none.
 */
static void test_mem_chunk_counts(void __unused **state)
{
	const struct sizing s = {2048, 1024, 2048, 0, 256, 512, 128, 64};
	struct xdp_mem_config r;
	int m;

	for (m = 0; m <= 1; m++) {
		fresh(m, "TsnHigh");
		assert_int_equal(load_sizing("TsnHigh", &s), 0);
		assert_true(config_sanity_check(m));
		config_resolve_xdp_mem(&app_config.classes[TSN_HIGH_FRAME_TYPE], &r);
		assert_int_equal(r.num_chunks, 1024);
		assert_int_equal(r.num_rx_chunks, 256);
		assert_int_equal(r.num_tx_chunks, 768);
		assert_int_equal(r.xdp_num_fill_descs, 256);
		assert_int_equal(r.xdp_num_rx_descs, 512);
		assert_int_equal(r.xdp_num_tx_descs, 128);
		assert_int_equal(r.xdp_num_comp_descs, 64);

		/* Fewer chunks than Fill ring entries: rejected */
		assert_int_equal(load_optz("TsnHigh", "MemNumChunks", 255), 0);
		assert_false(config_sanity_check(m));

		/* Fewer Tx chunks than Tx ring entries: rejected on the reference only */
		assert_int_equal(load_optz("TsnHigh", "MemNumChunks", 256 + 127), 0);
		assert_true(config_sanity_check(m) == m);
		assert_int_equal(load_optz("TsnHigh", "MemNumChunks", 256 + 128), 0);
		assert_true(config_sanity_check(m));
		config_resolve_xdp_mem(&app_config.classes[TSN_HIGH_FRAME_TYPE], &r);
		assert_int_equal(r.num_rx_chunks, 256);
		assert_int_equal(r.num_tx_chunks, 128);

		/* No Tx chunk at all: enough for the mirror */
		assert_int_equal(load_optz("TsnHigh", "MemNumChunks", 256), 0);
		assert_true(config_sanity_check(m) == m);
		config_resolve_xdp_mem(&app_config.classes[TSN_HIGH_FRAME_TYPE], &r);
		assert_int_equal(r.num_tx_chunks, 0);
	}
	fresh_done();
}

static void test_mem_headroom_not_aligned(void __unused **state)
{
	struct sizing s = default_sizing;

	/* MemBufferHeadroom needs no alignment: the data starts at MemBufferHeadroom + 256. */
	fresh(true, "TsnHigh");
	s.headroom = 13;
	assert_int_equal(load_sizing("TsnHigh", &s), 0);
	assert_true(config_sanity_check(true));
	fresh_done();
}

static void test_mem_negative_sizes_rejected(void __unused **state)
{
	const struct traffic_class_config *conf = &app_config.classes[TSN_HIGH_FRAME_TYPE];

	/* strtoull() wraps negative numbers: they must be rejected by the parser. */
	fresh(false, "TsnHigh");
	assert_int_equal(load_opt("TsnHigh", "XdpNumRxDescs", "-1"), -EINVAL);
	assert_int_equal(load_opt("TsnHigh", "MemBufferHeadroom", "-1"), -EINVAL);
	assert_int_equal(load_opt("TsnHigh", "MemNumChunks", "-1"), -EINVAL);
	assert_int_equal(load_opt("TsnHigh", "XdpNumFillDescs", "\" -8\""), -EINVAL);
	assert_int_equal(load_opt("TsnHigh", "NumFramesPerCycle", "-1"), -EINVAL);
	assert_int_equal(load_opt("TsnHigh", "FrameLength", "-128"), -EINVAL);
	/* A rejected value is not stored: the default sizing still applies. */
	assert_int_equal(conf->xdp_num_rx_descs, CONFIG_MEM_UNSET);
	assert_int_equal(conf->mem_buffer_headroom, CONFIG_MEM_UNSET);
	assert_true(config_sanity_check(false));
	fresh_done();
}

static void test_mem_resolve_all_branches(void __unused **state)
{
	struct traffic_class_config conf;
	struct xdp_mem_config r;

	/* Default sizing */
	memset(&conf, 0, sizeof(conf));
	unset_sizing(&conf);
	assert_int_equal(config_resolve_xdp_mem(&conf, &r), 0);
	assert_int_equal(r.chunk_size, MEM_DEFAULT_CHUNK_SIZE);
	assert_int_equal(r.num_chunks, MEM_DEFAULT_NUM_CHUNKS);
	assert_int_equal(r.chunk_alignment, MEM_DEFAULT_CHUNK_ALIGNMENT);
	assert_int_equal(r.buffer_headroom, MEM_DEFAULT_BUFFER_HEADROOM);
	assert_int_equal(r.xdp_num_fill_descs, XDP_DEFAULT_NUM_FILL_DESCS);
	assert_int_equal(r.xdp_num_rx_descs, XDP_DEFAULT_NUM_RX_DESCS);
	assert_int_equal(r.xdp_num_tx_descs, XDP_DEFAULT_NUM_TX_DESCS);
	assert_int_equal(r.xdp_num_comp_descs, XDP_DEFAULT_NUM_COMP_DESCS);
	assert_int_equal(r.num_rx_chunks, XDP_DEFAULT_NUM_FILL_DESCS);
	assert_int_equal(r.num_tx_chunks, MEM_DEFAULT_NUM_CHUNKS - XDP_DEFAULT_NUM_FILL_DESCS);

	/* A partial set does not resolve (config_sanity_check() rejects it with a message)... */
	conf.mem_chunk_size = 2048;
	conf.xdp_num_rx_descs = 128;
	assert_int_equal(config_resolve_xdp_mem(&conf, &r), -EINVAL);

	/* ... and a full set is taken as it is, nothing is derived. */
	conf.mem_num_chunks = 1056;
	conf.mem_chunk_alignment = 4096;
	conf.mem_buffer_headroom = 64;
	conf.xdp_num_fill_descs = 1024;
	conf.xdp_num_tx_descs = 32;
	conf.xdp_num_comp_descs = 16;
	assert_int_equal(config_resolve_xdp_mem(&conf, &r), 0);
	assert_int_equal(r.chunk_size, 2048);
	assert_int_equal(r.num_chunks, 1056);
	assert_int_equal(r.chunk_alignment, 4096);
	assert_int_equal(r.buffer_headroom, 64);
	assert_int_equal(r.xdp_num_fill_descs, 1024);
	assert_int_equal(r.xdp_num_rx_descs, 128);
	assert_int_equal(r.xdp_num_tx_descs, 32);
	assert_int_equal(r.xdp_num_comp_descs, 16);
	assert_int_equal(r.num_rx_chunks, 1024);
	assert_int_equal(r.num_tx_chunks, 32);

	/* The mirror has the same split. */
	conf.rx_mirror_enabled = true;
	assert_int_equal(config_resolve_xdp_mem(&conf, &r), 0);
	assert_int_equal(r.num_tx_chunks, 32);

	/* As many chunks as Fill ring entries is valid: no Tx chunks, the mirror needs none. */
	conf.mem_num_chunks = 1024;
	assert_int_equal(config_resolve_xdp_mem(&conf, &r), 0);
	assert_int_equal(r.num_rx_chunks, 1024);
	assert_int_equal(r.num_tx_chunks, 0);

	/* Fewer chunks than Fill ring entries does not resolve (config_sanity_check() rejects it).
	 */
	conf.mem_num_chunks = 1023;
	assert_int_equal(config_resolve_xdp_mem(&conf, &r), -EINVAL);
	assert_int_equal(r.num_chunks, 1023);
	assert_int_equal(r.xdp_num_fill_descs, 1024);

	/* XdpUnalignedMode is independent of the sizing. */
	conf.mem_num_chunks = 1056;
	conf.xdp_unaligned_mode = true;
	assert_int_equal(config_resolve_xdp_mem(&conf, &r), 0);
	assert_true(r.xdp_unaligned_mode);
	conf.mem_chunk_size = CONFIG_MEM_UNSET;
	conf.mem_num_chunks = CONFIG_MEM_UNSET;
	conf.mem_chunk_alignment = CONFIG_MEM_UNSET;
	conf.mem_buffer_headroom = CONFIG_MEM_UNSET;
	conf.xdp_num_fill_descs = CONFIG_MEM_UNSET;
	conf.xdp_num_rx_descs = CONFIG_MEM_UNSET;
	conf.xdp_num_tx_descs = CONFIG_MEM_UNSET;
	conf.xdp_num_comp_descs = CONFIG_MEM_UNSET;
	assert_int_equal(config_resolve_xdp_mem(&conf, &r), 0);
	assert_int_equal(r.chunk_size, MEM_DEFAULT_CHUNK_SIZE);
	assert_true(r.xdp_unaligned_mode);

	if (config_have_xdp_tx_time()) {
		conf.tx_time_enabled = true;
		assert_int_equal(config_resolve_xdp_mem(&conf, &r), 0);
		assert_int_equal(r.tx_metadata_len, 24);
	}
}

static void test_mem_size_parser(void __unused **state)
{
	const struct traffic_class_config *conf = &app_config.classes[TSN_HIGH_FRAME_TYPE];
	static const struct {
		const char *s;
		size_t v;
	} ok[] = {{"2KiB", 2048},
		  {"1MiB", 1048576},
		  {"1GiB", 1073741824UL},
		  {"\" 2KiB\"", 2048},
		  {"+2KiB", 2048}};
	/*
	 * No unit, or a unit other than KiB, MiB and GiB (which are case sensitive). 0KiB is
	 * parsed, but it is not a chunk size.
	 */
	static const char *const bad[] = {"0",   "2048", "2k", "2K",  "2KB", "2kiB",  "2kib", "1M",
					  "1mb", "1MB",  "1G", "1gb", "KiB", "2 KiB", "0KiB"};
	size_t i;

	/* MemChunkSize goes up to the base page size: a page of 1 GiB takes all the units. */
	test_set_page_size(1L << 30);

	for (i = 0; i < ARRAY_SIZE(ok); i++) {
		assert_int_equal(load_opt("TsnHigh", "MemChunkSize", ok[i].s), 0);
		assert_int_equal(conf->mem_chunk_size, ok[i].v);
	}

	for (i = 0; i < ARRAY_SIZE(bad); i++)
		assert_int_equal(load_opt("TsnHigh", "MemChunkSize", bad[i]), -EINVAL);

	assert_int_equal(load_opt("TsnHigh", "MemChunkSize", "\" -2KiB\""), -EINVAL);
	assert_int_equal(load_opt("TsnHigh", "MemChunkSize", "99999999999999999999KiB"), -EINVAL);
	assert_int_equal(load_opt("TsnHigh", "MemChunkSize", "18446744073709551615KiB"), -EINVAL);
	assert_int_equal(load_opt("TsnHigh", "MemChunkSize", "17592186044416GiB"),
			 -EINVAL); /* 2^44 GiB */

	test_set_page_size(0);
}

/* The AF_XDP options do not apply to AF_PACKET: they are ignored, even a partial set. */
static void test_mem_af_packet_ignores_options(void __unused **state)
{
	size_t i;

	for (i = 0; i < NUM_XDP; i++) {
		const char *c = xdp_classes[i];

		fresh(false, c);
		assert_int_equal(load_opt(c, "SocketType", "AF_PACKET"), 0);
		assert_true(config_sanity_check(false));
		assert_int_equal(load_opt(c, "XdpUnalignedMode", "true"), 0);
		assert_int_equal(load_optz(c, "MemBufferHeadroom", 64), 0);
		assert_int_equal(load_optz(c, "XdpNumTxDescs", 16), 0);
		assert_true(config_sanity_check(false));

		/* The same partial set is rejected with AF_XDP. */
		assert_int_equal(load_opt(c, "SocketType", "AF_XDP"), 0);
		assert_false(config_sanity_check(false));
	}
	fresh_done();

	/* classes without AF_XDP (outside of TC_XDP) do not know the options */
	assert_int_equal(load_opt("Lldp", "XdpNumTxDescs", "16"), -ENOENT);
	assert_int_equal(load_opt("UdpLow", "MemChunkSize", "2KiB"), -ENOENT);
	assert_int_equal(load_opt("Dcp", "MemBufferHeadroom", "64"), -ENOENT);
	assert_int_equal(load_opt("UdpHigh", "XdpUnalignedMode", "true"), -ENOENT);
}

/*
 * Rta next to an active TsnHigh class: the layout and ring rules apply to its default sizing, and
 * a full customization of its own lifts the limits.
 */
static void test_mem_rules_apply_to_rta_af_xdp(void __unused **state)
{
	const struct sizing s = {4096, 16384, 4096, 0, 8192, 8192, 8192, 8192};
	int m;

	for (m = 0; m <= 1; m++) {
		const bool mirror = m;

		fresh(mirror, "TsnHigh");
		assert_int_equal(load_opt("Rta", "SocketType", "AF_XDP"), 0);
		assert_int_equal(load_opt("Rta", "Enabled", "true"), 0);
		assert_true(config_sanity_check(mirror));

		/* FrameLength + XDP_PACKET_HEADROOM must fit in the default 4096 byte chunk. */
		assert_int_equal(load_optz("Rta", "FrameLength", 4096 - 256), 0);
		assert_true(config_sanity_check(mirror));
		assert_int_equal(load_optz("Rta", "FrameLength", 4096 - 256 + 1), 0);
		assert_false(config_sanity_check(mirror));
		assert_int_equal(load_optz("Rta", "FrameLength", 200), 0);

		/* The default 4096 entry rings hold one cycle, the mirror needs two. */
		assert_int_equal(load_optz("Rta", "NumFramesPerCycle", 4096), 0);
		assert_true(config_sanity_check(mirror) == !mirror);
		assert_int_equal(load_optz("Rta", "NumFramesPerCycle", 2048), 0);
		assert_true(config_sanity_check(mirror));
		assert_int_equal(load_optz("Rta", "NumFramesPerCycle", 4097), 0);
		assert_false(config_sanity_check(mirror));

		/* Larger rings of its own hold 4096 frames on the mirror too. */
		assert_int_equal(load_optz("Rta", "NumFramesPerCycle", 4096), 0);
		assert_int_equal(load_sizing("Rta", &s), 0);
		assert_true(config_sanity_check(mirror));
	}
	fresh_done();
}

static void test_mem_tx_metadata_len(void __unused **state)
{
	struct traffic_class_config conf;
	struct xdp_mem_config r;
	const bool have_meta = config_have_xdp_tx_time() || config_have_tx_timestamp();

	memset(&conf, 0, sizeof(conf));
	unset_sizing(&conf);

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

static void test_mem_small_frames(void __unused **state)
{
	/*
	 * Smallest frame: VLAN Ethernet header (18) + frame id (2) + meta data (16) + the payload
	 * pattern (default "Payload! :-)": 12 bytes).
	 */
	const size_t min_frame = 18 + 2 + 16 + strlen("Payload! :-)");
	const struct sizing s = {2048, 320, 2048, 64, 256, 256, 64, 64};
	size_t i;

	for (i = 0; i < 3; i++) {
		const char *c = xdp_classes[i];

		fresh(false, c);

		assert_int_equal(load_optz(c, "FrameLength", 64), 0);
		assert_true(config_sanity_check(false));
		assert_int_equal(load_optz(c, "FrameLength", min_frame), 0);
		assert_true(config_sanity_check(false));
		assert_int_equal(load_optz(c, "FrameLength", min_frame - 1), 0);
		assert_false(config_sanity_check(false));

		/* 64 byte frames with small chunks, headroom and small rings. */
		assert_int_equal(load_optz(c, "FrameLength", 64), 0);
		assert_int_equal(load_opt(c, "XdpUnalignedMode", "true"), 0);
		assert_int_equal(load_optz(c, "NumFramesPerCycle", 32), 0);
		assert_int_equal(load_sizing(c, &s), 0);
		assert_true(config_sanity_check(false));
	}
	fresh_done();
}

static void test_mem_skb_and_copy_mode_flags(void __unused **state)
{
	const struct sizing s = {2048, 8192, 2048, 64, 4096, 4096, 4096, 4096};
	size_t i;

	/*
	 * Skb (generic XDP) and copy mode use the UMEM like the zero-copy mode does: the memory
	 * options are accepted for them as well.
	 */
	for (i = 0; i < NUM_XDP; i++) {
		const char *c = xdp_classes[i];

		fresh(false, c);
		assert_int_equal(load_opt(c, "XdpSkbMode", "true"), 0);
		assert_int_equal(load_opt(c, "XdpZcMode", "false"), 0);
		assert_int_equal(load_opt(c, "XdpBusyPollMode", "false"), 0);
		assert_int_equal(load_opt(c, "XdpUnalignedMode", "true"), 0);
		assert_int_equal(load_sizing(c, &s), 0);
		assert_true(config_sanity_check(false));

		/* copy mode: native XDP, no zero copy */
		assert_int_equal(load_opt(c, "XdpSkbMode", "false"), 0);
		assert_true(config_sanity_check(false));
	}
	fresh_done();
}

static void test_mem_simulated_page_sizes(void __unused **state)
{
	static const long page_sizes[] = {4096, 16384, 65536};
	struct xdp_mem_config r;
	size_t i;

	for (i = 0; i < ARRAY_SIZE(page_sizes); i++) {
		const size_t page = page_sizes[i];
		struct sizing s = default_sizing;

		test_set_page_size(page_sizes[i]);
		fresh(false, "TsnHigh");
		assert_int_equal(mem_get_base_page_size(), page);

		/* The default chunk size and alignment are 4096, whatever the page size. */
		config_resolve_xdp_mem(&app_config.classes[TSN_HIGH_FRAME_TYPE], &r);
		assert_int_equal(r.chunk_size, MEM_DEFAULT_CHUNK_SIZE);
		assert_int_equal(r.chunk_alignment, MEM_DEFAULT_CHUNK_ALIGNMENT);
		assert_true(config_sanity_check(false));

		/* Chunk sizes from the minimum to the page size, powers of 2 only, when parsed. */
		s.chunk = page / 2;
		s.alignment = page;
		assert_int_equal(load_sizing("TsnHigh", &s), 0);
		assert_true(config_sanity_check(false));
		assert_int_equal(load_optz("TsnHigh", "MemChunkSize", page * 2), -EINVAL);
		assert_int_equal(load_optz("TsnHigh", "MemChunkSize", page / 2 + 1024), -EINVAL);
		assert_int_equal(load_optz("TsnHigh", "MemChunkSize", page), 0);
		assert_true(config_sanity_check(false));
		assert_int_equal(load_optz("TsnHigh", "MemChunkSize", page / 2), 0);

		/* The alignment: a power of 2 up to the page size, and not below the chunk size. */
		assert_int_equal(load_optz("TsnHigh", "MemChunkAlignment", page / 2), 0);
		assert_true(config_sanity_check(false));
		assert_int_equal(load_optz("TsnHigh", "MemChunkAlignment", page / 4), 0);
		assert_false(config_sanity_check(false));
		assert_int_equal(load_optz("TsnHigh", "MemChunkAlignment", page * 2), -EINVAL);
		assert_int_equal(load_optz("TsnHigh", "MemChunkSize", 2048), 0);
		assert_int_equal(load_optz("TsnHigh", "MemChunkAlignment", page), 0);
		assert_true(config_sanity_check(false));
	}

	test_set_page_size(0);
	fresh(false, "TsnHigh");
	config_resolve_xdp_mem(&app_config.classes[TSN_HIGH_FRAME_TYPE], &r);
	assert_int_equal(r.chunk_size, MEM_DEFAULT_CHUNK_SIZE);
	fresh_done();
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
	/* The socket type checks apply to inactive classes, too. */
	assert_false(config_sanity_check(false));
	assert_int_equal(load_config("DcpEnabled: true\n"), 0);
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
	assert_int_equal(app_config.application_samples, 0ULL);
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

	/* The AF_XDP rings have to hold all the frames of a cycle. */
	assert_int_equal(load_config("TsnHighEnabled: true\n"
				     "TsnHighNumFramesPerCycle: 65536\n"
				     "TsnHighMemChunkSize: 4KiB\n"
				     "TsnHighMemNumChunks: 131072\n"
				     "TsnHighMemChunkAlignment: 4KiB\n"
				     "TsnHighMemBufferHeadroom: 0\n"
				     "TsnHighXdpNumFillDescs: 65536\n"
				     "TsnHighXdpNumRxDescs: 65536\n"
				     "TsnHighXdpNumTxDescs: 65536\n"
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
		cmocka_unit_test_setup_teardown(test_mem_parse_checks, setup, teardown),
		cmocka_unit_test_setup_teardown(test_mem_default_or_full_sizing, setup, teardown),
		cmocka_unit_test_setup_teardown(test_mem_default_sizing, setup, teardown),

		cmocka_unit_test_setup_teardown(test_mem_chunk_size_alignment_bounds_all_classes,
						setup, teardown),
		cmocka_unit_test_setup_teardown(test_mem_frame_headroom_vs_chunk_boundaries, setup,
						teardown),
		cmocka_unit_test_setup_teardown(test_mem_tx_metadata_keeps_layout, setup, teardown),
		cmocka_unit_test_setup_teardown(test_mem_kernel_chunk_limit, setup, teardown),
		cmocka_unit_test_setup_teardown(test_mem_rings_vs_frames_per_cycle, setup,
						teardown),
		cmocka_unit_test_setup_teardown(test_mem_chunk_counts, setup, teardown),
		cmocka_unit_test_setup_teardown(test_mem_headroom_not_aligned, setup, teardown),
		cmocka_unit_test_setup_teardown(test_mem_negative_sizes_rejected, setup, teardown),
		cmocka_unit_test_setup_teardown(test_mem_resolve_all_branches, setup, teardown),
		cmocka_unit_test_setup_teardown(test_mem_size_parser, setup, teardown),
		cmocka_unit_test_setup_teardown(test_mem_af_packet_ignores_options, setup,
						teardown),
		cmocka_unit_test_setup_teardown(test_mem_tx_metadata_len, setup, teardown),
		cmocka_unit_test_setup_teardown(test_mem_small_frames, setup, teardown),
		cmocka_unit_test_setup_teardown(test_mem_skb_and_copy_mode_flags, setup, teardown),
		cmocka_unit_test_setup_teardown(test_mem_simulated_page_sizes, setup, teardown),
		cmocka_unit_test_setup_teardown(test_mem_rules_apply_to_rta_af_xdp, setup,
						teardown),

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
