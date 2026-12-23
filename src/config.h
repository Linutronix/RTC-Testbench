/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (C) 2020-2026 Linutronix GmbH
 * Copyright (C) 2026 Intel Corporation
 * Author Kurt Kanzenbach <kurt@linutronix.de>
 * Author Hector Blanco Alcaine <hector.blanco.alcaine@intel.com>
 */

#ifndef _CONFIG_H_
#define _CONFIG_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <strings.h>
#include <time.h>

#include <linux/if_ether.h>
#include <net/if.h>
#include <sys/ioctl.h>

#include "app_config.h"

#include "log_level.h"
#include "mem.h"
#include "security.h"
#include "stat.h"

enum config_value_type {
	CONFIG_TYPE_BOOL,
	CONFIG_TYPE_INT,
	CONFIG_TYPE_ULONG,
	CONFIG_TYPE_SIZE,
	CONFIG_TYPE_MEM_SIZE,
	CONFIG_TYPE_TIME,
	CONFIG_TYPE_STRING,
	CONFIG_TYPE_PAYLOAD,
	CONFIG_TYPE_INTERFACE,
	CONFIG_TYPE_MAC,
	CONFIG_TYPE_ETHER_TYPE,
	CONFIG_TYPE_SECURITY_MODE,
	CONFIG_TYPE_SECURITY_ALGORITHM,
	CONFIG_TYPE_CPU_LIST,
	CONFIG_TYPE_CLOCKID,
	CONFIG_TYPE_PROTOCOL_TYPE,
	CONFIG_TYPE_SOCKET_TYPE,
	CONFIG_TYPE_LOG_LEVEL,
};

#ifndef BIT
#define BIT(x) (1ULL << (x))
#endif
#define TC_ALL (BIT(NUM_FRAME_TYPES) - 1)
#define TC_TSN (BIT(TSN_HIGH_FRAME_TYPE) | BIT(TSN_LOW_FRAME_TYPE))
#define TC_UDP (BIT(UDP_HIGH_FRAME_TYPE) | BIT(UDP_LOW_FRAME_TYPE))
#define TC_PROFINET (TC_TSN | BIT(RTC_FRAME_TYPE) | BIT(RTA_FRAME_TYPE))

/* Traffic classes with XDP */
#define TC_XDP (TC_PROFINET | BIT(GENERICL2_FRAME_TYPE))

/* Traffic classes with Workload execution */
#define TC_WORKLOAD (BIT(TSN_HIGH_FRAME_TYPE) | BIT(RTC_FRAME_TYPE) | BIT(GENERICL2_FRAME_TYPE))

/* Layer 2 Traffic classes */
#define TC_L2 (TC_PROFINET | BIT(DCP_FRAME_TYPE) | BIT(LLDP_FRAME_TYPE) | BIT(GENERICL2_FRAME_TYPE))

/* Layer 3 Traffic classes */
#define TC_L3 (TC_UDP)

/* Burst Traffic classes */
#define TC_BURST (BIT(RTA_FRAME_TYPE) | BIT(DCP_FRAME_TYPE) | BIT(LLDP_FRAME_TYPE) | TC_UDP)

/* Security Traffic classes */
#define TC_SECURITY (TC_PROFINET)

/* Traffic classes with TxTime */
#define TC_TXTIME (TC_TSN | BIT(GENERICL2_FRAME_TYPE))

struct config_app_option {
	const char *name;
	enum config_value_type type;
	size_t offset;
	size_t length_offset;
	/*
	 * Optional check of a CONFIG_TYPE_SIZE or CONFIG_TYPE_MEM_SIZE value, run when the value is
	 * parsed, before it is stored. Returns false, after printing the requirements of the
	 * option, if the value does not meet them.
	 */
	bool (*check)(const char *key, size_t value);
};

struct config_class_option {
	struct config_app_option option;
	unsigned int tcs;
};

#define APP_OPTION(key, member, vtype)                                                             \
	{.name = key, .type = vtype, .offset = offsetof(struct application_config, member)}

#define APP_STRING_OPTION(key, member)                                                             \
	{.name = key,                                                                              \
	 .type = CONFIG_TYPE_STRING,                                                               \
	 .offset = offsetof(struct application_config, member),                                    \
	 .length_offset = offsetof(struct application_config, member##_length)}

#define CLASS_OPTION(key, member, vtype, mask)                                                     \
	{.option = {.name = key,                                                                   \
		    .type = vtype,                                                                 \
		    .offset = offsetof(struct traffic_class_config, member)},                      \
	 .tcs = mask}

#define CLASS_CHECKED_OPTION(key, member, vtype, mask, checker)                                    \
	{.option = {.name = key,                                                                   \
		    .type = vtype,                                                                 \
		    .offset = offsetof(struct traffic_class_config, member),                       \
		    .check = checker},                                                             \
	 .tcs = mask}

#define CLASS_STRING_OPTION(key, member, mask)                                                     \
	{.option = {.name = key,                                                                   \
		    .type = CONFIG_TYPE_STRING,                                                    \
		    .offset = offsetof(struct traffic_class_config, member),                       \
		    .length_offset = offsetof(struct traffic_class_config, member##_length)},      \
	 .tcs = mask}

#define CLASS_PAYLOAD_OPTION(key, member, mask)                                                    \
	{.option = {.name = key,                                                                   \
		    .type = CONFIG_TYPE_PAYLOAD,                                                   \
		    .offset = offsetof(struct traffic_class_config, member),                       \
		    .length_offset = offsetof(struct traffic_class_config, member##_length)},      \
	 .tcs = mask}

#define CLASS_CPU_LIST_OPTION(key, member, mask)                                                   \
	{.option = {.name = key,                                                                   \
		    .type = CONFIG_TYPE_CPU_LIST,                                                  \
		    .offset = offsetof(struct traffic_class_config, member),                       \
		    .length_offset = offsetof(struct traffic_class_config, member##_num)},         \
	 .tcs = mask}

enum socket_type {
	SOCKET_TYPE_AF_PACKET = 0,
	SOCKET_TYPE_AF_XDP,
	SOCKET_TYPE_DPDK,
};

enum protocol_type {
	GENERICL2_PROTOCOL_TYPE = 0,
	ETHERCAT_PROTOCOL_TYPE,
	NUM_PROTOCOL_FRAME_TYPES,
};

struct traffic_class_config {
	/* General */
	bool enabled;
	bool rx_mirror_enabled;
	char *name;
	size_t name_length;

	/* Network settings */
	enum socket_type socket_type;
	bool xdp_skb_mode;
	bool xdp_zc_mode;
	bool xdp_wakeup_mode;
	bool xdp_busy_poll_mode;
	bool tx_time_enabled;
	bool tx_hwtstamp_enabled;
	bool ignore_rx_errors;
	uint64_t tx_time_offset_ns;
	uint64_t burst_period_ns;

	/*
	 * AF_XDP UMEM settings. The sizing settings (all but xdp_unaligned_mode, the last one) are
	 * CONFIG_MEM_UNSET unless the configuration sets them.
	 */
	size_t mem_chunk_size;
	size_t mem_num_chunks;
	size_t mem_chunk_alignment;
	size_t mem_buffer_headroom;
	size_t xdp_num_fill_descs;
	size_t xdp_num_rx_descs;
	size_t xdp_num_tx_descs;
	size_t xdp_num_comp_descs;
	bool xdp_unaligned_mode;

	/* Traffic class settings */
	unsigned int ether_type;
	int vid;
	int pcp;
	size_t num_frames_per_cycle;
	char *payload_pattern;
	size_t payload_pattern_length;
	size_t frame_length;
	int rx_queue;
	int tx_queue;
	enum protocol_type protocol_type;

	/* Layer 2/3 settings */
	char interface[IF_NAMESIZE];
	unsigned char l2_destination[ETH_ALEN];
	char *l3_port;
	size_t l3_port_length;
	char *l3_destination;
	size_t l3_destination_length;
	char *l3_source;
	size_t l3_source_length;

	/* Security settings */
	enum security_mode security_mode;
	enum security_algorithm security_algorithm;
	char *security_key;
	size_t security_key_length;
	char *security_iv_prefix;
	size_t security_iv_prefix_length;

	/* Operating system settings */
	int socket_priority;
	int tx_thread_priority;
	int rx_thread_priority;
	int tx_thread_cpu;
	int rx_thread_cpu;
	int workload_thread_cpus[WORKLOAD_MAX];
	int workload_thread_cpus_num;
	int workload_thread_priority;

	/* Workload settings */
	bool rx_workload_enabled;
	bool rx_workload_prewarm;
	uint64_t rx_workload_skip_count;
	char *workload_file;
	size_t workload_file_length;
	char *workload_function;
	size_t workload_function_length;
	char *workload_arguments;
	size_t workload_arguments_length;
	char *workload_setup_function;
	size_t workload_setup_function_length;
	char *workload_setup_arguments;
	size_t workload_setup_arguments_length;
	char *workload_teardown_function;
	size_t workload_teardown_function_length;
};

struct application_config {
	/* Application scheduling configuration */
	clockid_t application_clock_id;
	uint64_t application_base_cycle_time_ns;
	uint64_t application_base_start_time_ns;
	uint64_t application_base_start_offset_ns;
	uint64_t application_tx_base_offset_ns;
	uint64_t application_rx_base_offset_ns;
	uint64_t application_rx_window_ns;
	bool application_rx_triggered_tx;
	uint64_t application_samples;
	char *application_xdp_program;
	size_t application_xdp_program_length;
	/* Traffic class configurations */
	struct traffic_class_config classes[NUM_FRAME_TYPES];
	/* Logging */
	int log_thread_priority;
	int log_thread_cpu;
	char *log_file;
	size_t log_file_length;
	enum log_level log_level;
	/* Debug */
	bool debug_stop_trace_on_outlier;
	bool debug_stop_trace_on_error;
	bool debug_monitor_mode;
	unsigned char debug_monitor_destination[ETH_ALEN];
	/* Statistics */
	bool stats_histogram_enabled;
	uint64_t stats_histogram_minimum_ns;
	uint64_t stats_histogram_maximum_ns;
	char *stats_histogram_file;
	size_t stats_histogram_file_length;
	uint64_t stats_collection_interval_ns;
	/* Log through MQTT */
	bool log_mqtt;
	int log_mqtt_thread_priority;
	int log_mqtt_thread_cpu;
	size_t log_mqtt_broker_ip_length;
	char *log_mqtt_broker_ip;
	int log_mqtt_broker_port;
	int log_mqtt_keep_alive_secs;
	size_t log_mqtt_measurement_name_length;
	char *log_mqtt_measurement_name;
	/* Log through JSON/UDP */
	bool log_json;
	int log_json_thread_priority;
	int log_json_thread_cpu;
	size_t log_json_host_length;
	char *log_json_host;
	size_t log_json_port_length;
	char *log_json_port;
	size_t log_json_measurement_name_length;
	char *log_json_measurement_name;
};

extern struct application_config app_config;

/*
 * Value of a UMEM sizing setting that the configuration does not set. No option accepts it: the
 * checks run when the options are parsed reject it.
 *
 * TODO (6.x release): evaluate whether telling the options that the configuration does not set
 * from the ones it sets is useful beyond the UMEM sizing, e.g. to tell a default from a value that
 * was set to the same number, and then provide it for every option type, instead of a sentinel
 * value of the size options.
 */
#define CONFIG_MEM_UNSET SIZE_MAX

/*
 * Resolved UMEM layout and ring sizes of an AF_XDP traffic class. The MemNumChunks chunks are
 * split into the Rx chunks, as many as the Fill ring entries, and the Tx chunks (the Tx buffers),
 * the rest (see config_resolve_xdp_mem()).
 */
struct xdp_mem_config {
	size_t chunk_size;
	size_t num_chunks;
	size_t num_rx_chunks;
	size_t num_tx_chunks;
	size_t chunk_alignment;
	size_t buffer_headroom;
	size_t xdp_num_fill_descs;
	size_t xdp_num_rx_descs;
	size_t xdp_num_tx_descs;
	size_t xdp_num_comp_descs;
	bool xdp_unaligned_mode;
	size_t tx_metadata_len;
};

int config_read_from_file(const char *config_file);
int config_set_defaults(bool mirror_enabled);
void config_print_values(void);
bool config_sanity_check(bool mirror_enabled);
void config_free(void);
bool config_is_tc_active(enum stat_frame_type type);
void config_print_separator(void);
int config_resolve_xdp_mem(const struct traffic_class_config *tc_config,
			   struct xdp_mem_config *mem_config);

static inline bool config_have_busy_poll(void)
{
#if defined(HAVE_SO_BUSY_POLL) && defined(HAVE_SO_PREFER_BUSY_POLL) &&                             \
	defined(HAVE_SO_BUSY_POLL_BUDGET)
	return true;
#else
	return false;
#endif
}

static inline bool config_have_mosquitto(void)
{
#if defined(WITH_MQTT)
	return true;
#else
	return false;
#endif
}

static inline bool config_have_xdp_tx_time(void)
{
#ifdef HAVE_XDP_TX_TIME
	return true;
#else
	return false;
#endif
}

static inline bool config_have_rx_timestamp(void)
{
#ifdef RX_TIMESTAMP
	return true;
#else
	return false;
#endif
}

static inline bool config_have_tx_timestamp(void)
{
#ifdef TX_TIMESTAMP
	return true;
#else
	return false;
#endif
}

static inline const char *socket_type_to_string(enum socket_type sock_type)
{
	switch (sock_type) {
	case SOCKET_TYPE_AF_PACKET:
		return "AF_PACKET";
	case SOCKET_TYPE_AF_XDP:
		return "AF_XDP";
	case SOCKET_TYPE_DPDK:
		return "DPDK";
	default:
		return "Unknown";
	}
}

/* RX HW timestamping (AF_XDP or AF_PACKET) is limited to TC_XDP classes. */
static inline bool config_class_rx_timestamp_enabled(enum stat_frame_type frame_type)
{
	return config_have_rx_timestamp() && (BIT(frame_type) & TC_XDP);
}

/* TX HW timestamping (AF_XDP or AF_PACKET), opted in per class via TxTimeStampEnabled. */
static inline bool config_class_tx_timestamp_enabled(enum stat_frame_type frame_type)
{
	return config_have_tx_timestamp() && app_config.classes[frame_type].tx_hwtstamp_enabled;
}

#endif /* _CONFIG_H_ */
