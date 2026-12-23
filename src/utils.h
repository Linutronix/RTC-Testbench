/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (C) 2020-2026 Linutronix GmbH
 * Author Kurt Kanzenbach <kurt@linutronix.de>
 */

#ifndef _UTILS_H_
#define _UTILS_H_

#include <endian.h>
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

#include "config.h"
#include "log.h"
#include "net_def.h"
#include "security.h"
#include "stat.h"

/* timing */
#ifndef MAX_CLOCKS
#define MAX_CLOCKS 16
#endif

#ifndef CLOCK_AUX
#define CLOCK_AUX MAX_CLOCKS
#define MAX_AUX_CLOCKS 8
#endif

#define MSEC_PER_SEC 1000
#define USEC_PER_SEC 1000000
#define NSEC_PER_SEC 1000000000LL

#define __unused __attribute__((unused))

static inline void ns_to_ts(int64_t ns, struct timespec *ts)
{
	ts->tv_sec = ns / NSEC_PER_SEC;
	ts->tv_nsec = ns % NSEC_PER_SEC;
}

static inline int64_t ts_to_ns(const struct timespec *ts)
{
	return ts->tv_sec * NSEC_PER_SEC + ts->tv_nsec;
}

void increment_period(struct timespec *time, int64_t period_ns);

void swap_mac_addresses(void *buffer, size_t len);

/*
 * Insert a VLAN tag in place into the frame of len bytes at buffer. The frame grows by the size
 * of the tag, room is the number of bytes available from buffer on (for AF_XDP the data size of
 * the buffer, see xdp_buffer_data_size()). Returns -ENOSPC and leaves the frame untouched if the
 * tagged frame does not fit.
 */
int insert_vlan_tag(void *buffer, size_t len, size_t room, uint16_t ether_type, uint16_t vlan_tci);

/*
 * This function takes an received Ethernet frame by AF_PACKET sockets and performs two tasks:
 *
 *  1.) Inject VLAN header
 *  2.) Swap source and destination
 *
 * This function does nothing when the @newFrame isn't sufficent in length.
 */
void build_vlan_frame_from_rx(const unsigned char *old_frame, size_t old_frame_len,
			      unsigned char *new_frame, size_t new_frame_len, uint16_t ether_type,
			      uint16_t vlan_tci);

/*
 * The following function prepares an already initialized PROFINET Ethernet frame for final
 * transmission. Depending on traffic class and security modes, different actions have to be taken
 * e.g., adjusting the cycle counter and perform authentifcation and/or encryption.
 */

struct prepare_frame_config {
	enum security_mode mode;
	struct security_context *security_context;
	const unsigned char *iv_prefix;
	const unsigned char *payload_pattern;
	size_t payload_pattern_length;
	unsigned char *frame_data;
	size_t frame_length;
	size_t num_frames_per_cycle;
	uint64_t sequence_counter;
	uint64_t tx_timestamp;
	uint32_t meta_data_offset;
	enum stat_frame_type frame_type;
	enum protocol_type protocol_type;
};

int prepare_frame_for_tx(const struct prepare_frame_config *frame_config);

void prepare_iv(const unsigned char *iv_prefix, uint64_t sequence_counter, struct security_iv *iv);

void prepare_openssl(struct security_context *context);

int get_thread_start_time(uint64_t base_offset, struct timespec *wakeup_time);

/* Returns CLOCK_TAI minus CLOCK_REALTIME, in ns (0 if not set by ptp4l/phc2sys). */
int64_t get_tai_offset_ns(void);

/* Must be called once at startup, before any RT threads start. See get_tai_offset_ns(). */
void init_tai_offset(void);

void configure_cpu_latency(void);
void restore_cpu_latency(void);

/* error handling */
void pthread_error(int ret, const char *message);

/* Printing */
void print_mac_address(const unsigned char *mac_address);
void print_payload_pattern(const char *payload_pattern, size_t payload_pattern_length);
void print_cpu_list(const int *cpus, size_t cpus_len);
void print_clockid(clockid_t clock);

#define ARRAY_SIZE(x) (sizeof(x) / sizeof((x)[0]))

#define BIT(x) (1ULL << (x))

/*
 * Meta data handling
 *
 * The sequence counter is converted into a 48 bit cycle counter and the frame number within the
 * cycle. See struct reference_meta_data for the layout. The sequence counter is therefore only
 * reconstructed modulo 2^48 * num_frames_per_cycle, which is never reached in practice.
 */
static inline uint64_t meta_data_to_sequence_counter(const struct reference_meta_data *meta,
						     size_t num_frames_per_cycle)
{
	uint32_t frame_counter, cycle_counter;
	uint64_t cycle;

	frame_counter = be32toh(meta->frame_counter);
	cycle_counter = be32toh(meta->cycle_counter);

	cycle = ((uint64_t)(frame_counter >> META_DATA_FRAME_NUMBER_BITS)
		 << META_DATA_CYCLE_LOW_BITS) |
		cycle_counter;

	return cycle * num_frames_per_cycle + (frame_counter & META_DATA_FRAME_NUMBER_MASK);
}

static inline void sequence_counter_to_meta_data(struct reference_meta_data *meta,
						 uint64_t sequence_counter,
						 size_t num_frames_per_cycle)
{
	uint32_t cycle_high, frame;
	uint64_t cycle;

	cycle = sequence_counter / num_frames_per_cycle;
	frame = (sequence_counter % num_frames_per_cycle) & META_DATA_FRAME_NUMBER_MASK;
	cycle_high = (cycle >> META_DATA_CYCLE_LOW_BITS) & META_DATA_CYCLE_HIGH_MASK;

	meta->frame_counter = htobe32((cycle_high << META_DATA_FRAME_NUMBER_BITS) | frame);
	meta->cycle_counter = htobe32((uint32_t)cycle);
}

static inline void tx_timestamp_to_meta_data(struct reference_meta_data *meta, uint64_t timestamp)
{
	meta->tx_timestamp = htobe64(timestamp);
}

static inline uint64_t meta_data_to_tx_timestamp(const struct reference_meta_data *meta)
{
	uint64_t tx_timestamp;

	tx_timestamp = be64toh(meta->tx_timestamp);

	return tx_timestamp;
}

static inline void app_clock_get(struct timespec *time)
{
	int ret;

	/* clock_gettime(AppClockId) can fail due to missing clocks e.g. CLOCK_AUX */
	ret = clock_gettime(app_config.application_clock_id, time);
	if (ret) {
		log_message(LOG_LEVEL_ERROR, "STAT: clock_gettime() failed: %s!\n",
			    strerror(errno));
		memset(time, '\0', sizeof(*time));
	}
}

static inline void set_mirror_tx_timestamp_est(struct reference_meta_data *meta)
{
	struct timespec now;

	app_clock_get(&now);

	/*
	 * This is rather an estimation for the Tx timestamp. In case we do use PROFINET security,
	 * the Tx timestamp is embedded into the frame upon *receive*, because the Rx thread calls
	 * OpenSSL to authenticate and encrypt the frame afterwards. This means, we cannot update
	 * the Tx timestamp on Tx without breaking the checksums etc.
	 */
	tx_timestamp_to_meta_data(meta,
				  ts_to_ns(&now) + (app_config.application_tx_base_offset_ns -
						    app_config.application_rx_base_offset_ns));
}

static inline void set_mirror_tx_timestamp(const struct traffic_class_config *conf,
					   unsigned char *frame_data, size_t frame_size,
					   size_t num_frames, uint32_t meta_data_offset)
{
	struct timespec tx_time;

	/* Only update for non-secure frames. See comment in set_mirror_tx_timestamp_est(). */
	if (conf->security_mode != SECURITY_MODE_NONE)
		return;

	app_clock_get(&tx_time);
	for (int i = 0; i < (int)num_frames; i++) {
		unsigned char *data = frame_data + i * frame_size;
		struct reference_meta_data *meta_data;

		meta_data = (struct reference_meta_data *)(data + meta_data_offset);
		tx_timestamp_to_meta_data(meta_data, ts_to_ns(&tx_time));
	}
}

static inline uint64_t get_sequence_counter(const unsigned char *frame_data,
					    uint32_t meta_data_offset, size_t num_frames_per_cycle)
{
	struct reference_meta_data *meta_data;

	meta_data = (struct reference_meta_data *)(frame_data + meta_data_offset);

	return meta_data_to_sequence_counter(meta_data, num_frames_per_cycle);
}

static inline void set_sequence_counter(unsigned char *frame_data, uint32_t meta_data_offset,
					uint64_t sequence_counter, size_t num_frames_per_cycle)
{
	struct reference_meta_data *meta_data;

	meta_data = (struct reference_meta_data *)(frame_data + meta_data_offset);

	sequence_counter_to_meta_data(meta_data, sequence_counter, num_frames_per_cycle);
}

uint32_t get_meta_data_offset(enum stat_frame_type frame_type, enum security_mode security_mode);

/* snprintf */
static inline int snprintf_err_handling(char **buffer, size_t *len, int ret)
{
	/* Error? */
	if (ret < 0)
		return -EINVAL;

	/* Buffer too small? */
	if ((size_t)ret >= *len)
		return -EINVAL;

	/* All good */
	*buffer += ret;
	*len -= ret;

	return 0;
}

#endif /* _UTILS_H_ */
