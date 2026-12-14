// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (C) 2020-2026 Linutronix GmbH
 * Author Kurt Kanzenbach <kurt@linutronix.de>
 */

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "config.h"
#include "log.h"
#include "net.h"
#include "net_def.h"
#include "stat.h"
#include "tc.h"
#include "thread.h"
#include "udp_thread.h"
#include "utils.h"

static void udp_initialize_frame(struct thread_context *thread_context, unsigned char *frame_data,
				 size_t frame_length, const unsigned char __unused *source,
				 const unsigned char __unused *destination)
{
	const struct traffic_class_config *udp_config = thread_context->conf;
	struct reference_meta_data *meta;

	/* Initialize to zero */
	memset(frame_data, '\0', frame_length);

	/*
	 * UdpFrame:
	 *   Cycle counter
	 *   Payload
	 *   Padding to maxFrame
	 */

	/* Payload: SequenceCounter + Data */
	meta = (struct reference_meta_data *)frame_data;
	memcpy(frame_data + sizeof(*meta), udp_config->payload_pattern,
	       udp_config->payload_pattern_length);

	/* Padding: '\0' */
}

static int udp_rx_frame(void *data, unsigned char *frame_data, size_t len)
{
	struct thread_context *thread_context = data;
	const struct traffic_class_config *udp_config = thread_context->conf;
	const unsigned char *expected_pattern = (const unsigned char *)udp_config->payload_pattern;
	const size_t expected_pattern_length = udp_config->payload_pattern_length;
	const size_t num_frames_per_cycle = udp_config->num_frames_per_cycle;
	const bool mirror_enabled = udp_config->rx_mirror_enabled;
	const bool ignore_rx_errors = udp_config->ignore_rx_errors;
	const size_t frame_length = udp_config->frame_length;
	bool out_of_order, payload_mismatch, frame_id_mismatch;
	struct reference_meta_data *meta;
	uint64_t sequence_counter;
	uint64_t tx_timestamp;

	/* Process received frame. */
	if (len != frame_length) {
		log_message(LOG_LEVEL_WARNING, "%sRx: Frame with wrong length received!\n",
			    thread_context->traffic_class);
		return -EINVAL;
	}

	/* Check cycle counter and payload. UDP frames carry no headers. */
	meta = (struct reference_meta_data *)frame_data;
	sequence_counter = meta_data_to_sequence_counter(meta, num_frames_per_cycle);

	tx_timestamp = meta_data_to_tx_timestamp(meta);
	set_mirror_tx_timestamp_est(meta);

	out_of_order = sequence_counter != thread_context->rx_sequence_counter;
	payload_mismatch =
		memcmp(frame_data + sizeof(*meta), expected_pattern, expected_pattern_length);
	frame_id_mismatch = false;

	stat_frame_received(thread_context->frame_type, sequence_counter, out_of_order,
			    payload_mismatch, frame_id_mismatch, tx_timestamp, 0, 0);

	if (out_of_order) {
		if (!ignore_rx_errors)
			log_message(LOG_LEVEL_WARNING,
				    "%sRx: frame[%" PRIu64 "] SequenceCounter mismatch: %" PRIu64
				    "!\n",
				    thread_context->traffic_class, sequence_counter,
				    thread_context->rx_sequence_counter);
		thread_context->rx_sequence_counter++;
	}

	if (payload_mismatch)
		log_message(LOG_LEVEL_WARNING,
			    "%sRx: frame[%" PRIu64 "] Payload Pattern mismatch!\n",
			    thread_context->traffic_class, sequence_counter);

	thread_context->rx_sequence_counter++;

	/* If mirror enabled, store the frame for Tx later. */
	if (!mirror_enabled)
		return 0;

	ring_buffer_add(thread_context->mirror_buffer, frame_data, len);

	return 0;
}

static int udp_create_socket(struct thread_context *ctx)
{
	const struct traffic_class_config *conf = ctx->conf;

	return create_udp_socket(conf->l3_destination, conf->l3_source, conf->l3_port,
				 conf->socket_priority, &ctx->destination, &ctx->dest_len);
}

static int udp_threads_create(struct thread_context *ctx, enum stat_frame_type frame_type)
{
	int ret;

	if (!config_is_tc_active(frame_type))
		return 0;

	ctx->conf = &app_config.classes[frame_type];
	ctx->frame_type = frame_type;
	ctx->traffic_class = stat_frame_type_to_string(frame_type);
	ctx->frame_id = 0;

	ctx->desc = calloc(1, sizeof(*ctx->desc));
	if (!ctx->desc) {
		fprintf(stderr, "Failed to allocate %s TC description!\n", ctx->traffic_class);
		return -ENOMEM;
	}

	ctx->desc->tx_model = TC_TX_BURST;
	ctx->desc->ops.initialize_frame = udp_initialize_frame;
	ctx->desc->ops.receive_frame = udp_rx_frame;
	ctx->desc->ops.create_socket = udp_create_socket;
	ctx->desc->ops.tx_thread = tc_tx_thread;
	ctx->desc->ops.rx_thread = tc_rx_thread;

	ret = tc_threads_create(ctx);
	if (ret)
		free(ctx->desc);

	return ret;
}

int udp_low_threads_create(struct thread_context *thread_context)
{
	return udp_threads_create(thread_context, UDP_LOW_FRAME_TYPE);
}

void udp_low_threads_free(struct thread_context *thread_context)
{
	tc_threads_free(thread_context);
}

void udp_low_threads_wait_for_finish(struct thread_context *thread_context)
{
	tc_threads_wait_for_finish(thread_context);
}

int udp_high_threads_create(struct thread_context *thread_context)
{
	return udp_threads_create(thread_context, UDP_HIGH_FRAME_TYPE);
}

void udp_high_threads_free(struct thread_context *thread_context)
{
	tc_threads_free(thread_context);
}

void udp_high_threads_wait_for_finish(struct thread_context *thread_context)
{
	tc_threads_wait_for_finish(thread_context);
}
