// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (C) 2026 Linutronix GmbH
 * Copyright (C) 2026 Intel Corporation
 * Author Kurt Kanzenbach <kurt@linutronix.de>
 * Author Hector Blanco Alcaine <hector.blanco.alcaine@intel.com>
 */

#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <arpa/inet.h>

#include <linux/if_ether.h>
#include <linux/if_link.h>
#include <linux/if_packet.h>
#include <linux/if_vlan.h>

#include "config.h"
#include "log.h"
#include "net.h"
#include "packet.h"
#include "profinet.h"
#include "security.h"
#include "stat.h"
#include "tb.h"
#include "tc.h"
#include "thread.h"
#include "tx_time.h"
#include "utils.h"
#include "workload.h"
#include "xdp.h"

int tc_sleep_until(const struct thread_context *ctx, struct timespec *wakeup, uint64_t cycle_time)
{
	int ret;

	increment_period(wakeup, cycle_time);

	do {
		ret = clock_nanosleep(app_config.application_clock_id, TIMER_ABSTIME, wakeup, NULL);
	} while (ret == EINTR);

	if (ret)
		/* Called from RT context -> log_message(). */
		log_message(LOG_LEVEL_ERROR, "%s: clock_nanosleep() failed: %s\n",
			    ctx->traffic_class, strerror(ret));

	return ret;
}

int tc_wait_for_tx(struct thread_context *ctx)
{
	struct timespec timeout;
	int ret;

	clock_gettime(CLOCK_MONOTONIC, &timeout);
	timeout.tv_sec++;

	pthread_mutex_lock(&ctx->data_mutex);
	ret = pthread_cond_timedwait(&ctx->data_cond_var, &ctx->data_mutex, &timeout);
	pthread_mutex_unlock(&ctx->data_mutex);

	return ret;
}

int tc_wait_for_tx_burst(struct thread_context *ctx, size_t *num_frames)
{
	struct timespec timeout;
	int ret;

	clock_gettime(CLOCK_MONOTONIC, &timeout);
	timeout.tv_sec++;

	pthread_mutex_lock(&ctx->data_mutex);
	ret = pthread_cond_timedwait(&ctx->data_cond_var, &ctx->data_mutex, &timeout);
	*num_frames = ctx->num_frames_available;
	ctx->num_frames_available = 0;
	pthread_mutex_unlock(&ctx->data_mutex);

	return ret;
}

void tc_signal_next(struct thread_context *ctx)
{
	if (!ctx->next)
		return;

	pthread_mutex_lock(&ctx->next->data_mutex);
	if (app_config.application_rx_triggered_tx && ctx->next->conf->rx_mirror_enabled)
		ctx->next->tx_chain_ready = true;
	pthread_cond_signal(&ctx->next->data_cond_var);
	pthread_mutex_unlock(&ctx->next->data_mutex);
}

static bool tc_rx_triggered_tx(const struct thread_context *ctx)
{
	return app_config.application_rx_triggered_tx && ctx->conf->rx_mirror_enabled;
}

static void tc_signal_rx_to_tx(struct thread_context *ctx)
{
	pthread_mutex_lock(&ctx->data_mutex);
	ctx->rx_ready_for_tx = true;
	pthread_cond_signal(&ctx->data_cond_var);
	pthread_mutex_unlock(&ctx->data_mutex);
}

/* Signal workload completion and, in Rx-triggered Tx mode, release the matching Tx thread. */
static void tc_rx_done(struct thread_context *ctx, unsigned int received)
{
	if (tc_rx_triggered_tx(ctx)) {
		workload_signal_and_wait(ctx, received);
		if (!ctx->stop)
			tc_signal_rx_to_tx(ctx);
	} else {
		workload_signal(ctx, received);
	}
}

struct tc_samples {
	uint64_t tx_frames;   /* Frames transmitted so far */
	uint64_t idle_cycles; /* Cycles without Tx since the first transmitted frame */
	bool done;            /* All samples sent */
};

/*
 * ApplicationSamples limits the number of cycles to transmit. The head of each Tx chain, i.e., the
 * first PROFINET traffic class and GenericL2, counts the frames it transmits. Counting frames
 * instead of cycles skips idle cycles, e.g., on mirror until reference starts. Once all samples
 * are sent, the reference stops transmitting and signaling the next traffic class. Thereby, the
 * whole chain stops transmitting. The mirror keeps mirroring late frames until it is stopped.
 *
 * The mirror only transmits what it receives. In case of frame loss, it would wait forever.
 * Therefore, it is also done after one second, but at least ten cycles, without any frames once
 * the reference started.
 */
static void tc_samples_account(const struct thread_context *ctx, struct tc_samples *samples,
			       size_t num_frames)
{
	const uint64_t cycle_time_ns = app_config.application_base_cycle_time_ns;
	bool mirror_timeout;

	if (!app_config.application_samples || samples->done ||
	    !(ctx->is_first || ctx->desc->tx_model == TC_TX_STANDALONE))
		return;

	if (num_frames) {
		samples->tx_frames += num_frames;
		samples->idle_cycles = 0;
	} else if (samples->tx_frames) {
		samples->idle_cycles++;
	}

	mirror_timeout = ctx->conf->rx_mirror_enabled && samples->idle_cycles >= 10 &&
			 samples->idle_cycles * cycle_time_ns >= NSEC_PER_SEC;

	if (samples->tx_frames / ctx->conf->num_frames_per_cycle < app_config.application_samples &&
	    !mirror_timeout)
		return;

	samples->done = true;
	tb_samples_done();
}

/* Without all threads, a run limited by ApplicationSamples may never complete. Stop it. */
static void *tc_thread_failed(void)
{
	if (app_config.application_samples)
		tb_stop();

	return NULL;
}

static enum tc_tx_wait_result tc_wait_for_tx_cycle(struct thread_context *ctx,
						   struct timespec *wakeup_time, size_t *num_frames)
{
	const uint64_t cycle_time_ns = app_config.application_base_cycle_time_ns;
	const struct traffic_class_config *conf = ctx->conf;
	int ret;

	if (tc_rx_triggered_tx(ctx)) {
		struct timespec timeout;

		clock_gettime(CLOCK_MONOTONIC, &timeout);
		timeout.tv_sec++;

		/* Wait for Rx to complete before proceeding with Tx. */
		pthread_mutex_lock(&ctx->data_mutex);
		while (!ctx->rx_ready_for_tx || (ctx->desc->tx_model != TC_TX_STANDALONE &&
						 !ctx->is_first && !ctx->tx_chain_ready)) {
			ret = pthread_cond_timedwait(&ctx->data_cond_var, &ctx->data_mutex,
						     &timeout);
			if (ret == ETIMEDOUT) {
				pthread_mutex_unlock(&ctx->data_mutex);
				return TC_TX_WAIT_STOP;
			}
		}
		ctx->rx_ready_for_tx = false;
		ctx->tx_chain_ready = false;
		pthread_mutex_unlock(&ctx->data_mutex);
		*num_frames = conf->num_frames_per_cycle;
		return TC_TX_WAIT_SEND;
	}

	/*
	 * Burst traffic classes are triggered by the previous traffic class just like the
	 * cyclic ones. However, frames are only transmitted in cycles for which the Tx
	 * generation thread marked them as available.
	 */
	if (ctx->desc->tx_model == TC_TX_BURST) {
		ret = tc_wait_for_tx_burst(ctx, num_frames);
		return ret == ETIMEDOUT ? TC_TX_WAIT_STOP : TC_TX_WAIT_SEND;
	}

	*num_frames = conf->num_frames_per_cycle;

	/* Standalone traffic classes just use clock_nanosleep() below. */
	if (ctx->desc->tx_model != TC_TX_STANDALONE && !ctx->is_first) {
		/* In case of shutdown a signal may be missing. */
		ret = tc_wait_for_tx(ctx);
		return ret == ETIMEDOUT ? TC_TX_WAIT_STOP : TC_TX_WAIT_SEND;
	}

	ret = tc_sleep_until(ctx, wakeup_time, cycle_time_ns);

	return ret ? TC_TX_WAIT_ERROR : TC_TX_WAIT_SEND;
}

void *tc_tx_gen_thread(void *data)
{
	struct thread_context *ctx = data;
	const struct traffic_class_config *conf = ctx->conf;
	uint64_t num_frames = conf->num_frames_per_cycle;
	uint64_t cycle_time_ns = conf->burst_period_ns;
	pthread_mutex_t *mutex = &ctx->data_mutex;
	struct timespec wakeup_time;
	int ret;

	ret = get_thread_start_time(0, &wakeup_time);
	if (ret) {
		log_message(LOG_LEVEL_ERROR,
			    "%sTxGen: Failed to calculate thread start time: %s!\n",
			    ctx->traffic_class, strerror(errno));
		return tc_thread_failed();
	}

	while (!ctx->stop) {
		/* Wait until next period */
		ret = tc_sleep_until(ctx, &wakeup_time, cycle_time_ns);
		if (ret)
			return tc_thread_failed();

		/* Generate frames */
		pthread_mutex_lock(mutex);
		ctx->num_frames_available = num_frames;
		pthread_mutex_unlock(mutex);
	}

	return NULL;
}

static void tc_frame_start(const struct traffic_class_config *conf, unsigned char **frame,
			   size_t *len)
{
	/*
	 * In case both AF_XDP and Tx Launch Time or Tx HW Timestamp are enabled the payload
	 * starts at: frame_data + sizeof(struct xsk_tx_metadata)
	 */
#if defined(HAVE_XDP_TX_TIME) || defined(TX_TIMESTAMP)
	if (conf->socket_type == SOCKET_TYPE_AF_XDP &&
	    (conf->tx_time_enabled || conf->tx_hwtstamp_enabled)) {
		*frame += sizeof(struct xsk_tx_metadata);
		*len -= sizeof(struct xsk_tx_metadata);
	}
#else
	(void)conf;
	(void)frame;
	(void)len;
#endif
}

static void tc_initialize_frames(struct thread_context *ctx, unsigned char *frame_data,
				 size_t num_frames, const unsigned char *source,
				 const unsigned char *destination)
{
	const struct traffic_class_desc *desc = ctx->desc;
	size_t i;

	for (i = 0; i < num_frames; i++) {
		unsigned char *frame = frame_idx(frame_data, i);
		size_t frame_length = MAX_FRAME_SIZE;

		/* Apply XDP TxMetaData offset */
		tc_frame_start(ctx->conf, &frame, &frame_length);

		desc->ops.initialize_frame(ctx, frame, frame_length, source, destination);
	}
}

static void tc_xdp_initialize_frames(struct thread_context *ctx, const struct mem_pool *pool,
				     const unsigned char *source, const unsigned char *destination)
{
	const struct traffic_class_desc *desc = ctx->desc;
	size_t i;

	for (i = 0; i < pool->cfg.num_tx_chunks; i++) {
		/*
		 * The Data area of a Tx buffer starts after the headroom and the metadata, at the
		 * same place as in an Rx buffer, and ends with the buffer. The frame template is
		 * written into it: the frame length sent on the wire is FrameLength, which the
		 * configuration check fits into it. The Tx buffers are in the Tx chunks.
		 */
		unsigned char *data =
			mem_pool_chunk_ptr(pool, pool->cfg.num_rx_chunks + i) + pool->data_offset;
		size_t data_length = mem_pool_buffer_data_size(pool);

		desc->ops.initialize_frame(ctx, data, data_length, source, destination);
	}
}

/*
 * Draining must happen after the caller records its Tx SW timestamp: a completion can
 * arrive fast enough that draining first would make the recorded SW timestamp race behind
 * the real HW Tx timestamp, turning valid completions into false TxHwTimestampMissing misses.
 */
static void tc_process_tx_completions(struct thread_context *ctx, int socket_fd)
{
	const struct traffic_class_config *conf = ctx->conf;
	struct packet_tx_completion_request completion_req = {
		.traffic_class = ctx->traffic_class,
		.socket_fd = socket_fd,
		.frame_type = ctx->frame_type,
		.meta_data_offset = ctx->meta_data_offset,
		.num_frames_per_cycle = conf->num_frames_per_cycle,
	};

	packet_process_tx_completions(ctx->packet_context, &completion_req);
}

static int tc_send_messages(struct thread_context *ctx, int socket_fd, unsigned char *frame_data,
			    size_t num_frames, uint64_t duration)
{
	const struct traffic_class_config *conf = ctx->conf;
	struct packet_send_request send_req = {
		.traffic_class = ctx->traffic_class,
		.socket_fd = socket_fd,
		.destination = &ctx->destination,
		.dest_len = ctx->dest_len,
		.frame_data = frame_data,
		.num_frames = num_frames,
		.frame_length = conf->frame_length,
		.duration = duration,
		.tx_time_offset = conf->tx_time_offset_ns,
		.meta_data_offset = ctx->meta_data_offset,
		.mirror_enabled = conf->rx_mirror_enabled,
		.tx_time_enabled = conf->tx_time_enabled,
		.tx_hwtstamp_enabled = config_class_tx_timestamp_enabled(ctx->frame_type),
	};

	return packet_send_messages(ctx->packet_context, &send_req);
}

static int tc_send_frames(struct thread_context *ctx, unsigned char *frame_data, size_t num_frames,
			  int socket_fd, uint64_t duration)
{
	const struct traffic_class_config *conf = ctx->conf;
	int len, i;

	/* Adjust meta data */
	set_mirror_tx_timestamp(conf, frame_data, conf->frame_length, num_frames,
				ctx->meta_data_offset);

	/* Send it */
	len = tc_send_messages(ctx, socket_fd, frame_data, num_frames, duration);

	for (i = 0; i < len; i++) {
		uint64_t sequence_counter;

		sequence_counter =
			get_sequence_counter(frame_data + i * conf->frame_length,
					     ctx->meta_data_offset, conf->num_frames_per_cycle);

		stat_frame_sent(ctx->frame_type, sequence_counter);
	}

	if (config_class_tx_timestamp_enabled(ctx->frame_type))
		tc_process_tx_completions(ctx, socket_fd);

	return len;
}

static int tc_gen_and_send_frames(struct thread_context *ctx, int socket_fd,
				  uint64_t sequence_counter_begin, uint64_t duration)
{
	const struct traffic_class_config *conf = ctx->conf;
	struct timespec tx_time = {};
	size_t i;
	int len;

	app_clock_get(&tx_time);

	for (i = 0; i < conf->num_frames_per_cycle; i++) {
		struct prepare_frame_config frame_config;
		int err;

		frame_config.mode = conf->security_mode;
		frame_config.security_context = ctx->tx_security_context;
		frame_config.iv_prefix = (const unsigned char *)conf->security_iv_prefix;
		frame_config.payload_pattern = ctx->payload_pattern;
		frame_config.payload_pattern_length = ctx->payload_pattern_length;
		frame_config.frame_data = frame_idx(ctx->tx_frame_data, i);
		frame_config.frame_length = conf->frame_length;
		frame_config.num_frames_per_cycle = conf->num_frames_per_cycle;
		frame_config.sequence_counter = sequence_counter_begin + i;
		frame_config.tx_timestamp = ts_to_ns(&tx_time);
		frame_config.meta_data_offset = ctx->meta_data_offset;
		frame_config.frame_type = ctx->frame_type;
		frame_config.protocol_type = conf->protocol_type;

		err = prepare_frame_for_tx(&frame_config);
		if (err)
			log_message(LOG_LEVEL_ERROR, "%sTx: Failed to prepare frame for Tx!\n",
				    ctx->traffic_class);
	}

	/* Send it */
	len = tc_send_messages(ctx, socket_fd, ctx->tx_frame_data, conf->num_frames_per_cycle,
			       duration);

	if (len > 0)
		stat_frames_sent_batch(ctx->frame_type, sequence_counter_begin, len);

	if (config_class_tx_timestamp_enabled(ctx->frame_type))
		tc_process_tx_completions(ctx, socket_fd);

	return len;
}

static void tc_gen_and_send_xdp_frames(struct thread_context *ctx, struct xdp_socket *xsk,
				       uint64_t sequence_counter, uint64_t duration,
				       uint32_t *frame_number)
{
	const struct traffic_class_config *conf = ctx->conf;
	struct xdp_tx_time tx_time = {
		.traffic_class = ctx->traffic_class,
		.tx_time_offset = conf->tx_time_offset_ns,
		.num_frames_per_cycle = conf->num_frames_per_cycle,
		.sequence_counter_begin = sequence_counter,
		.duration = duration,
	};
	struct xdp_gen_config xdp = {
		.mode = conf->security_mode,
		.security_context = ctx->tx_security_context,
		.iv_prefix = (const unsigned char *)conf->security_iv_prefix,
		.payload_pattern = ctx->payload_pattern,
		.payload_pattern_length = ctx->payload_pattern_length,
		.frame_length = conf->frame_length,
		.num_frames_per_cycle = conf->num_frames_per_cycle,
		.frame_number = frame_number,
		.sequence_counter_begin = sequence_counter,
		.meta_data_offset = ctx->meta_data_offset,
		.frame_type = ctx->frame_type,
		.tx_time = conf->tx_time_enabled ? &tx_time : NULL,
		.protocol_type = conf->protocol_type,
	};

	xdp_gen_and_send_frames(xsk, &xdp);
}

/*
 * Layer 2 traffic classes send their frames to the configured destination MAC address via the
 * configured interface. Layer 3 traffic classes resolve their destination on socket creation.
 */
static int tc_init_l2_destination(struct thread_context *ctx)
{
	const struct traffic_class_config *conf = ctx->conf;
	struct sockaddr_ll *destination;
	unsigned int if_index;

	if_index = if_nametoindex(conf->interface);
	if (!if_index) {
		log_message(LOG_LEVEL_ERROR, "%sTx: if_nametoindex() failed!\n",
			    ctx->traffic_class);
		return -EINVAL;
	}

	destination = (struct sockaddr_ll *)&ctx->destination;
	memset(destination, '\0', sizeof(*destination));
	destination->sll_family = PF_PACKET;
	destination->sll_ifindex = if_index;
	destination->sll_halen = ETH_ALEN;
	memcpy(destination->sll_addr, conf->l2_destination, ETH_ALEN);
	ctx->dest_len = sizeof(*destination);

	return 0;
}

void *tc_tx_thread(void *data)
{
	struct thread_context *ctx = data;
	const struct traffic_class_config *conf = ctx->conf;
	size_t received_frames_length = MAX_FRAME_SIZE * conf->num_frames_per_cycle;
	struct security_context *security_context = ctx->tx_security_context;
	unsigned char *received_frames = ctx->rx_frame_data;
	const bool mirror_enabled = conf->rx_mirror_enabled;
	struct tc_samples samples = {};
	uint64_t sequence_counter = 0;
	struct timespec wakeup_time;
	uint64_t duration = 0;
	int ret, socket_fd;

	socket_fd = ctx->socket_fd;

	/* The frame duration is only required to calculate the Tx launch time. */
	if (conf->tx_time_enabled) {
		uint32_t link_speed;

		ret = get_interface_link_speed(conf->interface, &link_speed);
		if (ret) {
			log_message(LOG_LEVEL_ERROR, "%sTx: Failed to get link speed!\n",
				    ctx->traffic_class);
			return tc_thread_failed();
		}

		duration = tx_time_get_frame_duration(link_speed, conf->frame_length);
	}

	if (!(BIT(ctx->frame_type) & TC_L3)) {
		ret = tc_init_l2_destination(ctx);
		if (ret)
			return tc_thread_failed();
	}

	tc_initialize_frames(ctx, ctx->tx_frame_data, conf->num_frames_per_cycle, ctx->source,
			     conf->l2_destination);

	prepare_openssl(security_context);

	ret = get_thread_start_time(app_config.application_tx_base_offset_ns, &wakeup_time);
	if (ret) {
		log_message(LOG_LEVEL_ERROR, "%sTx: Failed to calculate thread start time: %s!\n",
			    ctx->traffic_class, strerror(errno));
		return tc_thread_failed();
	}

	while (!ctx->stop) {
		enum tc_tx_wait_result wait;
		size_t num_frames;

		wait = tc_wait_for_tx_cycle(ctx, &wakeup_time, &num_frames);
		if (wait == TC_TX_WAIT_STOP)
			continue;
		if (wait == TC_TX_WAIT_ERROR)
			return tc_thread_failed();

		/* All samples sent. Stay idle until the application stops. */
		if (samples.done && !mirror_enabled)
			continue;

		workload_check_finished(ctx);

		/*
		 * Send TC frames, two possibilites:
		 *  a) Generate it, or
		 *  b) Use received ones if mirror enabled
		 */
		if (!mirror_enabled) {
			if (num_frames) {
				tc_gen_and_send_frames(ctx, socket_fd, sequence_counter, duration);

				sequence_counter += conf->num_frames_per_cycle;
			}
		} else {
			size_t len;

			ring_buffer_fetch(ctx->mirror_buffer, received_frames,
					  received_frames_length, &len);

			/* Len should be a multiple of frame size */
			num_frames = len / conf->frame_length;
			tc_send_frames(ctx, received_frames, num_frames, socket_fd, duration);
		}

		tc_signal_next(ctx);

		if (ctx->is_last || ctx->desc->tx_model == TC_TX_STANDALONE)
			stat_update();

		tc_samples_account(ctx, &samples, num_frames);
	}

	/* Process Tx completions of the last cycle. */
	if (config_class_tx_timestamp_enabled(ctx->frame_type))
		tc_process_tx_completions(ctx, socket_fd);

	return NULL;
}

void *tc_xdp_tx_thread(void *data)
{
	struct thread_context *ctx = data;
	const struct traffic_class_config *conf = ctx->conf;
	struct security_context *security_context = ctx->tx_security_context;
	const bool mirror_enabled = conf->rx_mirror_enabled;
	struct tc_samples samples = {};
	uint64_t sequence_counter = 0;
	struct timespec wakeup_time;
	struct xdp_socket *xsk;
	uint32_t frame_number;
	uint32_t link_speed;
	uint64_t duration;
	int ret;

	xsk = ctx->xsk;
	/* UMEM chunk of the next Tx frame: the Tx chunks follow the Rx chunks. */
	frame_number = xsk->umem.pool.cfg.num_rx_chunks;
	xsk->tx_hwts.rtt = &round_trip_contexts[ctx->frame_type];
	xsk->tx_hwts.frames_per_cycle = conf->num_frames_per_cycle;
	xsk->tx_hwts.meta_data_offset = ctx->meta_data_offset;

	ret = get_interface_link_speed(conf->interface, &link_speed);
	if (ret) {
		log_message(LOG_LEVEL_ERROR, "%sTx: Failed to get link speed!\n",
			    ctx->traffic_class);
		return tc_thread_failed();
	}

	duration = tx_time_get_frame_duration(link_speed, conf->frame_length);

	/* Initialize all Tx frames */
	tc_xdp_initialize_frames(ctx, &xsk->umem.pool, ctx->source, conf->l2_destination);

	prepare_openssl(security_context);

	ret = get_thread_start_time(app_config.application_tx_base_offset_ns, &wakeup_time);
	if (ret) {
		log_message(LOG_LEVEL_ERROR, "%sTx: Failed to calculate thread start time: %s!\n",
			    ctx->traffic_class, strerror(errno));
		return tc_thread_failed();
	}

	while (!ctx->stop) {
		enum tc_tx_wait_result wait;
		size_t num_frames;

		wait = tc_wait_for_tx_cycle(ctx, &wakeup_time, &num_frames);
		if (wait == TC_TX_WAIT_STOP)
			continue;
		if (wait == TC_TX_WAIT_ERROR)
			return tc_thread_failed();

		/* All samples sent. Stay idle until the application stops. */
		if (samples.done && !mirror_enabled)
			continue;

		workload_check_finished(ctx);

		/*
		 * Send TC frames, two possibilites:
		 *  a) Generate it, or
		 *  b) Use received ones if mirror enabled
		 */
		if (!mirror_enabled) {
			if (num_frames) {
				tc_gen_and_send_xdp_frames(ctx, xsk, sequence_counter, duration,
							   &frame_number);
				sequence_counter += num_frames;
			}
		} else {
			unsigned int received;

			pthread_mutex_lock(&ctx->xdp_data_mutex);

			received = ctx->received_frames;

			sequence_counter = ctx->rx_sequence_counter - received;

			/*
			 * The XDP receiver stored the frames within the umem area and populated the
			 * Tx ring. Now, the Tx ring can be committed to the kernel. Furthermore,
			 * already transmitted frames from last cycle can be recycled for Rx.
			 */

			xsk_ring_prod__submit(&xsk->tx, received);

			if (received > 0)
				stat_frames_sent_batch(ctx->frame_type, sequence_counter, received);

			xsk->outstanding_tx += received;
			ctx->received_frames = 0;
			xdp_complete_tx(xsk);

			pthread_mutex_unlock(&ctx->xdp_data_mutex);

			num_frames = received;
		}

		tc_signal_next(ctx);

		if (ctx->is_last || ctx->desc->tx_model == TC_TX_STANDALONE)
			stat_update();

		tc_samples_account(ctx, &samples, num_frames);
	}

	/* Process Tx completions of the last cycle. */
	pthread_mutex_lock(&ctx->xdp_data_mutex);
	xdp_complete_tx_only(xsk);
	pthread_mutex_unlock(&ctx->xdp_data_mutex);

	return NULL;
}

/*
 * Burst traffic classes only receive frames once per burst period. Polling the whole Rx window
 * in every other cycle would waste CPU time, so they only make a single receive attempt.
 */
static int64_t tc_rx_window_ns(const struct thread_context *ctx)
{
	if (ctx->desc->tx_model == TC_TX_BURST)
		return 0;

	return (int64_t)app_config.application_rx_window_ns;
}

void *tc_rx_thread(void *data)
{
	struct thread_context *ctx = data;
	const uint64_t cycle_time_ns = app_config.application_base_cycle_time_ns;
	const bool rx_hwtstamp_enabled = config_class_rx_timestamp_enabled(ctx->frame_type);
	const int64_t rx_window_ns = tc_rx_window_ns(ctx);
	struct timespec wakeup_time;
	int64_t receive_deadline;
	struct timespec now;
	int socket_fd, ret;

	socket_fd = ctx->socket_fd;

	prepare_openssl(ctx->rx_security_context);

	ret = get_thread_start_time(app_config.application_rx_base_offset_ns, &wakeup_time);
	if (ret) {
		log_message(LOG_LEVEL_ERROR, "%sRx: Failed to calculate thread start time: %s!\n",
			    ctx->traffic_class, strerror(errno));
		return tc_thread_failed();
	}

	while (!ctx->stop) {
		struct packet_receive_request recv_req = {
			.traffic_class = ctx->traffic_class,
			.socket_fd = socket_fd,
			.receive_function = ctx->desc->ops.receive_frame,
			.data = ctx,
			.rx_hwtstamp_enabled = rx_hwtstamp_enabled,
		};
		unsigned int total_received = 0;

		/* Wait until next period. */
		ret = tc_sleep_until(ctx, &wakeup_time, cycle_time_ns);
		if (ret)
			return tc_thread_failed();

		receive_deadline = ts_to_ns(&wakeup_time) + rx_window_ns;

		/* Receive until all frames for this cycle arrive or the Rx window expires. */
		do {
			total_received += packet_receive_messages(ctx->packet_context, &recv_req);
			if (clock_gettime(app_config.application_clock_id, &now)) {
				log_message(LOG_LEVEL_ERROR, "%sRx: clock_gettime() failed: %s\n",
					    ctx->traffic_class, strerror(errno));
				break;
			}
		} while (!ctx->stop && total_received < ctx->conf->num_frames_per_cycle &&
			 ts_to_ns(&now) < receive_deadline);

		tc_rx_done(ctx, total_received);
	}

	return NULL;
}

void *tc_xdp_rx_thread(void *data)
{
	struct thread_context *ctx = data;
	const uint64_t cycle_time_ns = app_config.application_base_cycle_time_ns;
	const struct traffic_class_config *conf = ctx->conf;
	const bool mirror_enabled = conf->rx_mirror_enabled;
	const int64_t rx_window_ns = tc_rx_window_ns(ctx);
	const size_t frame_length = conf->frame_length;
	struct xdp_socket *xsk = ctx->xsk;
	struct timespec wakeup_time;
	int64_t receive_deadline;
	struct timespec now;
	uint32_t link_speed;
	uint64_t duration;
	int ret;

	prepare_openssl(ctx->rx_security_context);

	ret = get_thread_start_time(app_config.application_rx_base_offset_ns, &wakeup_time);
	if (ret) {
		log_message(LOG_LEVEL_ERROR, "%sRx: Failed to calculate thread start time: %s!\n",
			    ctx->traffic_class, strerror(errno));
		return tc_thread_failed();
	}

	ret = get_interface_link_speed(conf->interface, &link_speed);
	if (ret) {
		log_message(LOG_LEVEL_ERROR, "%sRx: Failed to get link speed!\n",
			    ctx->traffic_class);
		return tc_thread_failed();
	}

	duration = tx_time_get_frame_duration(link_speed, conf->frame_length);

	while (!ctx->stop) {
		struct xdp_tx_time tx_time = {
			.tx_time_offset = conf->tx_time_offset_ns,
			.duration = duration,
			.num_frames_per_cycle = conf->num_frames_per_cycle,
			.sequence_counter_begin = 0,
			.traffic_class = ctx->traffic_class,
		};
		unsigned int total_received = 0;

		/* Wait until next period */
		ret = tc_sleep_until(ctx, &wakeup_time, cycle_time_ns);
		if (ret)
			return tc_thread_failed();

		receive_deadline = ts_to_ns(&wakeup_time) + rx_window_ns;

		/* Receive until all frames for this cycle arrive or the Rx window expires. */
		pthread_mutex_lock(&ctx->xdp_data_mutex);
		do {
			tx_time.sequence_counter_begin = total_received;
			total_received +=
				xdp_receive_frames(xsk, frame_length, mirror_enabled,
						   ctx->desc->ops.receive_frame, ctx, &tx_time);
			if (clock_gettime(app_config.application_clock_id, &now)) {
				log_message(LOG_LEVEL_ERROR, "%sRx: clock_gettime() failed: %s\n",
					    ctx->traffic_class, strerror(errno));
				break;
			}
		} while (!ctx->stop && total_received < conf->num_frames_per_cycle &&
			 ts_to_ns(&now) < receive_deadline);
		ctx->received_frames = total_received;
		pthread_mutex_unlock(&ctx->xdp_data_mutex);

		tc_rx_done(ctx, total_received);
	}

	return NULL;
}

int tc_threads_create(struct thread_context *ctx)
{
	struct traffic_class_config *conf = ctx->conf;
	int ret;

	init_mutex(&ctx->data_mutex);
	init_mutex(&ctx->xdp_data_mutex);
	init_condition_variable(&ctx->data_cond_var);

	/* For XDP the frames are stored in a umem area. That memory is part of the socket. */
	if (conf->socket_type == SOCKET_TYPE_AF_PACKET) {
		ctx->packet_context = packet_init(conf->num_frames_per_cycle);
		if (!ctx->packet_context) {
			fprintf(stderr, "Failed to allocate %s packet context!\n",
				ctx->traffic_class);
			ret = -ENOMEM;
			goto err_packet;
		}

		ctx->tx_frame_data = calloc(conf->num_frames_per_cycle, MAX_FRAME_SIZE);
		if (!ctx->tx_frame_data) {
			fprintf(stderr, "Failed to allocate %sTxFrameData!\n", ctx->traffic_class);
			ret = -ENOMEM;
			goto err_tx;
		}

		ctx->rx_frame_data = calloc(conf->num_frames_per_cycle, MAX_FRAME_SIZE);
		if (!ctx->rx_frame_data) {
			fprintf(stderr, "Failed to allocate %sRxFrameData!\n", ctx->traffic_class);
			ret = -ENOMEM;
			goto err_rx;
		}
	}

	ret = get_interface_mac_address(conf->interface, ctx->source, sizeof(ctx->source));
	if (ret) {
		fprintf(stderr, "Failed to get %s Source MAC address!\n", ctx->traffic_class);
		goto err_mac;
	}

	/* Initialize data structures for AE */
	ctx->frame_copy = calloc(1, MAX_FRAME_SIZE);
	if (!ctx->frame_copy) {
		fprintf(stderr, "Failed to allocate %sPayloadPattern for AE!\n",
			ctx->traffic_class);
		ret = -ENOMEM;
		goto err_payload;
	}

	ctx->desc->ops.initialize_frame(ctx, ctx->frame_copy, MAX_FRAME_SIZE, ctx->source,
					conf->l2_destination);

	ctx->payload_pattern = ctx->frame_copy + sizeof(struct vlan_ethernet_header) +
			       sizeof(struct profinet_secure_header);
	ctx->payload_pattern_length = conf->frame_length - sizeof(struct vlan_ethernet_header) -
				      sizeof(struct profinet_secure_header) -
				      sizeof(struct security_checksum);

	/* For XDP a AF_XDP socket is allocated. Otherwise a Linux raw socket is used. */
	if (conf->socket_type == SOCKET_TYPE_AF_XDP) {
		struct xdp_mem_config mem_cfg;
		struct xdp_config xdp_cfg;

		/* config_sanity_check() accepted the sizing: it resolves. */
		ret = config_resolve_xdp_mem(conf, &mem_cfg);
		if (ret) {
			fprintf(stderr, "Failed to resolve the %s UMEM sizing!\n",
				ctx->traffic_class);
			goto err_socket;
		}

		xdp_cfg = (struct xdp_config){
			.interface = conf->interface,
			.xdp_program = app_config.application_xdp_program,
			.queue = conf->rx_queue,
			.skb_mode = conf->xdp_skb_mode,
			.zero_copy_mode = conf->xdp_zc_mode,
			.wakeup_mode = conf->xdp_wakeup_mode,
			.busy_poll_mode = conf->xdp_busy_poll_mode,
			.tx_time_mode = conf->tx_time_enabled,
			.tx_hwtstamp_mode = conf->tx_hwtstamp_enabled,
			.unaligned_mode = mem_cfg.xdp_unaligned_mode,
			.num_rx_descs = mem_cfg.xdp_num_rx_descs,
			.num_tx_descs = mem_cfg.xdp_num_tx_descs,
			.num_fill_descs = mem_cfg.xdp_num_fill_descs,
			.num_comp_descs = mem_cfg.xdp_num_comp_descs,
			.mem_cfg =
				{
					.num_rx_chunks = mem_cfg.num_rx_chunks,
					.num_tx_chunks = mem_cfg.num_tx_chunks,
					.chunk_size = mem_cfg.chunk_size,
					.chunk_alignment = mem_cfg.chunk_alignment,
					.buffer_headroom = mem_cfg.buffer_headroom,
					.tx_metadata_len = mem_cfg.tx_metadata_len,
				},
		};

		ctx->socket_fd = 0;
		ctx->xsk = xdp_open_socket(&xdp_cfg);
		if (!ctx->xsk) {
			fprintf(stderr, "Failed to create %s Xdp socket!\n", ctx->traffic_class);
			ret = -ENOMEM;
			goto err_socket;
		}
	} else {
		ctx->xsk = NULL;
		ctx->socket_fd = ctx->desc->ops.create_socket(ctx);
		if (ctx->socket_fd < 0) {
			fprintf(stderr, "Failed to create %sSocket!\n", ctx->traffic_class);
			ret = ctx->socket_fd;
			goto err_socket;
		}
	}

	/* Same as above. For XDP the umem area is used. */
	if (conf->rx_mirror_enabled && conf->socket_type == SOCKET_TYPE_AF_PACKET) {
		/* Per period the expectation is: NumFramesPerCycle * MAX_FRAME */
		ctx->mirror_buffer =
			ring_buffer_allocate(MAX_FRAME_SIZE * conf->num_frames_per_cycle);
		if (!ctx->mirror_buffer) {
			fprintf(stderr, "Failed to allocate %s Mirror RingBuffer!\n",
				ctx->traffic_class);
			ret = -ENOMEM;
			goto err_thread;
		}
	}

	if (conf->security_mode != SECURITY_MODE_NONE) {
		ctx->tx_security_context = security_init(conf->security_algorithm,
							 (unsigned char *)conf->security_key);
		if (!ctx->tx_security_context) {
			fprintf(stderr, "Failed to initialize Tx security context!\n");
			ret = -ENOMEM;
			goto err_tx_sec;
		}

		ctx->rx_security_context = security_init(conf->security_algorithm,
							 (unsigned char *)conf->security_key);
		if (!ctx->rx_security_context) {
			fprintf(stderr, "Failed to initialize Rx security context!\n");
			ret = -ENOMEM;
			goto err_rx_sec;
		}
	} else {
		ctx->tx_security_context = NULL;
		ctx->rx_security_context = NULL;
	}

	ctx->meta_data_offset = get_meta_data_offset(ctx->frame_type, conf->security_mode);

	/* Create workload threads for execution after network Rx. */
	ret = workload_context_init(ctx);
	if (ret) {
		fprintf(stderr, "Failed to create %s Workload context!\n", ctx->traffic_class);
		goto err_workload;
	}

	ret = create_rt_thread(&ctx->tx_task_id, conf->tx_thread_priority, conf->tx_thread_cpu,
			       ctx->desc->ops.tx_thread, ctx, "%sTxThread", ctx->traffic_class);
	if (ret) {
		fprintf(stderr, "Failed to create %s Tx thread!\n", ctx->traffic_class);
		goto err_thread_tx;
	}

	if (ctx->desc->tx_model == TC_TX_BURST && !conf->rx_mirror_enabled) {
		ret = create_rt_thread(&ctx->tx_gen_task_id, conf->tx_thread_priority,
				       conf->tx_thread_cpu, tc_tx_gen_thread, ctx, "%sTxGenThread",
				       ctx->traffic_class);
		if (ret) {
			fprintf(stderr, "Failed to create %s TxGen Thread!\n", ctx->traffic_class);
			goto err_thread_txgen;
		}
	}

	ret = create_rt_thread(&ctx->rx_task_id, conf->rx_thread_priority, conf->rx_thread_cpu,
			       ctx->desc->ops.rx_thread, ctx, "%sRxThread", ctx->traffic_class);
	if (ret) {
		fprintf(stderr, "Failed to create %s Rx thread!\n", ctx->traffic_class);
		goto err_thread_rx;
	}

	return 0;

err_thread_rx:
	ctx->stop = 1;
	if (ctx->tx_gen_task_id)
		pthread_join(ctx->tx_gen_task_id, NULL);
err_thread_txgen:
	ctx->stop = 1;
	pthread_join(ctx->tx_task_id, NULL);
err_thread_tx:
	ctx->stop = 1;
	workload_thread_wait_for_finish(ctx);
	workload_thread_free(ctx);
err_workload:
	security_exit(ctx->rx_security_context);
err_rx_sec:
	security_exit(ctx->tx_security_context);
err_tx_sec:
	ring_buffer_free(ctx->mirror_buffer);
err_thread:
	if (ctx->socket_fd)
		close(ctx->socket_fd);
	if (ctx->xsk)
		xdp_close_socket(ctx->xsk, conf->interface, conf->xdp_skb_mode);
err_socket:
	free(ctx->frame_copy);
err_payload:
err_mac:
	free(ctx->rx_frame_data);
err_rx:
	free(ctx->tx_frame_data);
err_tx:
	packet_free(ctx->packet_context);
err_packet:
	return ret;
}

void tc_threads_wait_for_finish(struct thread_context *ctx)
{
	if (!ctx)
		return;

	workload_thread_wait_for_finish(ctx);

	if (ctx->rx_task_id)
		pthread_join(ctx->rx_task_id, NULL);
	if (ctx->tx_task_id)
		pthread_join(ctx->tx_task_id, NULL);
	if (ctx->tx_gen_task_id)
		pthread_join(ctx->tx_gen_task_id, NULL);
}

void tc_threads_free(struct thread_context *ctx)
{
	struct traffic_class_config *conf;

	if (!ctx)
		return;

	conf = ctx->conf;

	free(ctx->frame_copy);

	security_exit(ctx->tx_security_context);
	security_exit(ctx->rx_security_context);

	ring_buffer_free(ctx->mirror_buffer);

	packet_free(ctx->packet_context);
	free(ctx->tx_frame_data);
	free(ctx->rx_frame_data);

	if (ctx->socket_fd > 0)
		close(ctx->socket_fd);

	if (ctx->xsk)
		xdp_close_socket(ctx->xsk, conf->interface, conf->xdp_skb_mode);

	workload_thread_free(ctx);

	free(ctx->desc);
}
