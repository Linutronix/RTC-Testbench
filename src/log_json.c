// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (C) 2025-2026 Linutronix GmbH
 */

#include <errno.h>
#include <inttypes.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "app_config.h"

#include "config.h"
#include "log.h"
#include "log_json.h"
#include "net.h"
#include "stat.h"
#include "thread.h"
#include "utils.h"

static void log_json_add_traffic_class(struct log_json_thread_context *ctx,
				       enum stat_frame_type frame_type,
				       const struct statistics *stat)
{
	const char *tc = stat_frame_type_to_string(frame_type);
	char stat_message[4096];
	int ret;

	/* Convert stats to json */
	ret = stat_to_json(stat_message, sizeof(stat_message), frame_type, stat, tc,
			   app_config.log_json_measurement_name);
	if (ret) {
		log_message(LOG_LEVEL_DEBUG, "JsonTx: Failed to compose JSON message: %s\n",
			    strerror(errno));
		return;
	}

	/* Send it via UDP */
	ret = sendto(ctx->socket, stat_message, strlen(stat_message), 0,
		     (const struct sockaddr *)&ctx->dest, ctx->dest_len);

	if (ret < 0)
		log_message(LOG_LEVEL_DEBUG, "JsonTx: sendto() for statistic message failed: %s\n",
			    strerror(errno));
}

static void log_json_publish_all(struct log_json_thread_context *ctx)
{
	struct statistics stats[NUM_FRAME_TYPES];

	/* Get latest statistics data */
	stat_get_global_stats(stats, sizeof(stats));

	/* Publish via UDP */
	for (int i = 0; i < NUM_FRAME_TYPES; i++) {
		if (config_is_tc_active(i))
			log_json_add_traffic_class(ctx, i, &stats[i]);
	}
}

static void *log_json_publisher(void *data)
{
	struct log_json_thread_context *ctx = data;
	uint64_t period = app_config.stats_collection_interval_ns;
	struct timespec wakeup_time;
	int ret;

	/*
	 * Send the statistics periodically to the JSON/UDP host. This thread can run with low
	 * priority to not influence to Application Tasks that much.
	 */
	ret = clock_gettime(CLOCK_MONOTONIC, &wakeup_time);
	if (ret) {
		fprintf(stderr, "JSON: clock_gettime() failed: %s!\n", strerror(errno));
		goto out;
	}

	while (!ctx->stop) {
		increment_period(&wakeup_time, period);

		pthread_mutex_lock(&ctx->mutex);
		while (!ctx->stop) {
			ret = pthread_cond_timedwait(&ctx->cond, &ctx->mutex, &wakeup_time);
			if (ret == ETIMEDOUT)
				break;
			if (ret) {
				pthread_mutex_unlock(&ctx->mutex);
				pthread_error(ret, "JSON: pthread_cond_timedwait() failed");
				goto out;
			}
		}
		pthread_mutex_unlock(&ctx->mutex);

		if (ctx->stop)
			break;

		log_json_publish_all(ctx);
	}

	log_json_publish_all(ctx);

out:
	return NULL;
}

struct log_json_thread_context *log_json_thread_create(void)
{
	struct log_json_thread_context *ctx;
	int ret = 0;

	if (!app_config.log_json)
		return NULL;

	ctx = calloc(1, sizeof(*ctx));
	if (!ctx)
		return NULL;

	/* Allocate UDP client socket */
	ctx->socket = create_udp_cl_socket(app_config.log_json_host, app_config.log_json_port,
					   &ctx->dest, &ctx->dest_len);
	if (ctx->socket <= 0) {
		fprintf(stderr, "JSON: Failed to allocate UDP socket for JSON logging!\n");
		goto err_socket;
	}

	init_mutex(&ctx->mutex);
	init_condition_variable(&ctx->cond);

	/* Start dedicated JSON/UDP pubslishing thread */
	ret = create_rt_thread(&ctx->pid, app_config.log_json_thread_priority,
			       app_config.log_json_thread_cpu, log_json_publisher, ctx,
			       "LoggerJson");

	if (ret) {
		fprintf(stderr, "JSON: Failed to start JSON Logger thread!\n");
		goto err_thread;
	}

	return ctx;

err_thread:
	close(ctx->socket);
err_socket:
	free(ctx);
	return NULL;
}

void log_json_thread_stop(struct log_json_thread_context *ctx)
{
	if (!ctx)
		return;

	pthread_mutex_lock(&ctx->mutex);
	ctx->stop = 1;
	pthread_cond_signal(&ctx->cond);
	pthread_mutex_unlock(&ctx->mutex);

	pthread_join(ctx->pid, NULL);
}

void log_json_thread_free(struct log_json_thread_context *ctx)
{
	if (!ctx)
		return;

	close(ctx->socket);
	free(ctx);
}

void log_json_thread_wait_for_finish(struct log_json_thread_context *ctx)
{
	if (!ctx)
		return;

	pthread_join(ctx->pid, NULL);
}
