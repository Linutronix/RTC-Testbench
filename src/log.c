// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (C) 2020-2026 Linutronix GmbH
 * Author Kurt Kanzenbach <kurt@linutronix.de>
 */
#include <errno.h>
#include <inttypes.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "config.h"
#include "log.h"
#include "stat.h"
#include "thread.h"
#include "utils.h"

static struct statistics global_statistics[NUM_FRAME_TYPES];
static struct ring_buffer *global_log_ring_buffer;
static enum log_level current_log_level;
static FILE *file_tracing_on;

int log_init(void)
{
	global_log_ring_buffer = ring_buffer_allocate(LOG_BUFFER_SIZE);

	if (!global_log_ring_buffer)
		return -ENOMEM;

	/* Default */
	current_log_level = LOG_LEVEL_DEBUG;

	if (!strcmp(app_config.log_level, "Debug"))
		current_log_level = LOG_LEVEL_DEBUG;
	if (!strcmp(app_config.log_level, "Info"))
		current_log_level = LOG_LEVEL_INFO;
	if (!strcmp(app_config.log_level, "Warning"))
		current_log_level = LOG_LEVEL_WARNING;
	if (!strcmp(app_config.log_level, "Error"))
		current_log_level = LOG_LEVEL_ERROR;

	if (app_config.debug_stop_trace_on_error) {
		file_tracing_on = fopen("/sys/kernel/tracing/tracing_on", "w");
		if (!file_tracing_on)
			return -errno;
	}

	return 0;
}

void log_free(void)
{
	ring_buffer_free(global_log_ring_buffer);

	if (app_config.debug_stop_trace_on_error)
		fclose(file_tracing_on);
}

static const char *log_level_to_string(enum log_level level)
{
	if (level == LOG_LEVEL_DEBUG)
		return "DEBUG";
	if (level == LOG_LEVEL_INFO)
		return "INFO";
	if (level == LOG_LEVEL_WARNING)
		return "WARNING";
	if (level == LOG_LEVEL_ERROR)
		return "ERROR";

	return NULL;
}

void log_message(enum log_level level, const char *format, ...)
{
	unsigned char buffer[4096];
	struct timespec time;
	size_t len, written;
	va_list args;
	int ret;
	char *p;

	/* Stop trace on error if desired. */
	if (level == LOG_LEVEL_ERROR && app_config.debug_stop_trace_on_error) {
		fprintf(file_tracing_on, "0\n");
		fflush(file_tracing_on);
	}

	/* Log message only if log level fulfilled. */
	if (level > current_log_level)
		return;

	/* Log each message with time stamps. */
	ret = clock_gettime(app_config.application_clock_id, &time);
	if (ret)
		memset(&time, '\0', sizeof(time));

	len = sizeof(buffer);
	p = (char *)buffer;

	ret = snprintf(p, len, "[%08lld.%09ld]: [%s]: ", (long long int)time.tv_sec, time.tv_nsec,
		       log_level_to_string(level));
	ret = snprintf_err_handling(&p, &len, ret);
	if (ret)
		return;

	va_start(args, format);
	ret = vsnprintf(p, len, format, args);
	ret = snprintf_err_handling(&p, &len, ret);
	va_end(args);

	if (ret)
		return;

	written = sizeof(buffer) - len;
	ring_buffer_add(global_log_ring_buffer, buffer, written);
}

static int log_add_stats(const char *name, enum stat_frame_type frame_type, char **buffer,
			 size_t *length)
{
	const struct statistics *stat = &global_statistics[frame_type];
	int ret;

	ret = snprintf(*buffer, *length,
		       "%sSent=%" PRIu64 " | %sReceived=%" PRIu64 " | %sRttMin=%" PRIu64
		       " [us] | %sRttMax=%" PRIu64
		       " [us] | %sRttAvg=%lf [us] | %sOnewayMin=%" PRIi64
		       " [us] | %sOnewayMax=%" PRIi64 " [us] | %sOnewayAvg=%lf [us] | ",
		       name, stat->frames_sent, name, stat->frames_received, name,
		       stat->round_trip_min, name, stat->round_trip_max, name, stat->round_trip_avg,
		       name, stat->oneway_min, name, stat->oneway_max, name, stat->oneway_avg);

	return snprintf_err_handling(buffer, length, ret);
}

static int log_add_proc_first_stats(const char *name, enum stat_frame_type frame_type,
				    char **buffer, size_t *length)
{
	const struct statistics *stat = &global_statistics[frame_type];
	int ret;

	if (app_config.classes[frame_type].tx_hwtstamp_enabled && config_have_rx_timestamp() &&
	    stat->proc_first_count > 0) {
		ret = snprintf(*buffer, *length,
			       "%sProcFirstMin=%" PRIu64 " [us] | %sProcFirstMax=%" PRIu64
			       " [us] | %sProcFirstAvg=%lf [us] | "
			       "%sProcFirstOutliers=%" PRIu64 " | ",
			       name, stat->proc_first_min, name, stat->proc_first_max, name,
			       stat->proc_first_avg, name, stat->proc_first_outliers);
		return snprintf_err_handling(buffer, length, ret);
	}

	return 0;
}

static int log_add_proc_batch_stats(const char *name, enum stat_frame_type frame_type,
				    char **buffer, size_t *length)
{
	const struct statistics *stat = &global_statistics[frame_type];
	int ret;

	if (app_config.classes[frame_type].tx_hwtstamp_enabled && config_have_rx_timestamp() &&
	    stat->proc_batch_count > 0) {
		ret = snprintf(*buffer, *length,
			       "%sProcBatchMin=%" PRIu64 " [us] | %sProcBatchMax=%" PRIu64
			       " [us] | %sProcBatchAvg=%lf [us] | "
			       "%sProcBatchOutliers=%" PRIu64 " | ",
			       name, stat->proc_batch_min, name, stat->proc_batch_max, name,
			       stat->proc_batch_avg, name, stat->proc_batch_outliers);

		return snprintf_err_handling(buffer, length, ret);
	}

	return 0;
}

static int log_add_rx_hwts_stats(const char *name, enum stat_frame_type frame_type, char **buffer,
				 size_t *length)
{
	const struct statistics *stat = &global_statistics[frame_type];
	int ret;

	if (config_class_rx_timestamp_enabled(frame_type)) {
		ret = snprintf(*buffer, *length,
			       "%sRxMin=%" PRIu64 " [us] | %sRxMax=%" PRIu64
			       " [us] | %sRxAvg=%lf [us] | "
			       "%sRxHw2SwMin=%" PRIu64 " [us] | %sRxHw2SwMax=%" PRIu64
			       " [us] | %sRxHw2SwAvg=%lf [us] | "
			       "%sRxSw2AppMin=%" PRIu64 " [us] | %sRxSw2AppMax=%" PRIu64
			       " [us] | %sRxSw2AppAvg=%lf [us] | ",
			       name, stat->rx_min, name, stat->rx_max, name, stat->rx_avg, name,
			       stat->rx_hw2sw_min, name, stat->rx_hw2sw_max, name,
			       stat->rx_hw2sw_avg, name, stat->rx_sw2app_min, name,
			       stat->rx_sw2app_max, name, stat->rx_sw2app_avg);

		return snprintf_err_handling(buffer, length, ret);
	}

	return 0;
}

static int log_add_tx_hwts_stats(const char *name, enum stat_frame_type frame_type, char **buffer,
				 size_t *length)
{
	const struct statistics *stat = &global_statistics[frame_type];
	int ret;

	if (app_config.classes[frame_type].tx_hwtstamp_enabled) {
		ret = snprintf(*buffer, *length,
			       "%sTxMin=%" PRIu64 " [us] | %sTxMax=%" PRIu64
			       " [us] | %sTxAvg=%lf [us] | %sTxHwTimestampMissing=%" PRIu64 " | ",
			       name, stat->tx_min, name, stat->tx_max, name, stat->tx_avg, name,
			       stat->tx_hw_timestamp_missing);

		return snprintf_err_handling(buffer, length, ret);
	}

	return 0;
}

static int log_add_outlier_stats(const char *name, enum stat_frame_type frame_type, char **buffer,
				 size_t *length)
{
	const struct statistics *stat = &global_statistics[frame_type];
	int ret;

	if (stat_frame_type_is_real_time(frame_type)) {
		ret = snprintf(*buffer, *length,
			       "%sRttOutliers=%" PRIu64 " | %sOnewayOutliers=%" PRIu64 " | ", name,
			       stat->round_trip_outliers, name, stat->oneway_outliers);

		return snprintf_err_handling(buffer, length, ret);
	}

	return 0;
}

static int log_add_workload_stats(const char *name, enum stat_frame_type frame_type, char **buffer,
				  size_t *length)
{
	const struct statistics *stat = &global_statistics[frame_type];
	int ret, num;

	if (!app_config.classes[frame_type].rx_workload_enabled)
		return 0;

	num = app_config.classes[frame_type].workload_thread_cpus_num;

	/* Keep old statistic names if num == 1. */
	if (num == 1) {
		ret = snprintf(*buffer, *length,
			       "%sRxWorkloadMin=%" PRIu64 " [us] | "
			       "%sRxWorkloadMax=%" PRIu64 " [us] | "
			       "%sRxWorkloadAvg=%lf [us] | "
			       "%sRxWorkloadOutliers=%" PRIu64 " | ",
			       name, stat->workload[0].rx_workload_min, name,
			       stat->workload[0].rx_workload_max, name,
			       stat->workload[0].rx_workload_avg, name,
			       stat->workload[0].rx_workload_outliers);

		return snprintf_err_handling(buffer, length, ret);
	}

	/* If num > 1 add the id into statistic names. */
	for (int i = 0; i < num; i++) {
		const struct workload_statistics *wl = &stat->workload[i];

		ret = snprintf(*buffer, *length,
			       "%sRxWorkload%dMin=%" PRIu64 " [us] | "
			       "%sRxWorkload%dMax=%" PRIu64 " [us] | "
			       "%sRxWorkload%dAvg=%lf [us] | "
			       "%sRxWorkload%dOutliers=%" PRIu64 " | ",
			       name, i, wl->rx_workload_min, name, i, wl->rx_workload_max, name, i,
			       wl->rx_workload_avg, name, i, wl->rx_workload_outliers);

		ret = snprintf_err_handling(buffer, length, ret);
		if (ret)
			return ret;
	}

	return 0;
}

static int log_add_traffic_class(const char *name, enum stat_frame_type frame_type, char **buffer,
				 size_t *length)
{
	int ret;

	ret = log_add_stats(name, frame_type, buffer, length);
	if (ret)
		return ret;

	ret = log_add_proc_first_stats(name, frame_type, buffer, length);
	if (ret)
		return ret;

	ret = log_add_proc_batch_stats(name, frame_type, buffer, length);
	if (ret)
		return ret;

	ret = log_add_rx_hwts_stats(name, frame_type, buffer, length);
	if (ret)
		return ret;

	ret = log_add_tx_hwts_stats(name, frame_type, buffer, length);
	if (ret)
		return ret;

	ret = log_add_outlier_stats(name, frame_type, buffer, length);
	if (ret)
		return ret;

	ret = log_add_workload_stats(name, frame_type, buffer, length);
	if (ret)
		return ret;

	return 0;
}

static void log_write_stats_and_flush(struct log_thread_context *log_context)
{
	size_t log_data_len, stat_message_length;
	char stat_message[4096] = {}, *p;
	bool success = true;
	int i, ret;

	/* Get latest statistics data */
	stat_get_global_stats(global_statistics, sizeof(global_statistics));

	/* Log statistics once per logging period. */
	p = stat_message;
	stat_message_length = sizeof(stat_message);

	for (i = 0; i < NUM_FRAME_TYPES; i++) {
		if (config_is_tc_active(i)) {
			const char *name = stat_frame_type_to_string(i);

			ret = log_add_traffic_class(name, i, &p, &stat_message_length);
			if (ret)
				success = false;
		}
	}

	if (success)
		log_message(LOG_LEVEL_INFO, "%s\n", stat_message);

	/* Fetch data */
	ring_buffer_fetch(log_context->log_ring_buffer, log_context->log_data, LOG_BUFFER_SIZE,
			  &log_data_len);

	/* Write down to disk */
	if (log_data_len > 0) {
		fwrite(log_context->log_data, sizeof(char), log_data_len, log_context->file_handle);
		fflush(log_context->file_handle);
	}
}

static void *log_thread_routine(void *data)
{
	struct log_thread_context *log_context = data;
	uint64_t period = app_config.stats_collection_interval_ns;
	struct timespec wakeup_time;
	int ret;

	/*
	 * Write the content of the LogBuffer periodically to disk.  This thread can run with low
	 * priority to not influence to Application Tasks that much.
	 */
	ret = clock_gettime(CLOCK_MONOTONIC, &wakeup_time);
	if (ret) {
		fprintf(stderr, "LOG: clock_gettime() failed: %s!\n", strerror(errno));
		return NULL;
	}

	while (!log_context->stop) {
		/* Wait until next period */
		increment_period(&wakeup_time, period);

		pthread_mutex_lock(&log_context->mutex);
		while (!log_context->stop) {
			ret = pthread_cond_timedwait(&log_context->cond, &log_context->mutex,
						     &wakeup_time);
			if (ret == ETIMEDOUT)
				break;
			if (ret) {
				pthread_mutex_unlock(&log_context->mutex);
				pthread_error(ret, "LOG: pthread_cond_timedwait() failed");
				return NULL;
			}
		}
		pthread_mutex_unlock(&log_context->mutex);

		if (log_context->stop)
			break;

		log_write_stats_and_flush(log_context);
	}

	/* Final stats summary and ring-buffer flush after stat_flush(). */
	log_write_stats_and_flush(log_context);

	return NULL;
}

struct log_thread_context *log_thread_create(void)
{
	struct log_thread_context *log_context;
	int ret;

	log_context = calloc(1, sizeof(*log_context));
	if (!log_context)
		return NULL;

	log_context->log_data = calloc(LOG_BUFFER_SIZE, sizeof(unsigned char));
	if (!log_context->log_data)
		goto err_log_data;

	log_context->log_ring_buffer = global_log_ring_buffer;

	log_context->file_handle = fopen(app_config.log_file, "w+");
	if (!log_context->file_handle)
		goto err_fopen;

	init_mutex(&log_context->mutex);
	init_condition_variable(&log_context->cond);

	ret = create_rt_thread(&log_context->log_task_id, app_config.log_thread_priority,
			       app_config.log_thread_cpu, log_thread_routine, log_context,
			       "Logger");
	if (ret)
		goto err_thread;

	return log_context;

err_thread:
	fclose(log_context->file_handle);
err_fopen:
	free(log_context->log_data);
err_log_data:
	free(log_context);

	return NULL;
}

void log_thread_stop(struct log_thread_context *thread_context)
{
	if (!thread_context)
		return;

	pthread_mutex_lock(&thread_context->mutex);
	thread_context->stop = 1;
	pthread_cond_signal(&thread_context->cond);
	pthread_mutex_unlock(&thread_context->mutex);

	pthread_join(thread_context->log_task_id, NULL);
}

void log_thread_free(struct log_thread_context *thread_context)
{
	if (!thread_context)
		return;

	free(thread_context->log_data);
	fclose(thread_context->file_handle);
	free(thread_context);
}

void log_thread_wait_for_finish(struct log_thread_context *thread_context)
{
	if (!thread_context)
		return;

	pthread_join(thread_context->log_task_id, NULL);
}
