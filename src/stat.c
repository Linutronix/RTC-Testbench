// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (C) 2021-2026 Linutronix GmbH
 * Author Kurt Kanzenbach <kurt@linutronix.de>
 */

#include <errno.h>
#include <inttypes.h>
#include <memory.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

#include "config.h"
#include "hist.h"
#include "log.h"
#include "log_mqtt.h"
#include "stat.h"
#include "thread.h"
#include "utils.h"

/*
 * This is used by all real time Tx and Rx threads. However, all threads have their own portion
 * within that struct so that it can be accessed without taking any locks. That is a must, because
 * Tx and Rx are hot paths and we do not want to wait for logging or such.
 */
static struct statistics global_statistics[NUM_FRAME_TYPES];

/*
 * Once per stat collection interval the global_statistics are copied to global_statistics_for_log
 * for the log threads. That is used for file Log at the moment.
 */
static struct statistics global_statistics_for_log[NUM_FRAME_TYPES];
static pthread_mutex_t global_statistics_mutex;

/*
 * These structs contains only the statistics for current stat interval. This is used by MQTT.
 */
static struct statistics statistics_per_period[NUM_FRAME_TYPES];
static struct statistics statistics_per_period_for_log[NUM_FRAME_TYPES];

struct round_trip_context round_trip_contexts[NUM_FRAME_TYPES];
static uint64_t rtt_expected_rt_limit;
int log_stat_user_selected;
static FILE *file_tracing_on;
static FILE *file_trace_marker;

const char *stat_frame_type_names[NUM_FRAME_TYPES] = {
	"TsnHigh", "TsnLow", "Rtc", "Rta", "Dcp", "Lldp", "UdpHigh", "UdpLow", "GenericL2"};

/*
 * Keep 1024 periods of backlog available. If a frame is received later than 1024 periods after
 * sending, it's a bug in any case.
 *
 * E.g. A period of 500us results in a backlog of 500ms.
 */
#define STAT_MAX_BACKLOG 1024

/*
 * If SIGUSR1 signal is received, reset the global statistics.
 */
volatile sig_atomic_t reset_stats = 0;

static void stat_reset(struct statistics *stats)
{
	memset(stats, 0, sizeof(struct statistics));
	stats->round_trip_min = UINT64_MAX;
	stats->oneway_min = INT64_MAX;
	stats->oneway_max = INT64_MIN;
	stats->rx_min = UINT64_MAX;
	stats->rx_hw2sw_min = UINT64_MAX;
	stats->rx_sw2app_min = UINT64_MAX;
	for (int i = 0; i < WORKLOAD_MAX; i++)
		stats->workload[i].rx_workload_min = UINT64_MAX;
	stats->tx_min = UINT64_MAX;
	stats->proc_first_min = UINT64_MAX;
	stats->proc_batch_min = UINT64_MAX;
}

int stat_init(enum log_stat_options log_selection)
{
	int i;

	if (log_selection >= LOG_NUM_OPTIONS)
		return -EINVAL;

	init_mutex(&global_statistics_mutex);

	if (log_selection == LOG_REFERENCE || log_selection == LOG_TX_TIMESTAMPS) {
		bool allocation_error = false;

		for (i = 0; i < NUM_FRAME_TYPES; i++) {
			bool needs_backlog = (log_selection == LOG_REFERENCE) ||
					     (log_selection == LOG_TX_TIMESTAMPS &&
					      app_config.classes[i].tx_hwtstamp_enabled);

			if (needs_backlog) {
				struct round_trip_context *current_context =
					&round_trip_contexts[i];

				current_context->backlog_len =
					STAT_MAX_BACKLOG *
					app_config.classes[i].num_frames_per_cycle;

				current_context->backlog = calloc(current_context->backlog_len,
								  sizeof(struct rtt_entry));
				allocation_error |= !current_context->backlog;
			}
		}

		if (allocation_error)
			goto err_alloc;
	}

	for (i = 0; i < NUM_FRAME_TYPES; i++) {
		stat_reset(&global_statistics[i]);
		stat_reset(&statistics_per_period[i]);
	}

	if (app_config.debug_stop_trace_on_outlier) {
		file_tracing_on = fopen("/sys/kernel/tracing/tracing_on", "w");
		if (!file_tracing_on) {
			fprintf(stderr,
				"Failed to open 'tracing_on' file! Try mounting tracefs.\n");
			return -errno;
		}
		file_trace_marker = fopen("/sys/kernel/tracing/trace_marker", "w");
		if (!file_trace_marker) {
			fprintf(stderr,
				"Failed to open 'tracing_marker' file! Try mounting tracefs.\n");
			fclose(file_tracing_on);
			return -errno;
		}
	}

	/*
	 * The expected round trip limit for RT traffic classes is below < 2 * cycle time.
	 * Stored in us.
	 */
	rtt_expected_rt_limit = app_config.application_base_cycle_time_ns * 2;
	rtt_expected_rt_limit /= 1000;

	log_stat_user_selected = log_selection;

	/* L2 can be anything. Update name accordingly. */
	stat_frame_type_names[GENERICL2_FRAME_TYPE] = app_config.classes[GENERICL2_FRAME_TYPE].name;

	return 0;

err_alloc:
	for (i = 0; i < NUM_FRAME_TYPES; i++)
		free(round_trip_contexts[i].backlog);
	return -ENOMEM;
}

void stat_free(void)
{

	for (int i = 0; i < NUM_FRAME_TYPES; i++)
		free(round_trip_contexts[i].backlog);

	if (app_config.debug_stop_trace_on_outlier) {
		fclose(file_tracing_on);
		fclose(file_trace_marker);
	}
}

/*
 * This function will be called once per cycle after all Tx threads have been finished. At this
 * point in time no one touches global_statistics, because all networking is done.
 *
 * It copies all *statistics to *statistics_for_log.
 */
void stat_update(void)
{
	static uint64_t last_ts = 0;
	uint64_t elapsed, curr_time;
	bool proceed = false;
	struct timespec now;

	app_clock_get(&now);
	curr_time = ts_to_ns(&now);

	if (!last_ts)
		last_ts = curr_time;

	elapsed = curr_time - last_ts;
	if (elapsed >= app_config.stats_collection_interval_ns) {
		proceed = true;
		last_ts = curr_time;
	}

	if (!proceed)
		return;

	/* Update stats for logging facilities. */
	pthread_mutex_lock(&global_statistics_mutex);
	memcpy(&global_statistics_for_log, &global_statistics, sizeof(global_statistics));
#if defined(WITH_MQTT)
	memcpy(&statistics_per_period_for_log, &statistics_per_period,
	       sizeof(statistics_per_period));
	for (int i = 0; i < NUM_FRAME_TYPES; i++)
		stat_reset(&statistics_per_period[i]);
#endif
	pthread_mutex_unlock(&global_statistics_mutex);

	/* Perform reset of global statistics if requested by user. */
	if (reset_stats) {
		for (int i = 0; i < NUM_FRAME_TYPES; i++)
			stat_reset(&global_statistics[i]);
		reset_stats = 0;
	}
}

void stat_flush(void)
{
	pthread_mutex_lock(&global_statistics_mutex);
	memcpy(&global_statistics_for_log, &global_statistics, sizeof(global_statistics));
#if defined(WITH_MQTT)
	for (int i = 0; i < NUM_FRAME_TYPES; i++) {
		if (statistics_per_period[i].frames_sent ||
		    statistics_per_period[i].frames_received) {
			memcpy(&statistics_per_period_for_log, &statistics_per_period,
			       sizeof(statistics_per_period));
			for (int j = 0; j < NUM_FRAME_TYPES; j++)
				stat_reset(&statistics_per_period[j]);
			break;
		}
	}
#endif
	pthread_mutex_unlock(&global_statistics_mutex);
}

uint64_t stat_get_frames_sent(enum stat_frame_type frame_type)
{
	if (frame_type >= NUM_FRAME_TYPES)
		return 0;

	return __atomic_load_n(&global_statistics[frame_type].frames_sent, __ATOMIC_ACQUIRE);
}

uint64_t stat_get_frames_received(enum stat_frame_type frame_type)
{
	if (frame_type >= NUM_FRAME_TYPES)
		return 0;

	return __atomic_load_n(&global_statistics[frame_type].frames_received, __ATOMIC_ACQUIRE);
}

void stat_get_global_stats(struct statistics *stats, size_t len)
{
	if (len < sizeof(global_statistics_for_log))
		return;

	pthread_mutex_lock(&global_statistics_mutex);
	memcpy(stats, &global_statistics_for_log, sizeof(global_statistics_for_log));
	pthread_mutex_unlock(&global_statistics_mutex);
}

void stat_get_stats_per_period(struct statistics *stats, size_t len)
{
	if (len < sizeof(statistics_per_period_for_log))
		return;

	pthread_mutex_lock(&global_statistics_mutex);
	memcpy(stats, &statistics_per_period_for_log, sizeof(statistics_per_period_for_log));
	for (int i = 0; i < NUM_FRAME_TYPES; i++)
		stat_reset(&statistics_per_period_for_log[i]);
	pthread_mutex_unlock(&global_statistics_mutex);
}

static inline void stat_update_min_max(uint64_t new_value, uint64_t *min, uint64_t *max)
{
	*max = (new_value > *max) ? new_value : *max;
	*min = (new_value < *min) ? new_value : *min;
}

static inline void stat_update_min_max_s(int64_t new_value, int64_t *min, int64_t *max)
{
	*max = (new_value > *max) ? new_value : *max;
	*min = (new_value < *min) ? new_value : *min;
}

static inline size_t get_first_frame_backlog_idx(uint64_t cycle_number,
						 enum stat_frame_type frame_type,
						 size_t backlog_len)
{
	uint64_t first_frame_in_cycle =
		(cycle_number / app_config.classes[frame_type].num_frames_per_cycle) *
		app_config.classes[frame_type].num_frames_per_cycle;
	return first_frame_in_cycle % backlog_len;
}

static bool stat_frame_received_common(struct statistics *stat, enum stat_frame_type frame_type,
				       uint64_t rt_time, int64_t oneway_time, bool out_of_order,
				       bool payload_mismatch, bool frame_id_mismatch,
				       uint64_t rx_hw2app_time, uint64_t rx_hw2sw_time,
				       uint64_t rx_sw2app_time)
{
	bool outlier = false;

	if (log_stat_user_selected == LOG_REFERENCE) {
		if (stat_frame_type_is_real_time(frame_type) && rt_time > rtt_expected_rt_limit) {
			stat->round_trip_outliers++;
			outlier = true;
		}

		stat_update_min_max(rt_time, &stat->round_trip_min, &stat->round_trip_max);

		stat->round_trip_count++;
		stat->round_trip_sum += rt_time;
		stat->round_trip_avg = stat->round_trip_sum / (double)stat->round_trip_count;
	}

	stat_update_min_max_s(oneway_time, &stat->oneway_min, &stat->oneway_max);

	if (stat_frame_type_is_real_time(frame_type) &&
	    oneway_time > (int64_t)(rtt_expected_rt_limit / 2)) {
		stat->oneway_outliers++;
		outlier = true;
	}
	stat->oneway_count++;
	stat->oneway_sum += oneway_time;
	stat->oneway_avg = stat->oneway_sum / (double)stat->oneway_count;

	if (rx_hw2app_time != 0 && rx_hw2sw_time != 0 && rx_sw2app_time != 0) {
		stat->rx_count++;

		stat_update_min_max(rx_hw2app_time, &stat->rx_min, &stat->rx_max);
		stat->rx_sum += rx_hw2app_time;
		stat->rx_avg = stat->rx_sum / (double)stat->rx_count;

		stat_update_min_max(rx_hw2sw_time, &stat->rx_hw2sw_min, &stat->rx_hw2sw_max);
		stat->rx_hw2sw_sum += rx_hw2sw_time;
		stat->rx_hw2sw_avg = stat->rx_hw2sw_sum / (double)stat->rx_count;

		stat_update_min_max(rx_sw2app_time, &stat->rx_sw2app_min, &stat->rx_sw2app_max);
		stat->rx_sw2app_sum += rx_sw2app_time;
		stat->rx_sw2app_avg = stat->rx_sw2app_sum / (double)stat->rx_count;
	}

	__atomic_store_n(&stat->frames_received, stat->frames_received + 1, __ATOMIC_RELEASE);
	stat->out_of_order_errors += out_of_order;
	stat->payload_errors += payload_mismatch;
	stat->frame_id_errors += frame_id_mismatch;

	return outlier;
}

#ifdef TX_TIMESTAMP
static void stat_frame_sent_latency_common(struct statistics *stat, uint64_t tx_latency_us)
{
	stat_update_min_max(tx_latency_us, &stat->tx_min, &stat->tx_max);

	stat->tx_count++;
	stat->tx_sum += tx_latency_us;
	stat->tx_avg = stat->tx_sum / (double)stat->tx_count;
}

static void stat_frame_proc_first_common(struct statistics *stat, uint64_t proc_first_us)
{
	/* Check for outliers - processing time exceeding cycle time */
	if (proc_first_us > app_config.application_base_cycle_time_ns / 1000)
		stat->proc_first_outliers++;

	stat_update_min_max(proc_first_us, &stat->proc_first_min, &stat->proc_first_max);
	stat->proc_first_count++;
	stat->proc_first_sum += proc_first_us;
	stat->proc_first_avg = stat->proc_first_sum / (double)stat->proc_first_count;
}

static void stat_frame_proc_batch_common(struct statistics *stat, uint64_t proc_batch_us)
{
	/* Check for outliers - processing time exceeding cycle time */
	if (proc_batch_us > app_config.application_base_cycle_time_ns / 1000)
		stat->proc_batch_outliers++;

	stat_update_min_max(proc_batch_us, &stat->proc_batch_min, &stat->proc_batch_max);
	stat->proc_batch_count++;
	stat->proc_batch_sum += proc_batch_us;
	stat->proc_batch_avg = stat->proc_batch_sum / (double)stat->proc_batch_count;
}
#endif

#if defined(WITH_MQTT)
static void stat_frame_received_per_period(enum stat_frame_type frame_type, uint64_t curr_time,
					   uint64_t rt_time, int64_t oneway_time, bool out_of_order,
					   bool payload_mismatch, bool frame_id_mismatch,
					   uint64_t rx_hw2app_time, uint64_t rx_hw2sw_time,
					   uint64_t rx_sw2app_time)
{
	struct statistics *stat_per_period = &statistics_per_period[frame_type];

	stat_per_period->time_stamp = curr_time;
	stat_frame_received_common(stat_per_period, frame_type, rt_time, oneway_time, out_of_order,
				   payload_mismatch, frame_id_mismatch, rx_hw2app_time,
				   rx_hw2sw_time, rx_sw2app_time);
}

static void stat_frame_sent_per_period(enum stat_frame_type frame_type)
{
	struct statistics *stat_per_period = &statistics_per_period[frame_type];

	/* Just increment the Tx counter. The reset per period is done by the Rx part. */
	stat_per_period->frames_sent++;
}

static void stat_frame_workload_per_period(int id, enum stat_frame_type frame_type,
					   uint64_t workload_time)
{
	struct workload_statistics *stat_per_period =
		&statistics_per_period[frame_type].workload[id];

	if (stat_per_period->rx_workload_count >
	    app_config.classes[frame_type].rx_workload_skip_count) {
		stat_update_min_max(workload_time, &stat_per_period->rx_workload_min,
				    &stat_per_period->rx_workload_max);
	}

	stat_per_period->rx_workload_count++;
	stat_per_period->rx_workload_sum += workload_time;
	stat_per_period->rx_workload_avg =
		stat_per_period->rx_workload_sum / (double)stat_per_period->rx_workload_count;
}

#ifdef TX_TIMESTAMP
static void stat_frame_sent_latency_per_period(enum stat_frame_type frame_type,
					       uint64_t tx_latency_us)
{
	struct statistics *stat_per_period = &statistics_per_period[frame_type];

	stat_frame_sent_latency_common(stat_per_period, tx_latency_us);
}

static void stat_frame_proc_first_per_period(enum stat_frame_type frame_type,
					     uint64_t proc_first_us)
{
	struct statistics *stat_per_period = &statistics_per_period[frame_type];

	stat_frame_proc_first_common(stat_per_period, proc_first_us);
}

static void stat_frame_proc_batch_per_period(enum stat_frame_type frame_type,
					     uint64_t proc_batch_us)
{
	struct statistics *stat_per_period = &statistics_per_period[frame_type];

	stat_frame_proc_batch_common(stat_per_period, proc_batch_us);
}
#endif
#else
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-parameter"
static void stat_frame_received_per_period(enum stat_frame_type frame_type, uint64_t curr_time,
					   uint64_t rt_time, bool out_of_order,
					   bool payload_mismatch, bool frame_id_mismatch,
					   uint64_t tx_timestamp, uint64_t rx_hw2app_time,
					   uint64_t rx_hw2sw_time, uint64_t rx_sw2app_time)
{
}

static void stat_frame_sent_per_period(enum stat_frame_type frame_type)
{
}

static void stat_frame_workload_per_period(int id, enum stat_frame_type frame_type,
					   uint64_t workload_time)
{
}
#ifdef TX_TIMESTAMP
static void stat_frame_sent_latency_per_period(enum stat_frame_type frame_type,
					       uint64_t tx_latency_us)
{
}

static void stat_frame_proc_first_per_period(enum stat_frame_type frame_type,
					     uint64_t proc_first_us)
{
}

static void stat_frame_proc_batch_per_period(enum stat_frame_type frame_type,
					     uint64_t proc_batch_us)
{
}
#pragma GCC diagnostic pop
#endif
#endif

void stat_frame_sent(enum stat_frame_type frame_type, uint64_t cycle_number)
{
	/* Single frame is just a batch operation with count=1 */
	stat_frames_sent_batch(frame_type, cycle_number, 1);
}

void stat_frames_sent_batch(enum stat_frame_type frame_type, uint64_t cycle_number,
			    uint64_t frame_count)
{
	struct round_trip_context *rtt = &round_trip_contexts[frame_type];
	struct statistics *stat = &global_statistics[frame_type];
	struct timespec tx_time = {};

	if (frame_count == 1) {
		log_message(LOG_LEVEL_DEBUG, "%s: frame[%" PRIu64 "] sent\n",
			    stat_frame_type_to_string(frame_type), cycle_number);
	} else {
		log_message(LOG_LEVEL_DEBUG, "%s: %" PRIu64 " frames[%" PRIu64 "] sent\n",
			    stat_frame_type_to_string(frame_type), frame_count, cycle_number);
	}

	if ((log_stat_user_selected == LOG_REFERENCE ||
	     log_stat_user_selected == LOG_TX_TIMESTAMPS) &&
	    rtt->backlog) {
		uint64_t end = cycle_number + frame_count;
		uint64_t c;

		app_clock_get(&tx_time);
		if (app_config.classes[frame_type].tx_hwtstamp_enabled) {
			uint64_t fpc = app_config.classes[frame_type].num_frames_per_cycle;
			uint64_t base = (cycle_number / fpc) * fpc;

			/*
			 * Record Tx SW timestamp at the cycle-aligned first-frame slot of each
			 * cycle this batch covers. The completion path looks up sw_ts at the cycle
			 * boundary (seq rounded down to fpc), so writes must use the same
			 * alignment. Skip cycles whose first frame was sent in an earlier batch —
			 * that slot already holds the correct sw_ts and re-stamping it now would
			 * shrink/invert the measured latency.
			 */
			for (c = base; c < end; c += fpc) {
				if (c < cycle_number)
					continue;
				rtt->backlog[c % rtt->backlog_len].sw_ts = ts_to_ns(&tx_time);
			}
		} else {
			/* If Tx HW TS is not enabled, each frame has its own sw_ts. */
			for (c = cycle_number; c < end; c++)
				rtt->backlog[c % rtt->backlog_len].sw_ts = ts_to_ns(&tx_time);
		}
	}

	/* Increment stats by frame_count */
	for (uint64_t i = 0; i < frame_count; i++) {
		stat_frame_sent_per_period(frame_type);
	}
	__atomic_store_n(&stat->frames_sent, stat->frames_sent + frame_count, __ATOMIC_RELEASE);
}

#ifdef TX_TIMESTAMP
void stat_frame_sent_latency(enum stat_frame_type frame_type, uint64_t seq)
{
	bool hwtstamp_enabled = app_config.classes[frame_type].tx_hwtstamp_enabled;
	struct statistics *stat_per_period = &statistics_per_period[frame_type];
	struct round_trip_context *rtt = &round_trip_contexts[frame_type];
	struct statistics *stat = &global_statistics[frame_type];
	size_t idx = seq % rtt->backlog_len;
	uint64_t sw_ts = rtt->backlog[idx].sw_ts;
	uint64_t hw_ts = rtt->backlog[idx].hw_ts;

	if (!hwtstamp_enabled) {
		log_message(LOG_LEVEL_INFO,
			    "TxLatency [%s] HW timestamping disabled — skipping Tx latency stat\n",
			    stat_frame_type_to_string(frame_type));
		return;
	}

	/* Check if we've already processed this timestamp (hw_ts was cleared) */
	if (sw_ts != 0 && hw_ts == 0) {
		log_message(LOG_LEVEL_DEBUG,
			    "TxLatency [%s] Seq %" PRIu64 ": Already processed, skipping\n",
			    stat_frame_type_to_string(frame_type), seq);
		return;
	}

	if (hw_ts > sw_ts) {
		int64_t latency = (int64_t)(hw_ts - sw_ts);

		latency /= 1000;

		log_message(LOG_LEVEL_DEBUG,
			    "TxLatency [%s] Seq %" PRIu64
			    ": SW %llu ns, HW %llu ns, latency %lld us, idx=%zu\n",
			    stat_frame_type_to_string(frame_type), seq, (unsigned long long)sw_ts,
			    (unsigned long long)hw_ts, (long long)latency, idx);

		/* Update global stats */
		stat_frame_sent_latency_common(stat, latency);

		/* Update stats per collection interval */
		stat_frame_sent_latency_per_period(frame_type, latency);

		/* Clear HW timestamp to prevent double processing */
		rtt->backlog[idx].hw_ts = 0;

	} else {
		/* If HW timestamp isn't available after 1 cycle, consider it a miss */
		log_message(LOG_LEVEL_DEBUG,
			    "TxLatency [%s] Seq %" PRIu64
			    ": Miss -- SW %llu ns, HW %llu ns, idx=%zu\n",
			    stat_frame_type_to_string(frame_type), seq, (unsigned long long)sw_ts,
			    (unsigned long long)hw_ts, idx);
		stat->tx_hw_timestamp_missing++;
		stat_per_period->tx_hw_timestamp_missing++;

		log_message(LOG_LEVEL_DEBUG,
			    "TxLatency [%s] Seq %" PRIu64
			    ": No HW timestamp available after 1 cycle (SW %llu ns), idx=%zu\n",
			    stat_frame_type_to_string(frame_type), seq, (unsigned long long)sw_ts,
			    idx);
	}
}
#endif

void stat_frame_received(enum stat_frame_type frame_type, uint64_t cycle_number, bool out_of_order,
			 bool payload_mismatch, bool frame_id_mismatch, uint64_t tx_timestamp,
			 uint64_t rx_hw_timestamp, uint64_t rx_sw_timestamp)
{
	uint64_t rt_time = 0, curr_time, rx_hw2app_time, rx_hw2sw_time, rx_sw2app_time;
	struct round_trip_context *rtt = &round_trip_contexts[frame_type];
	const bool histogram = app_config.stats_histogram_enabled;
	struct statistics *stat = &global_statistics[frame_type];
	struct timespec rx_time = {};
	bool outlier = false;
	int64_t oneway_time;

	log_message(LOG_LEVEL_DEBUG, "%s: frame[%" PRIu64 "] received\n",
		    stat_frame_type_to_string(frame_type), cycle_number);

	/* Record Rx timestamp in us */
	app_clock_get(&rx_time);
	curr_time = ts_to_ns(&rx_time);

	/* Store RX HW timestamp for ProFirst and ProBatch latency measurement at Mirror */
	if (log_stat_user_selected == LOG_TX_TIMESTAMPS &&
	    app_config.classes[frame_type].tx_hwtstamp_enabled && config_have_rx_timestamp() &&
	    rx_hw_timestamp != 0 && rtt->backlog) {
		/* Check if this is the first frame of the cycle */
		uint64_t frame_in_cycle =
			cycle_number % app_config.classes[frame_type].num_frames_per_cycle;
		if (frame_in_cycle == 0) {
			size_t idx = get_first_frame_backlog_idx(cycle_number, frame_type,
								 rtt->backlog_len);
			rtt->backlog[idx].rx_hw_ts = rx_hw_timestamp;

			log_message(LOG_LEVEL_DEBUG,
				    "%s: Stored RX HW timestamp %" PRIu64 " for cycle %" PRIu64
				    ", idx=%zu\n",
				    stat_frame_type_to_string(frame_type), rx_hw_timestamp,
				    cycle_number, idx);
		}
	}

	if (log_stat_user_selected == LOG_REFERENCE) {
		uint64_t tx_sw_ts;
		size_t backlog_idx;

		/* Determine which timestamp to use based on TX HW timestamp configuration */
		if (app_config.classes[frame_type].tx_hwtstamp_enabled) {
			/*
			 * When TX HW timestamping is enabled, only first frame of each cycle has
			 * timestamp
			 */
			backlog_idx = get_first_frame_backlog_idx(cycle_number, frame_type,
								  rtt->backlog_len);
			tx_sw_ts = rtt->backlog[backlog_idx].sw_ts;
		} else {
			/* When TX HW timestamping is disabled, each frame has its own timestamp */
			backlog_idx = cycle_number % rtt->backlog_len;
			tx_sw_ts = rtt->backlog[backlog_idx].sw_ts;
		}

		/* Calc Round Trip Time */
		if (tx_sw_ts != 0) {
			rt_time = curr_time - tx_sw_ts;
			rt_time /= 1000;
		} else {
			rt_time = 0;
		}

		/* Update histogram */
		if (histogram)
			histogram_update(frame_type, rt_time);
	}

	/* Calc Oneway Time */
	oneway_time = (int64_t)curr_time - (int64_t)tx_timestamp;
	oneway_time /= 1000;

	/*
	 * Both timestamps are in the app's clock domain: AF_XDP's SW timestamp uses
	 * bpf_ktime_get_tai_ns(), AF_PACKET's is converted from CLOCK_REALTIME to CLOCK_TAI via
	 * get_tai_offset_ns() in packet.c.
	 */
	if (rx_hw_timestamp != 0 && rx_sw_timestamp != 0 && rx_hw_timestamp <= rx_sw_timestamp &&
	    rx_sw_timestamp <= curr_time) {
		/* Calculate Rx times */
		rx_hw2app_time = curr_time - rx_hw_timestamp;
		rx_hw2app_time /= 1000;
		rx_hw2sw_time = rx_sw_timestamp - rx_hw_timestamp;
		rx_hw2sw_time /= 1000;
		rx_sw2app_time = curr_time - rx_sw_timestamp;
		rx_sw2app_time /= 1000;
	} else {
		/* Unavailable or, under clock jitter, out of order: zero instead of underflowing */
		rx_hw2app_time = 0;
		rx_hw2sw_time = 0;
		rx_sw2app_time = 0;
	}

	/* Update global stats */
	outlier = stat_frame_received_common(stat, frame_type, rt_time, oneway_time, out_of_order,
					     payload_mismatch, frame_id_mismatch, rx_hw2app_time,
					     rx_hw2sw_time, rx_sw2app_time);

	/* Update stats per collection interval */
	stat_frame_received_per_period(frame_type, curr_time, rt_time, oneway_time, out_of_order,
				       payload_mismatch, frame_id_mismatch, rx_hw2app_time,
				       rx_hw2sw_time, rx_sw2app_time);

	/* Stop tracing after certain amount of time */
	if (app_config.debug_stop_trace_on_outlier && outlier) {
		fprintf(file_trace_marker,
			"Outlier hit: %" PRIi64 " [us] -- Type: %s -- Cycle Counter: %" PRIu64 "\n",
			(int64_t)rt_time ? (int64_t)rt_time : oneway_time,
			stat_frame_type_to_string(frame_type), cycle_number);
		fprintf(file_tracing_on, "0\n");
		fprintf(stderr,
			"Outlier hit: %" PRIi64 " [us] -- Type: %s -- Cycle Counter: %" PRIu64 "\n",
			(int64_t)rt_time ? (int64_t)rt_time : oneway_time,
			stat_frame_type_to_string(frame_type), cycle_number);
		fclose(file_trace_marker);
		fclose(file_tracing_on);
		exit(EXIT_SUCCESS);
	}
}

#ifdef TX_TIMESTAMP
void stat_proc_first_latency(enum stat_frame_type frame_type, uint64_t cycle_number,
			     uint64_t tx_hw_timestamp)
{
	struct round_trip_context *rtt = &round_trip_contexts[frame_type];
	struct statistics *stat = &global_statistics[frame_type];
	size_t idx = get_first_frame_backlog_idx(cycle_number, frame_type, rtt->backlog_len);
	uint64_t rx_hw_ts = rtt->backlog[idx].rx_hw_ts;

	/* Ensure both RX and TX hardware timestamps are enabled */
	if (!config_have_rx_timestamp() || !app_config.classes[frame_type].tx_hwtstamp_enabled) {
		log_message(LOG_LEVEL_DEBUG,
			    "ProcFirst [%s] Cycle %" PRIu64
			    ": Hardware timestamping not fully enabled (RX: %s, TX: %s)\n",
			    stat_frame_type_to_string(frame_type), cycle_number,
			    config_have_rx_timestamp() ? "enabled" : "disabled",
			    app_config.classes[frame_type].tx_hwtstamp_enabled ? "enabled"
									       : "disabled");
		return;
	}

	if (rx_hw_ts == 0 || tx_hw_timestamp == 0) {
		log_message(LOG_LEVEL_DEBUG,
			    "ProcFirst [%s] Cycle %" PRIu64 ": Missing timestamp (RX HW: %" PRIu64
			    ", TX HW: %" PRIu64 ")\n",
			    stat_frame_type_to_string(frame_type), cycle_number, rx_hw_ts,
			    tx_hw_timestamp);
		return;
	}

	if (tx_hw_timestamp > rx_hw_ts) {
		uint64_t proc_first_latency = (tx_hw_timestamp - rx_hw_ts) / 1000;

		log_message(LOG_LEVEL_DEBUG,
			    "ProcFirst [%s] Cycle %" PRIu64 ": %" PRIu64 " us (RX HW: %" PRIu64
			    ", TX HW: %" PRIu64 ")\n",
			    stat_frame_type_to_string(frame_type), cycle_number, proc_first_latency,
			    rx_hw_ts, tx_hw_timestamp);

		/* Update global stats */
		stat_frame_proc_first_common(stat, proc_first_latency);

		/* Update stats per collection interval */
		stat_frame_proc_first_per_period(frame_type, proc_first_latency);

		/* Not clearing RX HW timestamp here - it will be cleared by ProcBatch */
	} else {
		log_message(LOG_LEVEL_DEBUG,
			    "ProcFirst [%s] Cycle %" PRIu64 ": TX HW timestamp (%" PRIu64
			    ") <= RX HW timestamp (%" PRIu64 ")\n",
			    stat_frame_type_to_string(frame_type), cycle_number, tx_hw_timestamp,
			    rx_hw_ts);
	}
}

void stat_proc_batch_latency(enum stat_frame_type frame_type, uint64_t cycle_number,
			     uint64_t last_tx_hw_timestamp)
{
	struct round_trip_context *rtt = &round_trip_contexts[frame_type];
	struct statistics *stat = &global_statistics[frame_type];
	size_t idx = get_first_frame_backlog_idx(cycle_number, frame_type, rtt->backlog_len);
	uint64_t rx_hw_ts = rtt->backlog[idx].rx_hw_ts;

	/* Clear RX HW timestamp after both ProcFirst and ProcBatch are processed. */
	rtt->backlog[idx].rx_hw_ts = 0;

	/* Ensure both RX and TX hardware timestamps are enabled */
	if (!config_have_rx_timestamp() || !app_config.classes[frame_type].tx_hwtstamp_enabled) {
		log_message(LOG_LEVEL_DEBUG,
			    "ProcBatch [%s] Cycle %" PRIu64
			    ": Hardware timestamping not fully enabled (RX: %s, TX: %s)\n",
			    stat_frame_type_to_string(frame_type), cycle_number,
			    config_have_rx_timestamp() ? "enabled" : "disabled",
			    app_config.classes[frame_type].tx_hwtstamp_enabled ? "enabled"
									       : "disabled");
		return;
	}

	if (rx_hw_ts == 0 || last_tx_hw_timestamp == 0) {
		log_message(LOG_LEVEL_DEBUG,
			    "ProcBatch [%s] Cycle %" PRIu64 ": Missing timestamp (RX HW: %" PRIu64
			    ", Last TX HW: %" PRIu64 ")\n",
			    stat_frame_type_to_string(frame_type), cycle_number, rx_hw_ts,
			    last_tx_hw_timestamp);
		return;
	}

	if (last_tx_hw_timestamp > rx_hw_ts) {
		uint64_t proc_batch_latency = (last_tx_hw_timestamp - rx_hw_ts) / 1000;

		log_message(LOG_LEVEL_DEBUG,
			    "ProcBatch [%s] Cycle %" PRIu64 ": %" PRIu64 " us (1st RX HW: %" PRIu64
			    ", Last TX HW: %" PRIu64 ")\n",
			    stat_frame_type_to_string(frame_type), cycle_number, proc_batch_latency,
			    rx_hw_ts, last_tx_hw_timestamp);

		/* Update global stats */
		stat_frame_proc_batch_common(stat, proc_batch_latency);

		/* Update stats per collection interval */
		stat_frame_proc_batch_per_period(frame_type, proc_batch_latency);
	} else {
		log_message(LOG_LEVEL_DEBUG,
			    "ProcBatch [%s] Cycle %" PRIu64 ": Last TX HW timestamp (%" PRIu64
			    ") <= RX HW timestamp (%" PRIu64 ")\n",
			    stat_frame_type_to_string(frame_type), cycle_number,
			    last_tx_hw_timestamp, rx_hw_ts);
	}
}
#endif

void stat_frame_workload(int id, enum stat_frame_type frame_type, uint64_t cycle_number,
			 struct timespec start_ts)
{
	struct workload_statistics *stat = &global_statistics[frame_type].workload[id];
	uint64_t workload_time = 0, curr_time, start_time;
	struct timespec clk_time = {};

	log_message(LOG_LEVEL_DEBUG, "%s: frame[%" PRIu64 "] workload_complete\n",
		    stat_frame_type_to_string(frame_type), cycle_number);

	app_clock_get(&clk_time);
	curr_time = ts_to_ns(&clk_time);
	start_time = ts_to_ns(&start_ts);

	workload_time = curr_time - start_time;
	workload_time /= 1000;

	if (stat->rx_workload_count > app_config.classes[frame_type].rx_workload_skip_count) {
		stat_update_min_max(workload_time, &stat->rx_workload_min, &stat->rx_workload_max);
	}

	stat->rx_workload_count++;
	stat->rx_workload_sum += workload_time;
	stat->rx_workload_avg = stat->rx_workload_sum / (double)stat->rx_workload_count;

	/* Update stats per collection interval */
	stat_frame_workload_per_period(id, frame_type, workload_time);
}

void stat_inc_workload_outlier(int id, enum stat_frame_type frame_type)
{
	struct workload_statistics *stat = &global_statistics[frame_type].workload[id];

	if (stat->rx_workload_count > app_config.classes[frame_type].rx_workload_skip_count)
		stat->rx_workload_outliers++;
}

static int append_jlog_u64(char **buffer, size_t *len, const char *stat, uint64_t value)
{
	int ret;

	ret = snprintf(*buffer, *len, "\"%s\": %" PRIu64 ",\n", stat, value);

	return snprintf_err_handling(buffer, len, ret);
}

static int append_jlog_i64(char **buffer, size_t *len, const char *stat, int64_t value)
{
	int ret;

	ret = snprintf(*buffer, *len, "\"%s\": %" PRIi64 ",\n", stat, value);

	return snprintf_err_handling(buffer, len, ret);
}

static int last_jlog_u64(char **buffer, size_t *len, const char *stat, uint64_t value)
{
	int ret;

	ret = snprintf(*buffer, *len, "\"%s\": %" PRIu64 "\n", stat, value);

	return snprintf_err_handling(buffer, len, ret);
}

static int append_jlog_float(char **buffer, size_t *len, const char *stat, double value)
{
	int ret;

	ret = snprintf(*buffer, *len, "\"%s\": %lf,\n", stat, value);

	return snprintf_err_handling(buffer, len, ret);
}

static int append_jlog_workload_stats(char **buffer, size_t *len, enum stat_frame_type frame_type,
				      const struct statistics *stat)
{
	int ret, num;

	num = app_config.classes[frame_type].workload_thread_cpus_num;

	if (num == 1) {
		ret = append_jlog_u64(buffer, len, "RxWorkloadMin",
				      stat->workload[0].rx_workload_min);
		if (ret)
			return ret;

		ret = append_jlog_u64(buffer, len, "RxWorkloadMax",
				      stat->workload[0].rx_workload_max);
		if (ret)
			return ret;

		ret = append_jlog_float(buffer, len, "RxWorkloadAv",
					stat->workload[0].rx_workload_avg);
		if (ret)
			return ret;

		return append_jlog_u64(buffer, len, "RxWorkloadOutliers",
				       stat->workload[0].rx_workload_outliers);
	}

	for (int i = 0; i < num; i++) {
		const struct workload_statistics *wl = &stat->workload[i];

		/* Encode workload id into statistics */
		ret = snprintf(*buffer, *len, "\"RxWorkload%dMin\": %" PRIu64 ",\n", i,
			       wl->rx_workload_min);
		ret = snprintf_err_handling(buffer, len, ret);
		if (ret)
			return ret;

		ret = snprintf(*buffer, *len, "\"RxWorkload%dMax\": %" PRIu64 ",\n", i,
			       wl->rx_workload_max);
		ret = snprintf_err_handling(buffer, len, ret);
		if (ret)
			return ret;

		ret = snprintf(*buffer, *len, "\"RxWorkload%dAv\": %lf,\n", i, wl->rx_workload_avg);
		ret = snprintf_err_handling(buffer, len, ret);
		if (ret)
			return ret;

		ret = snprintf(*buffer, *len, "\"RxWorkload%dOutliers\": %" PRIu64 ",\n", i,
			       wl->rx_workload_outliers);
		ret = snprintf_err_handling(buffer, len, ret);
		if (ret)
			return ret;
	}

	return 0;
}

int stat_to_json(char *json, size_t len, enum stat_frame_type frame_type,
		 const struct statistics *stat, const char *tc, const char *measurement)
{
	int ret;

	/* JSON header */
	ret = snprintf(json, len,
		       "{\"testbench\" :\n"
		       "{\"Timestamp\" : %" PRIu64 ",\n"
		       "\"MeasurementName\" : \"%s\",\n"
		       "\"stats\" : \n"
		       "{\n"
		       "\"TCName\" : \"%s\",\n",
		       stat->time_stamp, measurement, tc);
	ret = snprintf_err_handling(&json, &len, ret);
	if (ret)
		return ret;

	/* JSON statistics */
	ret = append_jlog_u64(&json, &len, "FramesSent", stat->frames_sent);
	if (ret)
		return ret;

	ret = append_jlog_u64(&json, &len, "FramesReceived", stat->frames_received);
	if (ret)
		return ret;

	ret = append_jlog_u64(&json, &len, "RoundTripTimeMin", stat->round_trip_min);
	if (ret)
		return ret;

	ret = append_jlog_u64(&json, &len, "RoundTripMax", stat->round_trip_max);
	if (ret)
		return ret;

	ret = append_jlog_float(&json, &len, "RoundTripAv", stat->round_trip_avg);
	if (ret)
		return ret;

	ret = append_jlog_i64(&json, &len, "OnewayMin", stat->oneway_min);
	if (ret)
		return ret;

	ret = append_jlog_i64(&json, &len, "OnewayMax", stat->oneway_max);
	if (ret)
		return ret;

	ret = append_jlog_float(&json, &len, "OnewayAv", stat->oneway_avg);
	if (ret)
		return ret;

	ret = append_jlog_u64(&json, &len, "ProcFirstMin", stat->proc_first_min);
	if (ret)
		return ret;

	ret = append_jlog_u64(&json, &len, "ProcFirstMax", stat->proc_first_max);
	if (ret)
		return ret;

	ret = append_jlog_float(&json, &len, "ProcFirstAv", stat->proc_first_avg);
	if (ret)
		return ret;

	ret = append_jlog_u64(&json, &len, "ProcFirstOutliers", stat->proc_first_outliers);
	if (ret)
		return ret;

	ret = append_jlog_u64(&json, &len, "ProcBatchMin", stat->proc_batch_min);
	if (ret)
		return ret;

	ret = append_jlog_u64(&json, &len, "ProcBatchMax", stat->proc_batch_max);
	if (ret)
		return ret;

	ret = append_jlog_float(&json, &len, "ProcBatchAv", stat->proc_batch_avg);
	if (ret)
		return ret;

	ret = append_jlog_u64(&json, &len, "ProcBatchOutliers", stat->proc_batch_outliers);
	if (ret)
		return ret;

	ret = append_jlog_u64(&json, &len, "RxMin", stat->rx_min);
	if (ret)
		return ret;

	ret = append_jlog_u64(&json, &len, "RxMax", stat->rx_max);
	if (ret)
		return ret;

	ret = append_jlog_float(&json, &len, "RxAv", stat->rx_avg);
	if (ret)
		return ret;

	ret = append_jlog_u64(&json, &len, "RxHw2SwMin", stat->rx_hw2sw_min);
	if (ret)
		return ret;

	ret = append_jlog_u64(&json, &len, "RxHw2SwMax", stat->rx_hw2sw_max);
	if (ret)
		return ret;

	ret = append_jlog_float(&json, &len, "RxHw2SwAv", stat->rx_hw2sw_avg);
	if (ret)
		return ret;

	ret = append_jlog_u64(&json, &len, "RxSw2AppMin", stat->rx_sw2app_min);
	if (ret)
		return ret;

	ret = append_jlog_u64(&json, &len, "RxSw2AppMax", stat->rx_sw2app_max);
	if (ret)
		return ret;

	ret = append_jlog_float(&json, &len, "RxSw2AppAv", stat->rx_sw2app_avg);
	if (ret)
		return ret;

	ret = append_jlog_workload_stats(&json, &len, frame_type, stat);
	if (ret)
		return ret;

	ret = append_jlog_u64(&json, &len, "TxMin", stat->tx_min);
	if (ret)
		return ret;

	ret = append_jlog_u64(&json, &len, "TxMax", stat->tx_max);
	if (ret)
		return ret;

	ret = append_jlog_float(&json, &len, "TxAv", stat->tx_avg);
	if (ret)
		return ret;

	ret = append_jlog_u64(&json, &len, "TxHwTimestampMissing", stat->tx_hw_timestamp_missing);
	if (ret)
		return ret;

	ret = append_jlog_u64(&json, &len, "OutofOrderErrors", stat->out_of_order_errors);
	if (ret)
		return ret;

	ret = append_jlog_u64(&json, &len, "FrameIdErrors", stat->frame_id_errors);
	if (ret)
		return ret;

	ret = append_jlog_u64(&json, &len, "PayloadErrors", stat->payload_errors);
	if (ret)
		return ret;

	ret = append_jlog_u64(&json, &len, "RoundTripOutliers", stat->round_trip_outliers);
	if (ret)
		return ret;

	ret = last_jlog_u64(&json, &len, "OnewayOutliers", stat->oneway_outliers);
	if (ret)
		return ret;

	/* JSON footer */
	ret = snprintf(json, len, "}\n}\n}\n");

	return snprintf_err_handling(&json, &len, ret);
}
