// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (C) 2026 Linutronix GmbH
 */

#include <getopt.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>

#include <sys/mman.h>

#include "app_config.h"
#include "config.h"
#include "dcp_thread.h"
#include "hist.h"
#include "layer2_thread.h"
#include "lldp_thread.h"
#include "log.h"
#include "log_json.h"
#include "log_mqtt.h"
#include "print.h"
#include "rta_thread.h"
#include "rtc_thread.h"
#include "stat.h"
#include "tb.h"
#include "tc.h"
#include "thread.h"
#include "tsn_thread.h"
#include "udp_thread.h"
#include "utils.h"
#include "workload.h"

#define TB_MAX_RX_DRAIN_CYCLES 3

static struct option long_options[] = {
	{"config", required_argument, NULL, 'c'},
	{"help", no_argument, NULL, 'h'},
	{"version", no_argument, NULL, 'V'},
	{},
};

static struct log_mqtt_thread_context *log_mqtt_thread;
static struct log_json_thread_context *log_json_thread;
static struct log_thread_context *log_thread;
static struct thread_context *g2_threads;
static struct thread_context *threads;
static bool is_mirror_mode;
static bool tx_cycle_effective;
static bool tx_stopped;
static bool rx_drain_active;
static bool stop_requested;
static uint64_t effective_samples;
static uint64_t rx_drain_cycles;
static int active_tx_threads;

static void tb_stop_tx_ctx(struct thread_context *ctx)
{
	if (!ctx || !ctx->tx_task_id)
		return;

	pthread_mutex_lock(&ctx->data_mutex);
	ctx->tx_stop = 1;
	pthread_cond_broadcast(&ctx->data_cond_var);
	pthread_mutex_unlock(&ctx->data_mutex);
}

static void tb_stop_ctx(struct thread_context *ctx)
{
	if (!ctx || !ctx->tx_task_id)
		return;

	pthread_mutex_lock(&ctx->data_mutex);
	ctx->tx_stop = 1;
	ctx->stop = 1;
	pthread_cond_broadcast(&ctx->data_cond_var);
	pthread_mutex_unlock(&ctx->data_mutex);

	workload_stop(ctx);
}

static int tb_count_active_tcs(void)
{
	int count = 0;

	for (int i = 0; i < NUM_FRAME_TYPES; i++) {
		if (config_is_tc_active(i))
			count++;
	}

	return count;
}

static bool tb_all_frames_received(void)
{
	for (int i = 0; i < NUM_FRAME_TYPES; i++) {
		if (!config_is_tc_active(i))
			continue;

		if (stat_get_frames_received(i) < stat_get_frames_sent(i))
			return false;
	}

	return true;
}

void tb_stop_tx(void)
{
	if (__atomic_exchange_n(&tx_stopped, true, __ATOMIC_ACQ_REL))
		return;

	tb_stop_tx_ctx(g2_threads);

	if (threads)
		for (int i = 0; i < NUM_PN_THREAD_TYPES; i++)
			tb_stop_tx_ctx(&threads[i]);
}

void tb_request_stop(void)
{
	if (__atomic_exchange_n(&stop_requested, true, __ATOMIC_ACQ_REL))
		return;

	__atomic_store_n(&tx_stopped, true, __ATOMIC_RELEASE);

	tb_stop_ctx(g2_threads);

	if (threads)
		for (int i = 0; i < NUM_PN_THREAD_TYPES; i++)
			tb_stop_ctx(&threads[i]);

	print_stop_signal();
}

void tb_tx_record_effective(bool sent)
{
	if (!app_config.application_samples || !sent)
		return;

	__atomic_store_n(&tx_cycle_effective, true, __ATOMIC_RELEASE);
}

void tb_tx_cycle_end(const struct thread_context *ctx)
{
	if (!app_config.application_samples)
		return;

	if (!(ctx->is_last || (ctx->desc && ctx->desc->tx_model == TC_TX_STANDALONE)))
		return;

	if (!__atomic_exchange_n(&tx_cycle_effective, false, __ATOMIC_ACQ_REL))
		return;

	if (__atomic_add_fetch(&effective_samples, 1, __ATOMIC_ACQ_REL) >=
	    app_config.application_samples)
		tb_stop_tx();
}

void tb_tx_thread_finished(void)
{
	if (!app_config.application_samples)
		return;

	if (!__atomic_load_n(&tx_stopped, __ATOMIC_ACQUIRE))
		return;

	if (__atomic_sub_fetch(&active_tx_threads, 1, __ATOMIC_ACQ_REL) == 0) {
		if (is_mirror_mode)
			tb_request_stop();
		else
			__atomic_store_n(&rx_drain_active, true, __ATOMIC_RELEASE);
	}
}

bool tb_is_rx_drain_active(void)
{
	return __atomic_load_n(&rx_drain_active, __ATOMIC_ACQUIRE);
}

void tb_rx_cycle_end(const struct thread_context *ctx)
{
	if (!app_config.application_samples || is_mirror_mode)
		return;

	if (!(ctx->is_first || (ctx->desc && ctx->desc->tx_model == TC_TX_STANDALONE)))
		return;

	if (!__atomic_load_n(&rx_drain_active, __ATOMIC_ACQUIRE))
		return;

	if (tb_all_frames_received() || ++rx_drain_cycles >= TB_MAX_RX_DRAIN_CYCLES)
		tb_request_stop();
}

static void term_handler(int __unused sig)
{
	int i;

	printf("Stopping all application threads...\n");

	print_stop = 1;

	if (g2_threads) {
		g2_threads->tx_stop = 1;
		g2_threads->stop = 1;
	}

	if (threads)
		for (i = 0; i < NUM_PN_THREAD_TYPES; i++) {
			threads[i].tx_stop = 1;
			threads[i].stop = 1;
		}
}

static void reset_stats_handler(int __unused sig)
{
	reset_stats = 1;
}

static void setup_signals(void)
{
	struct sigaction sa1, sa2;

	sigemptyset(&sa1.sa_mask);
	sa1.sa_handler = term_handler;
	sa1.sa_flags = 0;

	sigemptyset(&sa2.sa_mask);
	sa2.sa_handler = reset_stats_handler;
	sa2.sa_flags = 0;

	if (sigaction(SIGTERM, &sa1, NULL))
		perror("sigaction() failed");
	if (sigaction(SIGINT, &sa1, NULL))
		perror("sigaction() failed");
	if (sigaction(SIGUSR1, &sa2, NULL))
		perror("sigaction() failed");
}

static void print_usage_and_die(const char *name)
{
	fprintf(stderr, "usage: %s [options]\n", name);
	fprintf(stderr, "  options:\n");
	fprintf(stderr, "    -h, --help:    Print this help text\n");
	fprintf(stderr, "    -V, --version: Print version\n");
	fprintf(stderr, "    -c, --config:  Path to config file\n");

	exit(EXIT_SUCCESS);
}

static void print_version_and_die(const char *name)
{
	printf("%s: version \"%s\"\n", name, VERSION);
	exit(EXIT_SUCCESS);
}

void tb_startup(int argc, char *argv[], struct tb_startup_mode *mode)
{
	bool enable_tx_latency_logging = false;
	const char *config_file = NULL;
	int c, ret;

	while ((c = getopt_long(argc, argv, "c:hV", long_options, NULL)) != -1) {
		switch (c) {
		case 'V':
			print_version_and_die(mode->binary_name);
			break;
		case 'c':
			config_file = optarg;
			break;
		case 'h':
		default:
			print_usage_and_die(mode->binary_name);
		}
	}

	ret = config_set_defaults(mode->is_mirror);
	if (ret) {
		fprintf(stderr, "Failed to set default config values!\n");
		exit(EXIT_FAILURE);
	}

	if (!config_file) {
		fprintf(stderr, "Specifying an configuration file is mandatory. See tests/ "
				"directory for examples!\n");
		exit(EXIT_FAILURE);
	}

	ret = config_read_from_file(config_file);
	if (ret) {
		fprintf(stderr, "Failed to parse configuration file!\n");
		exit(EXIT_FAILURE);
	}

	config_print_values();

	if (!config_sanity_check(mode->is_mirror)) {
		fprintf(stderr, "Configuration failed sanity checks!\n");
		exit(EXIT_FAILURE);
	}

	init_tai_offset();

	if (mlockall(MCL_CURRENT | MCL_FUTURE)) {
		perror("mlockall() failed");
		exit(EXIT_FAILURE);
	}

	configure_cpu_latency();

	setup_signals();

	is_mirror_mode = mode->is_mirror;

	ret = log_init();
	if (ret) {
		fprintf(stderr, "Failed to initialize logging!\n");
		exit(EXIT_FAILURE);
	}

	if (mode->is_mirror) {
		for (int i = 0; i < NUM_FRAME_TYPES; i++) {
			if (app_config.classes[i].tx_hwtstamp_enabled) {
				enable_tx_latency_logging = true;
				break;
			}
		}

		if (enable_tx_latency_logging)
			mode->stat_mode = LOG_TX_TIMESTAMPS;
	}

	if (mode->use_histogram) {
		ret = histogram_init();
		if (ret) {
			fprintf(stderr, "Failed to initialize histogram code!\n");
			exit(EXIT_FAILURE);
		}
	}

	ret = stat_init(mode->stat_mode);
	if (ret) {
		fprintf(stderr, "Failed to initialize statistics!\n");
		exit(EXIT_FAILURE);
	}

	log_thread = log_thread_create();
	if (!log_thread) {
		fprintf(stderr, "Failed to create and start Log Thread!\n");
		exit(EXIT_FAILURE);
	}

	log_mqtt_thread = log_mqtt_thread_create();
	if (!log_mqtt_thread && app_config.log_mqtt) {
		fprintf(stderr, "Failed to create and start Log via MQTT Thread!\n");
		exit(EXIT_FAILURE);
	}

	log_json_thread = log_json_thread_create();
	if (!log_json_thread && app_config.log_json) {
		fprintf(stderr, "Failed to create and start Log via JSON Thread!\n");
		exit(EXIT_FAILURE);
	}

	g2_threads = calloc(1, sizeof(struct thread_context));
	if (!g2_threads) {
		fprintf(stderr, "Failed to allocate Generic L2 Threads!\n");
		exit(EXIT_FAILURE);
	}

	print_init();
	active_tx_threads = tb_count_active_tcs();

	ret = generic_l2_threads_create(g2_threads);
	if (ret) {
		fprintf(stderr, "Failed to create and start Generic L2 Threads!\n");
		exit(EXIT_FAILURE);
	}

	threads = calloc(NUM_PN_THREAD_TYPES, sizeof(struct thread_context));
	if (!threads) {
		fprintf(stderr, "Failed to allocate PN threads!\n");
		exit(EXIT_FAILURE);
	}

	if (link_pn_threads(threads)) {
		fprintf(stderr, "Failed to determine PN traffic classes order!\n");
		exit(EXIT_FAILURE);
	}

	ret = udp_low_threads_create(&threads[UDP_LOW_THREAD]);
	if (ret) {
		fprintf(stderr, "Failed to create and start UDP Low Threads!\n");
		exit(EXIT_FAILURE);
	}

	ret = udp_high_threads_create(&threads[UDP_HIGH_THREAD]);
	if (ret) {
		fprintf(stderr, "Failed to create and start UDP High Threads!\n");
		exit(EXIT_FAILURE);
	}

	ret = lldp_threads_create(&threads[LLDP_THREAD]);
	if (ret) {
		fprintf(stderr, "Failed to create and start LLDP Threads!\n");
		exit(EXIT_FAILURE);
	}

	ret = dcp_threads_create(&threads[DCP_THREAD]);
	if (ret) {
		fprintf(stderr, "Failed to create and start DCP Threads!\n");
		exit(EXIT_FAILURE);
	}

	ret = rta_threads_create(&threads[RTA_THREAD]);
	if (ret) {
		fprintf(stderr, "Failed to create and start RTA Threads!\n");
		exit(EXIT_FAILURE);
	}

	ret = rtc_threads_create(&threads[RTC_THREAD]);
	if (ret) {
		fprintf(stderr, "Failed to create and start RTC Threads!\n");
		exit(EXIT_FAILURE);
	}

	ret = tsn_low_threads_create(&threads[TSN_LOW_THREAD]);
	if (ret) {
		fprintf(stderr, "Failed to create and start TSN Low Threads!\n");
		exit(EXIT_FAILURE);
	}

	ret = tsn_high_threads_create(&threads[TSN_HIGH_THREAD]);
	if (ret) {
		fprintf(stderr, "Failed to create and start TSN High Threads!\n");
		exit(EXIT_FAILURE);
	}

	print_stats();

	tb_request_stop();

	tsn_high_threads_wait_for_finish(&threads[TSN_HIGH_THREAD]);
	tsn_low_threads_wait_for_finish(&threads[TSN_LOW_THREAD]);
	rtc_threads_wait_for_finish(&threads[RTC_THREAD]);
	rta_threads_wait_for_finish(&threads[RTA_THREAD]);
	dcp_threads_wait_for_finish(&threads[DCP_THREAD]);
	lldp_threads_wait_for_finish(&threads[LLDP_THREAD]);
	udp_high_threads_wait_for_finish(&threads[UDP_HIGH_THREAD]);
	udp_low_threads_wait_for_finish(&threads[UDP_LOW_THREAD]);
	generic_l2_threads_wait_for_finish(g2_threads);

	stat_flush();
	print_final_stats();

	log_mqtt_thread_stop(log_mqtt_thread);
	log_json_thread_stop(log_json_thread);
	log_thread_stop(log_thread);

	if (mode->use_histogram)
		histogram_write();

	tsn_high_threads_free(&threads[TSN_HIGH_THREAD]);
	tsn_low_threads_free(&threads[TSN_LOW_THREAD]);
	rtc_threads_free(&threads[RTC_THREAD]);
	rta_threads_free(&threads[RTA_THREAD]);
	dcp_threads_free(&threads[DCP_THREAD]);
	lldp_threads_free(&threads[LLDP_THREAD]);
	udp_high_threads_free(&threads[UDP_HIGH_THREAD]);
	udp_low_threads_free(&threads[UDP_LOW_THREAD]);
	generic_l2_threads_free(g2_threads);
	log_mqtt_thread_free(log_mqtt_thread);
	log_json_thread_free(log_json_thread);
	log_thread_free(log_thread);

	if (mode->use_histogram)
		histogram_free();
	stat_free();
	log_free();
	config_free();
	free(g2_threads);
	free(threads);

	restore_cpu_latency();
}
