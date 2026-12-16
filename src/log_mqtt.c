// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (C) 2024 Intel Corporation.
 * Author Walfred Tedeschi <walfred.tedeschi@intel.com>
 * Copyright (C) 2025-2026 Linutronix GmbH
 * Author Kurt Kanzenbach <kurt@linutronix.de>
 */

#include <errno.h>
#include <inttypes.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "app_config.h"
#ifdef WITH_MQTT
#include <mosquitto.h>
#endif

#include "config.h"
#include "log_mqtt.h"
#include "stat.h"
#include "thread.h"
#include "utils.h"

#ifndef WITH_MQTT
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-parameter"
struct log_mqtt_thread_context *log_mqtt_thread_create(void)
{
	return NULL;
}

void log_mqtt_thread_stop(struct log_mqtt_thread_context *thread_context)
{
}

void log_mqtt_thread_free(struct log_mqtt_thread_context *thread_context)
{
}
#pragma GCC diagnostic pop
#else

/* Wait up to one second on stop for the broker to acknowledge outstanding messages. */
#define LOG_MQTT_STOP_TIMEOUT_MS 1000

static struct statistics statistics_per_period[NUM_FRAME_TYPES];
static int inflight_messages;

static void log_mqtt_add_traffic_class(struct mosquitto *mosq, const char *mqtt_base_topic_name,
				       enum stat_frame_type frame_type, struct statistics *stat)
{
	const char *tc = stat_frame_type_to_string(frame_type);
	char stat_message[4096] = {};
	int result_pub, ret;

	/* Convert stats to json */
	ret = stat_to_json(stat_message, sizeof(stat_message), frame_type, stat, tc,
			   mqtt_base_topic_name);
	if (ret) {
		log_message(LOG_LEVEL_DEBUG, "MqttTx: Failed to compose JSON message: %s\n",
			    strerror(errno));
		return;
	}

	/* Publish */
	result_pub = mosquitto_publish(mosq, NULL, "testbench", strlen(stat_message), stat_message,
				       2, false);
	if (result_pub != MOSQ_ERR_SUCCESS)
		fprintf(stderr, "MQTT: Error publishing: %s\n", mosquitto_strerror(result_pub));
	else
		__atomic_add_fetch(&inflight_messages, 1, __ATOMIC_RELAXED);
}

/* Called by the mosquitto network thread once the broker acknowledged a message. */
static void log_mqtt_on_publish(struct mosquitto __unused *mosq, void __unused *obj,
				int __unused mid)
{
	__atomic_sub_fetch(&inflight_messages, 1, __ATOMIC_RELAXED);
}

/* Publish the statistics of the last period, if not published already. */
static void log_mqtt_publish(struct log_mqtt_thread_context *mqtt_context)
{
	if (!stat_get_stats_per_period(statistics_per_period, sizeof(statistics_per_period)))
		return;

	for (int i = 0; i < NUM_FRAME_TYPES; i++) {
		if (config_is_tc_active(i))
			log_mqtt_add_traffic_class(mqtt_context->mosq,
						   app_config.log_mqtt_measurement_name, i,
						   &statistics_per_period[i]);
	}
}

static void log_mqtt_on_connect(struct mosquitto *mosq, void __unused *obj, int reason_code)
{
	if (reason_code != 0)
		mosquitto_disconnect(mosq);
}

static void *log_mqtt_thread_routine(void *data)
{
	uint64_t period_ns = app_config.stats_collection_interval_ns;
	struct log_mqtt_thread_context *mqtt_context = data;
	int ret, connect_status;
	struct timespec time;
	bool stop;

	mosquitto_lib_init();

	mqtt_context->mosq = mosquitto_new(NULL, true, NULL);
	if (mqtt_context->mosq == NULL) {
		fprintf(stderr, "MQTT: Out of memory.\n");
		goto err_mqtt_outof_memory;
	}

	connect_status = mosquitto_connect(mqtt_context->mosq, app_config.log_mqtt_broker_ip,
					   app_config.log_mqtt_broker_port,
					   app_config.log_mqtt_keep_alive_secs);
	if (connect_status != MOSQ_ERR_SUCCESS) {
		fprintf(stderr, "MQTT: Error by connect: %s\n", mosquitto_strerror(connect_status));
		goto err_mqtt_connect;
	}

	mosquitto_connect_callback_set(mqtt_context->mosq, log_mqtt_on_connect);
	mosquitto_publish_callback_set(mqtt_context->mosq, log_mqtt_on_publish);

	ret = mosquitto_loop_start(mqtt_context->mosq);
	if (ret != MOSQ_ERR_SUCCESS) {
		fprintf(stderr, "MQTT: Error: %s\n", mosquitto_strerror(ret));
		goto err_mqtt_start;
	}

	/*
	 * Send the statistics periodically to the MQTT broker.  This thread can run with low
	 * priority to not influence to Application Tasks that much.
	 */
	ret = clock_gettime(CLOCK_MONOTONIC, &time);
	if (ret) {
		fprintf(stderr, "MQTT: clock_gettime() failed: %s!\n", strerror(errno));
		goto err_time;
	}

	do {
		increment_period(&time, period_ns);
		stop = thread_sleep_until(&time, &mqtt_context->stop);

		log_mqtt_publish(mqtt_context);
	} while (!stop);

	/* All Tx and Rx threads are done. Publish the last, incomplete period as well. */
	stat_flush_per_period();
	log_mqtt_publish(mqtt_context);

	/*
	 * mosquitto_destroy() cancels the network thread. Wait for the outstanding messages to be
	 * delivered first. Otherwise, the last messages are lost.
	 */
	for (int i = 0; i < LOG_MQTT_STOP_TIMEOUT_MS; i++) {
		if (__atomic_load_n(&inflight_messages, __ATOMIC_RELAXED) <= 0)
			break;
		usleep(1000);
	}

err_mqtt_outof_memory:
err_mqtt_connect:
err_mqtt_start:
err_time:
	if (mqtt_context->mosq)
		mosquitto_destroy(mqtt_context->mosq);
	mosquitto_lib_cleanup();
	return NULL;
}

struct log_mqtt_thread_context *log_mqtt_thread_create(void)
{
	struct log_mqtt_thread_context *mqtt_context;
	int ret = 0;

	if (!app_config.log_mqtt)
		return NULL;

	mqtt_context = calloc(1, sizeof(*mqtt_context));
	if (!mqtt_context)
		return NULL;

	ret = create_rt_thread(&mqtt_context->mqtt_log_task_id, app_config.log_mqtt_thread_priority,
			       app_config.log_mqtt_thread_cpu, log_mqtt_thread_routine,
			       mqtt_context, "LoggerGraph");

	if (ret)
		goto err_thread;

	return mqtt_context;

err_thread:
	free(mqtt_context);
	return NULL;
}

void log_mqtt_thread_free(struct log_mqtt_thread_context *thread_context)
{
	if (!thread_context)
		return;

	free(thread_context);
}

void log_mqtt_thread_stop(struct log_mqtt_thread_context *thread_context)
{
	if (!thread_context)
		return;

	thread_stop(&thread_context->stop);
	pthread_join(thread_context->mqtt_log_task_id, NULL);
}
#endif
