/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (C) 2020-2026 Linutronix GmbH
 * Author Kurt Kanzenbach <kurt@linutronix.de>
 */

#ifndef _THREAD_H_
#define _THREAD_H_

#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <time.h>

#include <sys/socket.h>
#include <sys/types.h>

#include <linux/if_ether.h>

#include "config.h"
#include "stat.h"
#include "xdp.h"

/*
 * Upper bound of a frame and size of one frame slot in the user space buffers (Tx / Rx frame
 * arrays, mirror ring, stack copies) and limit of <Class>FrameLength. It is independent of the
 * UMEM chunk size, which is checked against the frame length by config_sanity_check().
 *
 * FIXME: 4096 is kept temporarily. It was the fixed UMEM chunk size
 * (XSK_UMEM__DEFAULT_FRAME_SIZE) from which this constant used to be derived. The hardcoded
 * UMEM related sizes are now gone, and the value stays the same so that all the code paths do not
 * have to be tested again with this change. Rely on the OS definition instead (e.g. ETH_FRAME_LEN
 * plus the size of the VLAN header) and cross-check every value coming from the configuration
 * options (<Class>FrameLength, ...) so that this limit is never exceeded.
 */
#define MAX_FRAME_SIZE 4096

static inline unsigned char *frame_idx(unsigned char *frame_data, int idx)
{
	return frame_data + idx * MAX_FRAME_SIZE;
}

struct ring_buffer;
struct xdp_socket;
struct security_context;
struct packet_context;
struct workload_config;
struct traffic_class_desc;

struct thread_context {
	/* Task related */
	pthread_t rx_task_id;         /* Receiver Thread */
	uint64_t rx_sequence_counter; /* Rx cycle counter */
	pthread_t tx_task_id;         /* Sender Thread */
	pthread_t tx_gen_task_id;     /* Sender generation thread */
	volatile int stop;            /* Done? */

	/* RAW socket related */
	int socket_fd;                         /* Shared RAW socket */
	unsigned char *tx_frame_data;          /* Tx frame data */
	unsigned char *rx_frame_data;          /* Rx frame data */
	unsigned char source[ETH_ALEN];        /* Source MAC Address */
	struct sockaddr_storage destination;   /* Where to send frames to */
	socklen_t dest_len;                    /* Length of @destination */
	struct ring_buffer *mirror_buffer;     /* Rx frames to be mirrored */
	struct packet_context *packet_context; /* Packet Tx/Rx context */

	/* XDP socket related */
	struct xdp_socket *xsk;         /* XDP socket reference */
	unsigned int received_frames;   /* Amount of frames received within cycle */
	pthread_mutex_t xdp_data_mutex; /* Protect concurrent access to Xsk */

	/* Data flow related */
	struct thread_context *next;  /* Pointer to next traffic class */
	pthread_mutex_t data_mutex;   /* Mutex to protect frame data */
	pthread_cond_t data_cond_var; /* Cond var to signal Tx thread */
	size_t num_frames_available;  /* How many frames are ready to be sent? */
	bool rx_ready_for_tx;         /* RX and workload are complete for this cycle */
	bool tx_chain_ready;          /* Previous traffic class completed its Tx step */
	bool is_first;                /* Is this the first active traffic class? */
	bool is_last;                 /* Is this the last active traffic class? */

	/* Security related */
	struct security_context *tx_security_context; /* Tx context for Auth and Crypt */
	struct security_context *rx_security_context; /* Rx context for Auth and Crypt */
	unsigned char *payload_pattern;               /* Frame payload pattern used for AE */
	size_t payload_pattern_length;                /* Length of payload pattern */
	unsigned char *frame_copy;                    /* Frame copy for AE */

	/* Traffic class related */
	struct traffic_class_config *conf; /* Pointer to traffic class configuration */
	struct traffic_class_desc *desc;   /* Traffic class description */
	enum stat_frame_type frame_type;   /* Frame type */
	const char *traffic_class;         /* Traffic class string */
	uint32_t meta_data_offset;         /* Where is the MetaData in the frame? */
	uint16_t frame_id;                 /* What's the Profinet frame id */

	/* Workload related */
	struct workload_config *workload;
};

enum pn_thread_type {
	TSN_HIGH_THREAD = 0,
	TSN_LOW_THREAD,
	RTC_THREAD,
	RTA_THREAD,
	DCP_THREAD,
	LLDP_THREAD,
	UDP_HIGH_THREAD,
	UDP_LOW_THREAD,
	NUM_PN_THREAD_TYPES,
};

int create_rt_thread(pthread_t *task_id, int priority, int cpu_core,
		     void *(*thread_routine)(void *), void *data, const char *format, ...);
void init_mutex(pthread_mutex_t *mutex);
void init_condition_variable(pthread_cond_t *cond_var);
void init_thread_stop(void);
bool thread_sleep_until(const struct timespec *wakeup, volatile int *stop);
void thread_stop(volatile int *stop);
int link_pn_threads(struct thread_context *pn_threads);

#endif /* _THREAD_H_ */
