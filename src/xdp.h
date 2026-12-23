/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (C) 2021-2026 Linutronix GmbH
 * Copyright (C) 2026 Intel Corporation
 * Author Kurt Kanzenbach <kurt@linutronix.de>
 * Author Hector Blanco Alcaine <hector.blanco.alcaine@intel.com>
 */

#ifndef _XDP_H_
#define _XDP_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <linux/if_xdp.h>

#include "app_config.h"

#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include <xdp/libxdp.h>
#include <xdp/xsk.h>

#include "mem.h"
#include "security.h"
#include "stat.h"

#undef XSK_RING_CONS__DEFAULT_NUM_DESCS
#undef XSK_RING_PROD__DEFAULT_NUM_DESCS
#define XSK_RING_CONS__DEFAULT_NUM_DESCS 4096
#define XSK_RING_PROD__DEFAULT_NUM_DESCS 4096

#define XDP_BATCH_SIZE 512
#define XDP_NUM_FRAMES (XSK_RING_CONS__DEFAULT_NUM_DESCS + XSK_RING_PROD__DEFAULT_NUM_DESCS)
#define XDP_FRAME_SIZE XSK_UMEM__DEFAULT_FRAME_SIZE
#define XDP_MIN_CHUNK_SIZE 2048

/*
 * Default UMEM sizing of an AF_XDP traffic class, used when none of the sizing options is set. In
 * the order of the options. The default UMEM is MemNumChunks x MemChunkSize = 8192 x 4 KiB =
 * 32 MiB: the Rx chunks fill the Fill ring, there are as many Tx chunks (Tx buffers) as Tx ring
 * entries.
 *
 * TODO (6.x release): the ring sizes are twice the libxdp defaults of <xdp/xsk.h>. Using the
 * libxdp defaults would break the backwards compatibility, but it would be simpler for the users:
 * without the options they would get the usual libxdp defaults, and the options would be there for
 * any deviation from them.
 */
/* <xdp/xsk.h> */
#define MEM_DEFAULT_CHUNK_SIZE XSK_UMEM__DEFAULT_FRAME_SIZE
#define MEM_DEFAULT_NUM_CHUNKS (XDP_DEFAULT_NUM_FILL_DESCS + XDP_DEFAULT_NUM_TX_DESCS)
/* Chunks next to each other, as in the libxdp examples */
#define MEM_DEFAULT_CHUNK_ALIGNMENT MEM_DEFAULT_CHUNK_SIZE
/* <xdp/xsk.h> */
#define MEM_DEFAULT_BUFFER_HEADROOM XSK_UMEM__DEFAULT_FRAME_HEADROOM
/* XSK_RING_PROD__DEFAULT_NUM_DESCS of <xdp/xsk.h> is 2048, see the TODO above */
#define XDP_DEFAULT_NUM_FILL_DESCS 4096
/* XSK_RING_CONS__DEFAULT_NUM_DESCS of <xdp/xsk.h> is 2048, see the TODO above */
#define XDP_DEFAULT_NUM_RX_DESCS 4096
/* XSK_RING_PROD__DEFAULT_NUM_DESCS of <xdp/xsk.h> is 2048, see the TODO above */
#define XDP_DEFAULT_NUM_TX_DESCS 4096
/* XSK_RING_CONS__DEFAULT_NUM_DESCS of <xdp/xsk.h> is 2048, see the TODO above */
#define XDP_DEFAULT_NUM_COMP_DESCS 4096

struct xsk_umem_info {
	struct xsk_ring_prod fq;
	struct xsk_ring_cons cq;
	struct xsk_umem *umem;
	struct mem_pool pool;
};

struct xdp_tx_hwts {
	/* Store HW timestamps from AF_XDP completion queue */
	struct round_trip_context *rtt;
	/* Total number of frames per cycle (needed to identify last packet) */
	uint32_t frames_per_cycle;
	/* Offset of reference_meta_data within the frame (for sequence counter extraction) */
	uint32_t meta_data_offset;
};

struct xdp_socket {
	uint64_t outstanding_tx;
	struct xsk_ring_cons rx;
	struct xsk_ring_prod tx;
	struct xsk_umem_info umem;
	struct xsk_socket *xsk;
	/* TX hardware timestamping context */
	struct xdp_tx_hwts tx_hwts;
	int fd;
	bool busy_poll_mode;
	bool tx_time_mode;
	bool tx_hwtstamp_mode;
	/* XdpUnalignedMode: AF_XDP unaligned mode (XDP_UMEM_UNALIGNED_CHUNK_FLAG) */
	bool unaligned_mode;
};

struct xdp_config {
	const char *interface;
	const char *xdp_program;
	int queue;
	bool skb_mode;
	bool zero_copy_mode;
	bool wakeup_mode;
	bool busy_poll_mode;
	bool tx_time_mode;
	bool tx_hwtstamp_mode;
	/* XdpUnalignedMode: AF_XDP unaligned mode (XDP_UMEM_UNALIGNED_CHUNK_FLAG) */
	bool unaligned_mode;
	size_t num_rx_descs;
	size_t num_tx_descs;
	size_t num_fill_descs;
	size_t num_comp_descs;
	struct mem_pool_config mem_cfg;
};

struct xdp_tx_time {
	const char *traffic_class;
	uint64_t sequence_counter_begin;
	uint64_t duration;
	uint64_t tx_time_offset;
	size_t num_frames_per_cycle;
};

struct xdp_gen_config {
	enum security_mode mode;
	struct security_context *security_context;
	const unsigned char *iv_prefix;
	const unsigned char *payload_pattern;
	size_t payload_pattern_length;
	size_t frame_length;
	size_t num_frames_per_cycle;
	uint32_t *frame_number;
	uint64_t sequence_counter_begin;
	uint32_t meta_data_offset;
	enum stat_frame_type frame_type;
	const struct xdp_tx_time *tx_time;
	enum protocol_type protocol_type;
};

/*
 * Bytes of the Data part of a buffer, Rx or Tx (they have the same layout), counted from the first
 * byte of the frame (after the configured buffer headroom and XDP_PACKET_HEADROOM) to the end of
 * the buffer, see mem.h.
 */
static inline size_t xdp_buffer_data_size(const struct xdp_socket *xsk)
{
	return mem_pool_buffer_data_size(&xsk->umem.pool);
}

struct xdp_socket *xdp_open_socket(const struct xdp_config *cfg);
void xdp_close_socket(struct xdp_socket *xsk, const char *interface, bool skb_mode);
void xdp_complete_tx_only(struct xdp_socket *xsk);
void xdp_complete_tx(struct xdp_socket *xsk);
void xdp_gen_and_send_frames(struct xdp_socket *xsk, const struct xdp_gen_config *xdp);
unsigned int xdp_receive_frames(struct xdp_socket *xsk, size_t frame_length, bool mirror_enabled,
				int (*receive_function)(void *data, unsigned char *, size_t),
				void *data, const struct xdp_tx_time *tx_time);
void xdp_get_timestamp_metadata(void *data, uint64_t *rx_hw_ts, uint64_t *rx_sw_ts);

#endif /* _XDP_H_ */
