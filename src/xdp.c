// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (C) 2021-2026 Linutronix GmbH
 * Copyright (C) 2026 Intel Corporation
 * Author Kurt Kanzenbach <kurt@linutronix.de>
 * Author Hector Blanco Alcaine <hector.blanco.alcaine@intel.com>
 */

#include <errno.h>
#include <stdlib.h>
#include <unistd.h>

#include <net/if.h>
#include <netdb.h>

#include <arpa/inet.h>

#include <linux/if_ether.h>
#include <linux/if_link.h>
#include <linux/ip.h>
#include <linux/limits.h>
#include <linux/net_tstamp.h>
#include <linux/sockios.h>
#include <linux/udp.h>
#include <stdio.h>
#include <sys/ioctl.h>

#include "app_config.h"

#include "config.h"
#include "log.h"
#include "net.h"
#include "security.h"
#include "stat.h"
#include "tx_time.h"
#include "utils.h"
#include "xdp.h"
#include "xdp_metadata.h"

static struct xdp_init {
	struct xdp_program *prog;
	int initialized;
	int xsks_map;
} xdp_init;

static enum xdp_attach_mode xdp_flags(bool skb_mode)
{
	return skb_mode ? XDP_MODE_SKB : XDP_MODE_NATIVE;
}

static void xdp_set_prog_bind_flags(struct bpf_object __unused *obj, unsigned int __unused if_index)
{
#ifdef RX_TIMESTAMP
	struct bpf_program *bpf_prog = bpf_object__find_program_by_name(obj, "xdp_sock_prog");

	bpf_program__set_ifindex(bpf_prog, if_index);
	bpf_program__set_flags(bpf_prog, BPF_F_XDP_DEV_BOUND_ONLY);
	setenv("LIBXDP_SKIP_DISPATCHER", "1", 1);
#endif
}

#ifdef TX_TIMESTAMP
static void xdp_process_tx_timestamp(struct xdp_socket *xsk, uint32_t idx_cq)
{
	uint64_t addr = *xsk_ring_cons__comp_addr(&xsk->umem.cq, idx_cq);
	unsigned char *data = xsk_umem__get_data(xsk->umem.pool.region.addr, addr);
	struct round_trip_context *rtt = xsk->tx_hwts.rtt;
	struct xsk_tx_metadata *meta =
		(struct xsk_tx_metadata *)(data - sizeof(struct xsk_tx_metadata));

	log_message(LOG_LEVEL_DEBUG, "XdpTxHwTs CQ[%u]: addr=0x%llx, flags=0x%llx, ts=%llu\n",
		    idx_cq, (unsigned long long)addr, (unsigned long long)meta->flags,
		    (unsigned long long)meta->completion.tx_timestamp);

	if (meta->flags & XDP_TXMD_FLAGS_TIMESTAMP) {
		/* Determine frame type from the round trip context */
		enum stat_frame_type frame_type = (enum stat_frame_type)(rtt - round_trip_contexts);

		/*
		 * Derive sequence counter directly from the frame payload to correctly
		 * correlate this completion with the backlog entry, even if the completion
		 * arrives more than one cycle late or out of submission order.
		 *
		 * For multi-frame cycles only the first frame's backlog slot has a valid
		 * sw_ts (stat_frames_sent_batch writes once per cycle). Round down to the
		 * cycle start so that all completions within the same cycle share the same
		 * backlog index.
		 */
		uint64_t fpc = xsk->tx_hwts.frames_per_cycle;
		uint64_t seq = get_sequence_counter(data, xsk->tx_hwts.meta_data_offset, fpc);
		uint64_t cycle_seq = (seq / fpc) * fpc;
		uint64_t frame_in_cycle = seq - cycle_seq;
		bool is_first = (frame_in_cycle == 0);
		bool is_last = (frame_in_cycle == fpc - 1);
		size_t idx = cycle_seq % rtt->backlog_len;

		/* Continue only if both HW and SW timestamps are valid */
		if (meta->completion.tx_timestamp > 0 && rtt->backlog[idx].sw_ts > 0) {
			/*
			 * Tx latency is measured against the first frame's HW timestamp.
			 * Only the first-frame completion updates hw_ts and calls
			 * stat_frame_sent_latency.
			 */
			if (is_first) {
				rtt->backlog[idx].hw_ts = meta->completion.tx_timestamp;
				stat_frame_sent_latency(frame_type, cycle_seq);
			}

			/*
			 * ProcFirst / ProcBatch are decided by the frame's position within
			 * the cycle (derived from its sequence counter), not by a counter
			 * of arrivals. This is robust to out-of-order or dropped
			 * completions. For fpc == 1 the same completion is both first and
			 * last, so only ProcFirst is recorded.
			 */
			if (log_stat_user_selected == LOG_TX_TIMESTAMPS &&
			    config_have_rx_timestamp() &&
			    meta->completion.tx_timestamp > rtt->backlog[idx].sw_ts) {
				if (is_first) {
					stat_proc_first_latency(frame_type, cycle_seq,
								meta->completion.tx_timestamp);
				} else if (is_last) {
					stat_proc_batch_latency(frame_type, cycle_seq,
								meta->completion.tx_timestamp);
				}
			}
		} else {
			log_message(LOG_LEVEL_DEBUG,
				    "XdpTxHwTs: Invalid timestamps for seq=%llu (HW=%llu, "
				    "SW=%llu), skipping\n",
				    (unsigned long long)cycle_seq,
				    (unsigned long long)meta->completion.tx_timestamp,
				    (unsigned long long)rtt->backlog[idx].sw_ts);
		}
	} else {
		uint64_t seq = get_sequence_counter(data, xsk->tx_hwts.meta_data_offset,
						    xsk->tx_hwts.frames_per_cycle);
		uint64_t cycle_seq =
			(seq / xsk->tx_hwts.frames_per_cycle) * xsk->tx_hwts.frames_per_cycle;
		size_t idx = cycle_seq % rtt->backlog_len;

		log_message(LOG_LEVEL_WARNING,
			    "XDP TX HW timestamp missing for expected seq %" PRIu64 ", idx=%zu\n",
			    cycle_seq, idx);
	}
}
#endif

static int xdp_prog_init(const char *interface, const char *xdp_program, int skb_mode)
{
	struct xdp_program *prog;
	struct bpf_object *obj;
	unsigned int if_index;
	struct bpf_map *map;
	int ret;

	if (!xdp_program) {
		fprintf(stderr, "No XDP program specified!\n");
		fprintf(stderr, "Have a look at the example configurations.\n");
		return -EINVAL;
	}

	/*
	 * The eBPF program for this application instance needs to be attached to the network
	 * interface only once.
	 *
	 * When multiple instances are executed in parallel, xdp_program__attach() will try to
	 * automatically attach the new eBPF program to the existing ones by utilizing the libxdp
	 * dispatcher master program. Therefore, all applications have to use libxdp and specify
	 * their metadata e.g., priority accordingly.
	 */
	if (xdp_init.initialized) {
		xdp_init.initialized++;
		return 0;
	}

	if_index = if_nametoindex(interface);
	if (!if_index) {
		fprintf(stderr, "if_nametoindex() failed\n");
		return -EINVAL;
	}

	prog = xdp_program__open_file(xdp_program, "xdp_sock", NULL);
	ret = libxdp_get_error(prog);
	if (ret) {
		char tmp[PATH_MAX];

		/* Try to load the XDP program from data directory instead */
		snprintf(tmp, sizeof(tmp), "%s/%s", INSTALL_EBPF_DIR, xdp_program);
		prog = xdp_program__open_file(tmp, "xdp_sock", NULL);
		ret = libxdp_get_error(prog);
		if (ret) {
			fprintf(stderr, "xdp_program__open_file() failed\n");
			return -EINVAL;
		}
	}

	obj = xdp_program__bpf_obj(prog);
	if (config_have_rx_timestamp())
		xdp_set_prog_bind_flags(obj, if_index);

	ret = xdp_program__attach(prog, if_index, xdp_flags(skb_mode), 0);
	if (ret) {
		fprintf(stderr, "xdp_program__attach() failed\n");
		xdp_program__close(prog);
		return -EINVAL;
	}

	/* Locate xsks_map for AF_XDP socket code */
	map = bpf_object__find_map_by_name(obj, "xsks_map");
	xdp_init.xsks_map = bpf_map__fd(map);
	if (xdp_init.xsks_map < 0) {
		fprintf(stderr, "No xsks_map found!\n");
		xdp_program__detach(prog, if_index, xdp_flags(skb_mode), 0);
		xdp_program__close(prog);
		return -EINVAL;
	}

	xdp_init.initialized = 1;
	xdp_init.prog = prog;

	return 0;
}

static void xdp_prog_exit(const char *interface, int skb_mode)
{
	unsigned int if_index;

	xdp_init.initialized--;

	/* Last XDP socket detaches the XDP program. */
	if (xdp_init.initialized)
		return;

	if_index = if_nametoindex(interface);
	if (!if_index) {
		fprintf(stderr, "if_nametoindex() failed\n");
		return;
	}

	xdp_program__detach(xdp_init.prog, if_index, xdp_flags(skb_mode), 0);
	xdp_program__close(xdp_init.prog);

	xdp_init.xsks_map = 0;
	xdp_init.prog = NULL;
}

static int xdp_configure_socket_options(struct xdp_socket *xsk, bool busy_poll_mode)
{
	int ret = -EINVAL;

	if (!busy_poll_mode)
		return 0;

#if defined(HAVE_SO_BUSY_POLL) && defined(HAVE_SO_PREFER_BUSY_POLL) &&                             \
	defined(HAVE_SO_BUSY_POLL_BUDGET)
	int opt;

	/* busy poll enable */
	opt = 1;
	ret = setsockopt(xsk_socket__fd(xsk->xsk), SOL_SOCKET, SO_PREFER_BUSY_POLL, (void *)&opt,
			 sizeof(opt));
	if (ret) {
		perror("setsockopt() failed");
		return ret;
	}

	/* poll for 20us if socket not ready */
	opt = 20;
	ret = setsockopt(xsk_socket__fd(xsk->xsk), SOL_SOCKET, SO_BUSY_POLL, (void *)&opt,
			 sizeof(opt));
	if (ret) {
		perror("setsockopt() failed");
		return ret;
	}

	/* send/recv XDP_BATCH_SIZE packets at most */
	opt = XDP_BATCH_SIZE;
	ret = setsockopt(xsk_socket__fd(xsk->xsk), SOL_SOCKET, SO_BUSY_POLL_BUDGET, (void *)&opt,
			 sizeof(opt));
	if (ret) {
		perror("setsockopt() failed");
		return ret;
	}

	xsk->busy_poll_mode = true;
#endif

	return ret;
}

static void xdp_umem_hint(int ret, const struct xdp_config *xdp_cfg)
{
	if (ret != -EINVAL)
		return;

	/*
	 * The kernel limits the headroom to chunk_size - XDP_PACKET_HEADROOM (256) -
	 * SKB_DATA_ALIGN(sizeof(struct skb_shared_info)) - 128 (net/xdp/xdp_umem.c), which depends
	 * on the kernel configuration and is not checked when the configuration is loaded.
	 */
	fprintf(stderr,
		"The kernel refused the UMEM layout (chunk size %zu, headroom %zu): the headroom "
		"may exceed the kernel limit of about chunk size - 704 bytes!\n",
		xdp_cfg->mem_cfg.chunk_size, xdp_cfg->mem_cfg.buffer_headroom);
}

static void xdp_bind_hint(int ret, const struct xdp_config *xdp_cfg)
{
	if (ret != -EINVAL || !xdp_cfg->zero_copy_mode)
		return;

	/*
	 * In zero-copy mode the kernel requires that a received frame of the size of the MTU plus
	 * 26 bytes fits into the Rx part of a chunk: chunk size - XDP_PACKET_HEADROOM (256) -
	 * headroom, rounded down to a multiple of 128 (net/xdp/xsk_buff_pool.c, xp_assign_dev()).
	 * It depends on the MTU of the interface, so it is not checked when the configuration is
	 * loaded.
	 */
	fprintf(stderr,
		"The kernel refused to bind the zero-copy socket (chunk size %zu, headroom %zu): "
		"the Rx part of a chunk (chunk size - 256 - headroom, rounded down to 128) may be "
		"smaller than the MTU of %s plus 26 bytes!\n",
		xdp_cfg->mem_cfg.chunk_size, xdp_cfg->mem_cfg.buffer_headroom, xdp_cfg->interface);
}

static int xdp_umem_create(struct xdp_socket *xsk, const struct xdp_config *xdp_cfg)
{
	uint32_t umem_flags = 0;
	int ret;

	/* Allocate UMEM pool with configured chunk/data sizes and alignments */
	ret = mem_pool_create(&xsk->umem.pool, &xdp_cfg->mem_cfg);
	if (ret) {
		fprintf(stderr, "mem_pool_create() failed: %s\n", strerror(-ret));
		return ret;
	}

	if (xdp_cfg->unaligned_chunks)
		umem_flags |= XDP_UMEM_UNALIGNED_CHUNK_FLAG;

	/*
	 * libxdp >= 1.5.0 supports Tx metadata via xsk_umem__create_opts().
	 * Enable metadata if either tx_time_mode or tx_hwtstamp_mode is true.
	 */
#if defined(HAVE_XDP_TX_TIME) || defined(TX_TIMESTAMP)
	bool use_tx_metadata = xdp_cfg->tx_time_mode || xdp_cfg->tx_hwtstamp_mode;

	if (use_tx_metadata)
		umem_flags |= XDP_UMEM_TX_METADATA_LEN;

	DECLARE_LIBXDP_OPTS(
		xsk_umem_opts, umem_opts, .size = xsk->umem.pool.region.size,
		.fill_size = xdp_cfg->num_fill_descs, .comp_size = xdp_cfg->num_comp_descs,
		.frame_size = xdp_cfg->mem_cfg.chunk_size,
		.frame_headroom = xdp_cfg->mem_cfg.buffer_headroom,
		/* struct xsk_tx_metadata contains all AF_XDP offload requests. */
		.flags = umem_flags,
		.tx_metadata_len = use_tx_metadata ? sizeof(struct xsk_tx_metadata) : 0, );

	xsk->umem.umem = xsk_umem__create_opts(xsk->umem.pool.region.addr, &xsk->umem.fq,
					       &xsk->umem.cq, &umem_opts);
	if (!xsk->umem.umem) {
		ret = -errno;
		fprintf(stderr, "xsk_umem__create_opts() failed: %s\n", strerror(-ret));
		/*
		 * Diagnostic only, changes no state: if the kernel refused the UMEM with -EINVAL,
		 * print that the configured buffer headroom may exceed the kernel limit for the
		 * chunk size (not checked when the configuration is loaded). Other errors: silent.
		 */
		xdp_umem_hint(ret, xdp_cfg);
		goto err;
	}
#else
	struct xsk_umem_config umem_cfg = {
		.fill_size = xdp_cfg->num_fill_descs,
		.comp_size = xdp_cfg->num_comp_descs,
		.frame_size = xdp_cfg->mem_cfg.chunk_size,
		.frame_headroom = xdp_cfg->mem_cfg.buffer_headroom,
		.flags = umem_flags,
	};

	ret = xsk_umem__create(&xsk->umem.umem, xsk->umem.pool.region.addr,
			       xsk->umem.pool.region.size, &xsk->umem.fq, &xsk->umem.cq, &umem_cfg);
	if (ret) {
		fprintf(stderr, "xsk_umem__create() failed: %s\n", strerror(-ret));
		/*
		 * Diagnostic only, changes no state: if the kernel refused the UMEM with -EINVAL,
		 * print that the configured buffer headroom may exceed the kernel limit for the
		 * chunk size (not checked when the configuration is loaded). Other errors: silent.
		 */
		xdp_umem_hint(ret, xdp_cfg);
		goto err;
	}
#endif

	xsk->tx_time_mode = xdp_cfg->tx_time_mode;
	xsk->tx_hwtstamp_mode = xdp_cfg->tx_hwtstamp_mode;
	return 0;

err:
	mem_pool_destroy(&xsk->umem.pool);
	return ret;
}

struct xdp_socket *xdp_open_socket(const struct xdp_config *cfg)
{
	struct xsk_socket_config xsk_cfg;
	struct xdp_socket *xsk;
	uint32_t idx = 0, slots;
	size_t i;
	int ret, fd;

	if (!cfg)
		return NULL;

	xsk = calloc(1, sizeof(*xsk));
	if (!xsk)
		return NULL;

	xsk->num_rx_descs = cfg->num_rx_descs;
	xsk->num_tx_descs = cfg->num_tx_descs;
	xsk->num_fill_descs = cfg->num_fill_descs;
	xsk->num_comp_descs = cfg->num_comp_descs;
	xsk->unaligned_chunks = cfg->unaligned_chunks;

	ret = xdp_prog_init(cfg->interface, cfg->xdp_program, cfg->skb_mode);
	if (ret)
		goto err_prog;

#ifdef TX_TIMESTAMP
	/* Enable HW TX timestamping if requested */
	if (cfg->tx_hwtstamp_mode) {
		ret = enable_hw_tx_timestamping(cfg->interface);
		if (ret) {
			fprintf(stderr, "Failed to enable HW TX timestamping on %s!\n",
				cfg->interface);
			goto err_hw_ts;
		}
	}
#endif

	/* Allocate and register AF_XDP umem area */
	ret = xdp_umem_create(xsk, cfg);
	if (ret) {
		fprintf(stderr, "Failed to allocate AF_XDP UMEM area!\n");
		goto err_umem;
	}

	/* Populate fill queue with Rx UMEM chunks */
	slots = xsk_ring_prod__reserve(&xsk->umem.fq, xsk->num_fill_descs, &idx);
	if (slots != xsk->num_fill_descs) {
		fprintf(stderr, "xsk_ring_prod__reserve() failed\n");
		goto err_reserve;
	}

	for (i = 0; i < xsk->num_fill_descs; i++) {
		*xsk_ring_prod__fill_addr(&xsk->umem.fq, idx) =
			mem_pool_chunk_offset(&xsk->umem.pool, i);
		idx++;
	}

	xsk_ring_prod__submit(&xsk->umem.fq, xsk->num_fill_descs);

	/* Create XDP socket */
	xsk_cfg.rx_size = xsk->num_rx_descs;
	xsk_cfg.tx_size = xsk->num_tx_descs;
	xsk_cfg.libbpf_flags = XSK_LIBBPF_FLAGS__INHIBIT_PROG_LOAD;
	xsk_cfg.xdp_flags = cfg->skb_mode ? XDP_FLAGS_SKB_MODE : XDP_FLAGS_DRV_MODE;
	xsk_cfg.bind_flags = cfg->wakeup_mode ? XDP_USE_NEED_WAKEUP : 0;
	xsk_cfg.bind_flags |= cfg->zero_copy_mode ? XDP_ZEROCOPY : XDP_COPY;

	ret = xsk_socket__create(&xsk->xsk, cfg->interface, cfg->queue, xsk->umem.umem, &xsk->rx,
				 &xsk->tx, &xsk_cfg);
	if (ret) {
		fprintf(stderr, "xsk_socket__create() failed: %s\n", strerror(-ret));
		/*
		 * Diagnostic only, changes no state: if the kernel refused to bind a zero-copy
		 * socket with -EINVAL, print that the Rx part of the chunk (chunk size - 256 -
		 * headroom, rounded down to 128) may be smaller than the MTU plus 26 bytes (depends
		 * on the interface MTU, not checked when the configuration is loaded). Other errors
		 * and the copy / skb modes: silent.
		 */
		xdp_bind_hint(ret, cfg);
		goto err_socket;
	}

	/* Add xsk into xsks_map */
	fd = xsk_socket__fd(xsk->xsk);
	ret = bpf_map_update_elem(xdp_init.xsks_map, &cfg->queue, &fd, 0);
	if (ret) {
		fprintf(stderr, "bpf_map_update_elem() failed: %s\n", strerror(-ret));
		goto err_xsksmap;
	}

	/* Set socket options */
	ret = xdp_configure_socket_options(xsk, cfg->busy_poll_mode);
	if (ret) {
		fprintf(stderr, "Failed to configure busy polling!\n");
		goto err_conf;
	}

	return xsk;

err_conf:
err_xsksmap:
	xsk_socket__delete(xsk->xsk);
err_socket:
err_reserve:
	xsk_umem__delete(xsk->umem.umem);
	mem_pool_destroy(&xsk->umem.pool);
err_umem:
#ifdef TX_TIMESTAMP
err_hw_ts:
#endif
	xdp_prog_exit(cfg->interface, cfg->skb_mode);
err_prog:
	free(xsk);
	return NULL;
}

void xdp_close_socket(struct xdp_socket *xsk, const char *interface, bool skb_mode)
{
	if (!xsk)
		return;

	xsk_socket__delete(xsk->xsk);
	xsk_umem__delete(xsk->umem.umem);

	xdp_prog_exit(interface, skb_mode);

	mem_pool_destroy(&xsk->umem.pool);
	free(xsk);
}

void xdp_complete_tx_only(struct xdp_socket *xsk)
{
	size_t ndescs = xsk->outstanding_tx;
	unsigned int received;
	uint32_t idx_cq = 0;
	ssize_t ret;

	if (!xsk->outstanding_tx)
		return;

	/* Kick kernel to Tx packets */
	if (xsk->busy_poll_mode || xsk_ring_prod__needs_wakeup(&xsk->tx)) {
		ret = sendto(xsk_socket__fd(xsk->xsk), NULL, 0, MSG_DONTWAIT, NULL, 0);
		if (ret == -1)
			log_message(LOG_LEVEL_ERROR, "XdpTx: sendto() failed: %s!\n",
				    strerror(errno));
	}

	/* Buffers transmitted? */
	received = xsk_ring_cons__peek(&xsk->umem.cq, ndescs, &idx_cq);
	if (!received)
		return;

#ifdef TX_TIMESTAMP
	if (xsk->tx_hwtstamp_mode) {
		xdp_process_tx_timestamp(xsk, idx_cq);
	}
#endif

	xsk_ring_cons__release(&xsk->umem.cq, received);
	xsk->outstanding_tx -= received;
}

void xdp_complete_tx(struct xdp_socket *xsk)
{
	size_t ndescs = xsk->outstanding_tx;
	uint32_t idx_cq = 0, idx_fq = 0;
	unsigned int received, slots, i;
	ssize_t ret;

	if (!xsk->outstanding_tx)
		return;

	/* Kick kernel to Tx packets */
	if (xsk->busy_poll_mode || xsk_ring_prod__needs_wakeup(&xsk->tx)) {
		ret = sendto(xsk_socket__fd(xsk->xsk), NULL, 0, MSG_DONTWAIT, NULL, 0);
		if (ret == -1)
			log_message(LOG_LEVEL_ERROR, "XdpTx: sendto() failed: %s!\n",
				    strerror(errno));
	}

	/* Buffers transmitted? */
	received = xsk_ring_cons__peek(&xsk->umem.cq, ndescs, &idx_cq);
	if (!received)
		return;

#ifdef TX_TIMESTAMP
	if (xsk->tx_hwtstamp_mode) {
		/* Process all TX completions */
		for (i = 0; i < received; ++i) {
			uint64_t addr = *xsk_ring_cons__comp_addr(&xsk->umem.cq, idx_cq + i);
			unsigned char *data = xsk_umem__get_data(xsk->umem.pool.region.addr, addr);
			struct xsk_tx_metadata *meta =
				(struct xsk_tx_metadata *)(data - sizeof(struct xsk_tx_metadata));

			/* Only process completions that have timestamp metadata */
			if (meta->flags & XDP_TXMD_FLAGS_TIMESTAMP) {
				xdp_process_tx_timestamp(xsk, idx_cq + i);
			}
		}
	}
#endif

	/* Re-add for Rx */
	slots = xsk_ring_prod__reserve(&xsk->umem.fq, received, &idx_fq);
	if (slots != received) {
		log_message(LOG_LEVEL_ERROR, "XdpTx: xsk_ring_prod__reserve() failed\n");

		if (xsk->busy_poll_mode || xsk_ring_prod__needs_wakeup(&xsk->umem.fq)) {
			ret = recvfrom(xsk_socket__fd(xsk->xsk), NULL, 0, MSG_DONTWAIT, NULL, NULL);
			if (ret == -1)
				log_message(LOG_LEVEL_ERROR, "XdpTx: recvfrom() failed: %s!\n",
					    strerror(errno));
		}
		slots = xsk_ring_prod__reserve(&xsk->umem.fq, received, &idx_fq);
	}
	if (slots != received) {
		log_message(LOG_LEVEL_ERROR, "XdpTx: xsk_ring_prod__reserve() failed\n");
		xsk_ring_cons__cancel(&xsk->umem.cq, received);
		return;
	}

	/*
	 * Use explicit indexing to avoid re-reading comp[0], which was already accessed for HW
	 * timestamping. Strip any RX headroom offset back to the chunk base before refilling fq,
	 * because unaligned UMEM mode uses fill addresses literally rather than masking them.
	 */
	for (i = 0; i < received; ++i) {
		uint64_t addr = *xsk_ring_cons__comp_addr(&xsk->umem.cq, idx_cq + i);

		*xsk_ring_prod__fill_addr(&xsk->umem.fq, idx_fq + i) =
			mem_pool_chunk_base(&xsk->umem.pool, addr);
	}

	xsk_ring_prod__submit(&xsk->umem.fq, received);
	xsk_ring_cons__release(&xsk->umem.cq, received);
	xsk->outstanding_tx -= received;
}

static unsigned char *xdp_prepare_tx_desc(struct xdp_socket *xsk, struct xdp_desc *tx_desc,
					  const struct xdp_tx_time __unused *tx_time,
					  int __unused i, bool __unused want_hw_timestamp, bool tx)
{
	unsigned char *data;

	if (tx)
		tx_desc->addr += xsk->umem.pool.tx_data_offset;

#if defined(HAVE_XDP_TX_TIME) || defined(TX_TIMESTAMP)
	/* Add Tx Time or Tx HW Timestamp request if supported */
	if (xsk->tx_time_mode || xsk->tx_hwtstamp_mode) {
		struct xsk_tx_metadata *meta;

		data = xsk_umem__get_data(xsk->umem.pool.region.addr, tx_desc->addr);
		meta = (struct xsk_tx_metadata *)(data - sizeof(struct xsk_tx_metadata));

		/* Zero out entire metadata struct before filling */
		memset(meta, 0, sizeof(*meta));

		/* Set flags and request fields */
		meta->flags = 0;
#ifdef HAVE_XDP_TX_TIME
		if (xsk->tx_time_mode) {
			uint64_t time;

			meta->flags |= XDP_TXMD_FLAGS_LAUNCH_TIME;
			time = tx_time_get_frame_tx_time(
				tx_time->sequence_counter_begin + i, tx_time->duration,
				tx_time->num_frames_per_cycle, tx_time->tx_time_offset,
				tx_time->traffic_class);
			meta->request.launch_time = time;
		}
#endif
#ifdef TX_TIMESTAMP
		/* Timestamp first and last frame of each cycle (decision made by caller) */
		if (xsk->tx_hwtstamp_mode && want_hw_timestamp) {
			meta->flags |= XDP_TXMD_FLAGS_TIMESTAMP;
			/* Initialize TX HW timestamp */
			meta->completion.tx_timestamp = 0;
		}
#endif
		tx_desc->options |= XDP_TX_METADATA;
	} else {
		data = xsk_umem__get_data(xsk->umem.pool.region.addr, tx_desc->addr);
	}
#else
	data = xsk_umem__get_data(xsk->umem.pool.region.addr, tx_desc->addr);
#endif

	return data;
}

void xdp_gen_and_send_frames(struct xdp_socket *xsk, const struct xdp_gen_config *xdp)
{
	struct timespec tx_time = {};
	uint32_t idx = 0;
	size_t i;

	if (xdp->num_frames_per_cycle == 0)
		return;

	if (xsk_ring_prod__reserve(&xsk->tx, xdp->num_frames_per_cycle, &idx) <
	    xdp->num_frames_per_cycle) {
		/*
		 * This should never happen. It means there're no more Tx descriptors available to
		 * transmit the frames from this very period. The only thing we can do here, is to
		 * come back later and hope the hardware did transmit some frames.
		 */
		log_message(LOG_LEVEL_ERROR, "XdpTx: Cannot allocate Tx descriptors!\n");
		xdp_complete_tx_only(xsk);
		return;
	}

	app_clock_get(&tx_time);

	for (i = 0; i < xdp->num_frames_per_cycle; ++i) {
		struct xdp_desc *tx_desc = xsk_ring_prod__tx_desc(&xsk->tx, idx + i);
		struct prepare_frame_config frame_config;
		struct vlan_ethernet_header *eth;
		unsigned char *data;
		size_t chunk_idx;
		int ret;

		/* Tx chunks follow the Rx partition and wrap independently of Rx count. */
		chunk_idx = xsk->umem.pool.cfg.num_rx_chunks + *xdp->frame_number;
		tx_desc->addr = mem_pool_chunk_offset(&xsk->umem.pool, chunk_idx);
		tx_desc->len = xdp->frame_length;

		*xdp->frame_number = (*xdp->frame_number + 1) % xsk->umem.pool.cfg.num_tx_chunks;

		/* Get frame and prepare it */
		data = xdp_prepare_tx_desc(xsk, tx_desc, xdp->tx_time, i,
					   i == 0 || i == xdp->num_frames_per_cycle - 1, true);

		frame_config.mode = xdp->mode;
		frame_config.security_context = xdp->security_context;
		frame_config.iv_prefix = xdp->iv_prefix;
		frame_config.payload_pattern = xdp->payload_pattern;
		frame_config.payload_pattern_length = xdp->payload_pattern_length;
		frame_config.frame_data = data;
		frame_config.frame_length = xdp->frame_length;
		frame_config.num_frames_per_cycle = xdp->num_frames_per_cycle;
		frame_config.sequence_counter = xdp->sequence_counter_begin + i;
		frame_config.tx_timestamp = ts_to_ns(&tx_time);
		frame_config.meta_data_offset = xdp->meta_data_offset;
		frame_config.frame_type = xdp->frame_type;
		frame_config.protocol_type = xdp->protocol_type;

		ret = prepare_frame_for_tx(&frame_config);
		if (ret)
			log_message(LOG_LEVEL_ERROR, "XdpTx: Failed to prepare frame for Tx!\n");

		/*
		 * In debug monitor mode the first frame of each burst should have a
		 * different DA. This way, the oscilloscope can trigger for it.
		 */
		if (app_config.debug_monitor_mode && i == 0) {
			eth = (struct vlan_ethernet_header *)data;
			memcpy(eth->destination, app_config.debug_monitor_destination, ETH_ALEN);
		}
	}

	xsk_ring_prod__submit(&xsk->tx, xdp->num_frames_per_cycle);
	xsk->outstanding_tx += xdp->num_frames_per_cycle;

	/* Kick Tx */
	xdp_complete_tx_only(xsk);

	/* Log SW timestamps */
#ifdef TX_TIMESTAMP
	if (xsk->tx_hwtstamp_mode) {
		/*
		 * When TX HW timestamping is enabled, record SW timestamp once per cycle
		 * (for the first frame in this cycle) and count all frames
		 */
		stat_frames_sent_batch(xdp->frame_type, xdp->sequence_counter_begin,
				       xdp->num_frames_per_cycle);
		return;
	}
#endif
	/* Normal mode: record SW timestamp for each frame */
	for (i = 0; i < xdp->num_frames_per_cycle; ++i)
		stat_frame_sent(xdp->frame_type, xdp->sequence_counter_begin + i);
}

void xdp_get_timestamp_metadata(void *data, uint64_t *rx_hw_ts, uint64_t *rx_sw_ts)
{
	struct xdp_meta *meta;

	meta = data - sizeof(*meta);

	if (meta->hint_valid & XDP_META_FIELD_TS) {
		*rx_hw_ts = meta->rx_hw_timestamp;
		*rx_sw_ts = meta->rx_sw_timestamp;
	} else {
		*rx_hw_ts = 0;
		*rx_sw_ts = 0;
	}
}

unsigned int xdp_receive_frames(struct xdp_socket *xsk, size_t frame_length, bool mirror_enabled,
				int (*receive_function)(void *data, unsigned char *, size_t),
				void *data, const struct xdp_tx_time *tx_time)
{
	uint32_t idx_rx = 0, idx_tx = 0, idx_fq = 0, len;
	unsigned int received, i, slots;
	unsigned char *packet;
	uint64_t addr, orig;
	ssize_t ret;

	/* Receive frames when in busy polling mode */
	if (xsk->busy_poll_mode) {
		ret = recvfrom(xsk_socket__fd(xsk->xsk), NULL, 0, MSG_DONTWAIT, NULL, NULL);
		if (ret == -1)
			log_message(LOG_LEVEL_ERROR, "XdpRx: recvfrom() failed: %s!\n",
				    strerror(errno));
	}

	/* Check for received frames */
	received = xsk_ring_cons__peek(&xsk->rx, XDP_BATCH_SIZE, &idx_rx);
	if (!received) {
		if (xsk_ring_prod__needs_wakeup(&xsk->umem.fq)) {
			ret = recvfrom(xsk_socket__fd(xsk->xsk), NULL, 0, MSG_DONTWAIT, NULL, NULL);
			if (ret == -1)
				log_message(LOG_LEVEL_ERROR, "XdpRx: recvfrom() failed: %s!\n",
					    strerror(errno));
		}
		return 0;
	}

	/*
	 * For mirror reserve space in Tx queue to re-transmit the frames. Otherwise, recycle the Rx
	 * frames immediately.
	 */
	if (mirror_enabled) {
		/* Reserve space in Tx ring */
		slots = xsk_ring_prod__reserve(&xsk->tx, received, &idx_tx);
		if (slots != received) {
			log_message(LOG_LEVEL_ERROR, "XdpRx: xsk_ring_prod__reserve() failed\n");

			if (xsk->busy_poll_mode || xsk_ring_prod__needs_wakeup(&xsk->tx)) {
				ret = recvfrom(xsk_socket__fd(xsk->xsk), NULL, 0, MSG_DONTWAIT,
					       NULL, NULL);
				if (ret == -1)
					log_message(LOG_LEVEL_ERROR,
						    "XdpRx: recvfrom() failed: %s!\n",
						    strerror(errno));
			}
			slots = xsk_ring_prod__reserve(&xsk->tx, received, &idx_tx);
		}
		if (slots != received) {
			log_message(LOG_LEVEL_ERROR, "XdpRx: xsk_ring_prod__reserve() failed\n");
			xsk_ring_cons__cancel(&xsk->rx, received);
			return 0;
		}
	} else {
		/* Reserve space in fill queue */
		slots = xsk_ring_prod__reserve(&xsk->umem.fq, received, &idx_fq);
		if (slots != received) {
			log_message(LOG_LEVEL_ERROR, "XdpRx: xsk_ring_prod__reserve() failed\n");

			if (xsk->busy_poll_mode || xsk_ring_prod__needs_wakeup(&xsk->umem.fq)) {
				ret = recvfrom(xsk_socket__fd(xsk->xsk), NULL, 0, MSG_DONTWAIT,
					       NULL, NULL);
				if (ret == -1)
					log_message(LOG_LEVEL_ERROR,
						    "XdpRx: recvfrom() failed: %s!\n",
						    strerror(errno));
			}
			slots = xsk_ring_prod__reserve(&xsk->umem.fq, received, &idx_fq);
		}
		if (slots != received) {
			log_message(LOG_LEVEL_ERROR, "XdpRx: xsk_ring_prod__reserve() failed\n");
			xsk_ring_cons__cancel(&xsk->rx, received);
			return 0;
		}
	}

	for (i = 0; i < received; ++i) {
		/* Get the packet */
		addr = xsk_ring_cons__rx_desc(&xsk->rx, idx_rx)->addr;
		len = xsk_ring_cons__rx_desc(&xsk->rx, idx_rx++)->len;
		orig = xsk_umem__extract_addr(addr);

		/* Parse it */
		addr = xsk_umem__add_offset_to_addr(addr);
		packet = xsk_umem__get_data(xsk->umem.pool.region.addr, addr);
		receive_function(data, packet, len);

		if (mirror_enabled) {
			struct xdp_desc *tx_desc = xsk_ring_prod__tx_desc(&xsk->tx, idx_tx++);

			/*
			 * Use addr (base + headroom offset) rather than orig so mirror Tx works in
			 * both aligned and unaligned UMEM modes.
			 */
			tx_desc->addr = addr;
			tx_desc->len = frame_length;

			/* Prepare tx desc with Tx Time or Tx HW timestamp */
			if (xsk->tx_time_mode || xsk->tx_hwtstamp_mode) {
				bool want_hw_ts = false;

#ifdef TX_TIMESTAMP
				/*
				 * Decide first/last HW-timestamp from the frame's
				 * own position within its cycle, not from the RX
				 * batch position. The RX batch is not aligned to
				 * the sender's cycle boundaries (e.g. one frame at
				 * a time), so using the batch index would attach
				 * the TIMESTAMP flag to the wrong frame.
				 */
				if (xsk->tx_hwtstamp_mode) {
					uint64_t fpc = xsk->tx_hwts.frames_per_cycle;
					uint64_t seq = get_sequence_counter(
						packet, xsk->tx_hwts.meta_data_offset, fpc);
					uint64_t frame_in_cycle = seq % fpc;

					want_hw_ts = (frame_in_cycle == 0) ||
						     (frame_in_cycle == fpc - 1);
				}
#endif
				xdp_prepare_tx_desc(xsk, tx_desc, tx_time, i, want_hw_ts, false);
			}
		} else {
			/* Move buffer back to fill queue */
			*xsk_ring_prod__fill_addr(&xsk->umem.fq, idx_fq++) = orig;
		}
	}

	if (mirror_enabled) {
		xsk_ring_cons__release(&xsk->rx, received);
	} else {
		xsk_ring_prod__submit(&xsk->umem.fq, received);
		xsk_ring_cons__release(&xsk->rx, received);
	}

	return received;
}
