// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (C) 2026 Intel Corporation
 * Author Hector Blanco Alcaine <hector.blanco.alcaine@intel.com>
 *
 * Unit tests of src/xdp.c against a fake libxdp / libbpf / kernel: the socket set up and its error
 * unwinding, and the Tx / Rx data path on rings that live in the test. The fake kernel does what
 * the kernel does with the rings: it consumes Tx descriptors and puts them on the completion
 * ring, and it hands Rx descriptors to the application in the format of the AF_XDP aligned and
 * unaligned modes. Nothing here needs a network interface.
 */

#include <errno.h>
#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <net/if.h>
#include <sys/socket.h>

#include <cmocka.h>

#include "config.h"
#include "log.h"
#include "net.h"
#include "security.h"
#include "stat.h"
#include "tx_time.h"
#include "utils.h"
#include "xdp.h"
#include "xdp_metadata.h"

/* ------------------------------------------------------------------------- */
/* Stubs of everything outside of xdp.c and mem.c                            */
/* ------------------------------------------------------------------------- */

struct application_config app_config;
int log_stat_user_selected;
struct round_trip_context round_trip_contexts[NUM_FRAME_TYPES];

static struct {
	int errors;
	int warnings;
	int debugs;
	char last_error[256];
} lg;

void log_message(enum log_level level, const char *format, ...)
{
	va_list args;

	if (level == LOG_LEVEL_ERROR) {
		lg.errors++;
		va_start(args, format);
		vsnprintf(lg.last_error, sizeof(lg.last_error), format, args);
		va_end(args);
	} else if (level == LOG_LEVEL_WARNING) {
		lg.warnings++;
	} else {
		lg.debugs++;
	}
}

#define MAX_STAT_CALLS 16

static struct {
	int sent;
	int sent_batch;
	uint64_t sent_batch_frames;
	int sent_latency;
	uint64_t sent_latency_cycle[MAX_STAT_CALLS];
	int proc_first;
	uint64_t proc_first_cycle[MAX_STAT_CALLS];
	int proc_batch;
	uint64_t proc_batch_cycle[MAX_STAT_CALLS];
	uint64_t proc_batch_ts[MAX_STAT_CALLS];
} st;

void stat_frame_sent(enum stat_frame_type __unused frame_type, uint64_t __unused cycle_number)
{
	st.sent++;
}

void stat_frames_sent_batch(enum stat_frame_type __unused frame_type,
			    uint64_t __unused cycle_number, uint64_t frame_count)
{
	st.sent_batch++;
	st.sent_batch_frames += frame_count;
}

void stat_frame_sent_latency(enum stat_frame_type __unused frame_type, uint64_t cycle_number)
{
	if (st.sent_latency < MAX_STAT_CALLS)
		st.sent_latency_cycle[st.sent_latency] = cycle_number;
	st.sent_latency++;
}

void stat_proc_first_latency(enum stat_frame_type __unused frame_type, uint64_t cycle_number,
			     uint64_t __unused tx_hw_timestamp)
{
	if (st.proc_first < MAX_STAT_CALLS)
		st.proc_first_cycle[st.proc_first] = cycle_number;
	st.proc_first++;
}

void stat_proc_batch_latency(enum stat_frame_type __unused frame_type, uint64_t cycle_number,
			     uint64_t last_tx_hw_timestamp)
{
	if (st.proc_batch < MAX_STAT_CALLS) {
		st.proc_batch_cycle[st.proc_batch] = cycle_number;
		st.proc_batch_ts[st.proc_batch] = last_tx_hw_timestamp;
	}
	st.proc_batch++;
}

static struct {
	int calls;
	int ret;
} prep;

int prepare_frame_for_tx(const struct prepare_frame_config *frame_config)
{
	prep.calls++;
	/* Like the real one: the sequence counter ends up in the meta data of the frame. */
	set_sequence_counter(frame_config->frame_data, frame_config->meta_data_offset,
			     frame_config->sequence_counter, frame_config->num_frames_per_cycle);

	return prep.ret;
}

uint64_t tx_time_get_frame_tx_time(uint64_t sequence_counter, uint64_t __unused duration,
				   size_t __unused num_frames_per_cycle,
				   uint64_t __unused tx_time_offset,
				   const char __unused *traffic_class)
{
	return 1000000 + sequence_counter;
}

/* ------------------------------------------------------------------------- */
/* Fake libc network calls, libbpf and libxdp                                */
/* ------------------------------------------------------------------------- */

struct fk_ring {
	uint32_t producer;
	uint32_t consumer;
	uint32_t flags;
	void *mem;
};

static struct {
	/* behaviour */
	unsigned int ifindex;
	int open_file_fail; /* the first n xdp_program__open_file() calls fail */
	int attach_ret;
	int map_fd;
	int map_update_ret;
	int hwts_ret;
	int umem_error;          /* errno of a failing UMEM creation, 0: works */
	uint32_t fill_ring_size; /* 0: as requested */
	int sock_error;          /* errno of a failing socket creation, 0: works */
	int setsockopt_ret;
	int setsockopt_fail_at; /* only the n-th setsockopt() call fails (1 based), 0: none */
	int sendto_errno;       /* 0: works */
	int recvfrom_errno;

	/* observations */
	int open_file_calls, attach_calls, detach_calls, close_calls;
	int umem_alive, sock_alive;
	int sendto_calls, recvfrom_calls, setsockopt_calls, hwts_calls;
	struct xsk_umem_opts umem_opts;
	struct xsk_umem_config umem_cfg;
	struct xsk_socket_config sock_cfg;
	uint32_t sock_queue;
	int map_update_calls;
	int map_update_key;

	/* the rings of the one socket */
	struct fk_ring fq, cq, rx, tx;
} fk;

static int fake_prog, fake_obj, fake_map, fake_umem, fake_sock;

static void fk_free_ring(struct fk_ring *r)
{
	free(r->mem);
	memset(r, 0, sizeof(*r));
}

static void fk_init_prod(struct xsk_ring_prod *r, struct fk_ring *f, uint32_t size)
{
	memset(f, 0, sizeof(*f));
	f->mem = calloc(size, sizeof(struct xdp_desc));
	assert_non_null(f->mem);
	r->cached_prod = 0;
	r->cached_cons = size;
	r->mask = size - 1;
	r->size = size;
	r->producer = &f->producer;
	r->consumer = &f->consumer;
	r->ring = f->mem;
	r->flags = &f->flags;
}

static void fk_init_cons(struct xsk_ring_cons *r, struct fk_ring *f, uint32_t size)
{
	memset(f, 0, sizeof(*f));
	f->mem = calloc(size, sizeof(struct xdp_desc));
	assert_non_null(f->mem);
	r->cached_prod = 0;
	r->cached_cons = 0;
	r->mask = size - 1;
	r->size = size;
	r->producer = &f->producer;
	r->consumer = &f->consumer;
	r->ring = f->mem;
	r->flags = &f->flags;
}

unsigned int if_nametoindex(const char __unused *ifname)
{
	return fk.ifindex;
}

ssize_t sendto(int __unused fd, const void __unused *buf, size_t __unused len, int __unused flags,
	       const struct sockaddr __unused *addr, socklen_t __unused addrlen)
{
	fk.sendto_calls++;
	if (fk.sendto_errno) {
		errno = fk.sendto_errno;
		return -1;
	}
	return 0;
}

ssize_t recvfrom(int __unused fd, void __unused *buf, size_t __unused len, int __unused flags,
		 struct sockaddr __unused *addr, socklen_t __unused *addrlen)
{
	fk.recvfrom_calls++;
	if (fk.recvfrom_errno) {
		errno = fk.recvfrom_errno;
		return -1;
	}
	return 0;
}

int setsockopt(int __unused fd, int __unused level, int __unused optname,
	       const void __unused *optval, socklen_t __unused optlen)
{
	fk.setsockopt_calls++;
	if (fk.setsockopt_fail_at && fk.setsockopt_calls == fk.setsockopt_fail_at) {
		errno = EPERM;
		return -1;
	}
	if (fk.setsockopt_ret)
		errno = EPERM;
	return fk.setsockopt_ret;
}

int enable_hw_tx_timestamping(const char __unused *if_name)
{
	fk.hwts_calls++;
	return fk.hwts_ret;
}

long libxdp_get_error(const void *ptr)
{
	if ((uintptr_t)ptr >= (uintptr_t)-4095)
		return (long)(intptr_t)ptr;
	return 0;
}

struct xdp_program *xdp_program__open_file(const char __unused *filename,
					   const char __unused *section_name,
					   struct bpf_object_open_opts __unused *opts)
{
	fk.open_file_calls++;
	if (fk.open_file_fail >= fk.open_file_calls)
		return (struct xdp_program *)(intptr_t)-ENOENT;
	return (struct xdp_program *)&fake_prog;
}

void xdp_program__close(struct xdp_program __unused *prog)
{
	fk.close_calls++;
}

struct bpf_object *xdp_program__bpf_obj(struct xdp_program __unused *prog)
{
	return (struct bpf_object *)&fake_obj;
}

int xdp_program__attach(struct xdp_program __unused *prog, int __unused ifindex,
			enum xdp_attach_mode __unused mode, unsigned int __unused flags)
{
	fk.attach_calls++;
	return fk.attach_ret;
}

int xdp_program__detach(struct xdp_program __unused *prog, int __unused ifindex,
			enum xdp_attach_mode __unused mode, unsigned int __unused flags)
{
	fk.detach_calls++;
	return 0;
}

struct bpf_map *bpf_object__find_map_by_name(const struct bpf_object __unused *obj,
					     const char __unused *name)
{
	return (struct bpf_map *)&fake_map;
}

int bpf_map__fd(const struct bpf_map __unused *map)
{
	return fk.map_fd;
}

int bpf_map_update_elem(int __unused fd, const void *key, const void __unused *value,
			__u64 __unused flags)
{
	fk.map_update_calls++;
	fk.map_update_key = *(const int *)key;
	return fk.map_update_ret;
}

#ifdef RX_TIMESTAMP
struct bpf_program *bpf_object__find_program_by_name(const struct bpf_object __unused *obj,
						     const char __unused *name)
{
	return (struct bpf_program *)&fake_prog;
}

void bpf_program__set_ifindex(struct bpf_program __unused *prog, __u32 __unused ifindex)
{
}

int bpf_program__set_flags(struct bpf_program __unused *prog, __u32 __unused flags)
{
	return 0;
}
#endif

static struct xsk_umem *fk_umem_create(void *fill, void *comp, uint32_t fill_size,
				       uint32_t comp_size)
{
	if (fk.umem_error) {
		errno = fk.umem_error;
		return NULL;
	}

	fk_init_prod(fill, &fk.fq, fk.fill_ring_size ? fk.fill_ring_size : fill_size);
	fk_init_cons(comp, &fk.cq, comp_size);
	fk.umem_alive++;

	return (struct xsk_umem *)&fake_umem;
}

struct xsk_umem *xsk_umem__create_opts(void __unused *umem_area, struct xsk_ring_prod *fill,
				       struct xsk_ring_cons *comp, struct xsk_umem_opts *opts)
{
	fk.umem_opts = *opts;
	return fk_umem_create(fill, comp, opts->fill_size, opts->comp_size);
}

int xsk_umem__create(struct xsk_umem **umem, void __unused *umem_area, __u64 __unused size,
		     struct xsk_ring_prod *fill, struct xsk_ring_cons *comp,
		     const struct xsk_umem_config *config)
{
	fk.umem_cfg = *config;
	*umem = fk_umem_create(fill, comp, config->fill_size, config->comp_size);
	return *umem ? 0 : -errno;
}

int xsk_umem__delete(struct xsk_umem __unused *umem)
{
	fk.umem_alive--;
	fk_free_ring(&fk.fq);
	fk_free_ring(&fk.cq);
	return 0;
}

int xsk_socket__create(struct xsk_socket **xsk, const char __unused *ifname, __u32 queue_id,
		       struct xsk_umem __unused *umem, struct xsk_ring_cons *rx,
		       struct xsk_ring_prod *tx, const struct xsk_socket_config *config)
{
	if (fk.sock_error)
		return -fk.sock_error;

	fk.sock_cfg = *config;
	fk.sock_queue = queue_id;
	fk_init_cons(rx, &fk.rx, config->rx_size);
	fk_init_prod(tx, &fk.tx, config->tx_size);
	fk.sock_alive++;
	*xsk = (struct xsk_socket *)&fake_sock;

	return 0;
}

void xsk_socket__delete(struct xsk_socket __unused *xsk)
{
	fk.sock_alive--;
	fk_free_ring(&fk.rx);
	fk_free_ring(&fk.tx);
}

int xsk_socket__fd(const struct xsk_socket __unused *xsk)
{
	return 42;
}

/* ------------------------------------------------------------------------- */
/* Fixtures                                                                  */
/* ------------------------------------------------------------------------- */

#define NUM_DESCS 8
#define CHUNK_SIZE 2048

static struct xdp_config make_config(void)
{
	struct xdp_config cfg = {
		.interface = "fake0",
		.xdp_program = "fake.o",
		.queue = 2,
		.zero_copy_mode = true,
		.num_rx_descs = NUM_DESCS,
		.num_tx_descs = NUM_DESCS,
		.num_fill_descs = NUM_DESCS,
		.num_comp_descs = NUM_DESCS,
		.mem_cfg =
			{
				.num_rx_chunks = NUM_DESCS,
				.num_tx_chunks = NUM_DESCS,
				.chunk_size = CHUNK_SIZE,
				.chunk_alignment = CHUNK_SIZE,
				.buffer_headroom = 64,
			},
	};

	return cfg;
}

static int setup(void __unused **state)
{
	memset(&fk, 0, sizeof(fk));
	memset(&lg, 0, sizeof(lg));
	memset(&st, 0, sizeof(st));
	memset(&prep, 0, sizeof(prep));
	memset(&app_config, 0, sizeof(app_config));
	memset(round_trip_contexts, 0, sizeof(round_trip_contexts));
	log_stat_user_selected = 0;
	fk.ifindex = 7;
	fk.map_fd = 5;
	app_config.application_clock_id = CLOCK_MONOTONIC;

	return 0;
}

/* The whole fake world is back to nothing: every object created was released. */
static void assert_nothing_leaked(void)
{
	const int failed_opens =
		fk.open_file_fail < fk.open_file_calls ? fk.open_file_fail : fk.open_file_calls;

	assert_int_equal(fk.umem_alive, 0);
	assert_int_equal(fk.sock_alive, 0);
	/* Every program opened is closed again, every attached one detached. */
	assert_int_equal(fk.close_calls, fk.open_file_calls - failed_opens);
	assert_int_equal(fk.detach_calls, fk.attach_ret ? 0 : fk.attach_calls);
}

/* ------------------------------------------------------------------------- */
/* Socket set up and error unwinding                                         */
/* ------------------------------------------------------------------------- */

static void test_open_close_socket(void **state)
{
	struct xdp_config cfg = make_config();
	struct xdp_socket *xsk;
	size_t i;

	(void)state;

	cfg.unaligned_mode = true;
	cfg.wakeup_mode = true;
	cfg.mem_cfg.chunk_alignment = mem_get_base_page_size();
	xsk = xdp_open_socket(&cfg);
	assert_non_null(xsk);

	/* The layout of the configuration reaches the UMEM and the socket. */
#if defined(HAVE_XDP_TX_TIME) || defined(TX_TIMESTAMP)
	assert_int_equal(fk.umem_opts.frame_size, CHUNK_SIZE);
	assert_int_equal(fk.umem_opts.frame_headroom, 64);
	assert_int_equal(fk.umem_opts.fill_size, NUM_DESCS);
	assert_int_equal(fk.umem_opts.comp_size, NUM_DESCS);
	assert_int_equal(fk.umem_opts.tx_metadata_len, 0);
	assert_true(fk.umem_opts.flags & XDP_UMEM_UNALIGNED_CHUNK_FLAG);
	assert_false(fk.umem_opts.flags & XDP_UMEM_TX_METADATA_LEN);
	assert_int_equal(fk.umem_opts.size, xsk->umem.pool.region.size);
#else
	assert_int_equal(fk.umem_cfg.frame_size, CHUNK_SIZE);
	assert_int_equal(fk.umem_cfg.frame_headroom, 64);
	assert_int_equal(fk.umem_cfg.fill_size, NUM_DESCS);
	assert_int_equal(fk.umem_cfg.comp_size, NUM_DESCS);
	assert_true(fk.umem_cfg.flags & XDP_UMEM_UNALIGNED_CHUNK_FLAG);
#endif
	assert_int_equal(fk.sock_cfg.rx_size, NUM_DESCS);
	assert_int_equal(fk.sock_cfg.tx_size, NUM_DESCS);
	assert_int_equal(fk.sock_cfg.xdp_flags, XDP_FLAGS_DRV_MODE);
	assert_int_equal(fk.sock_cfg.bind_flags, XDP_USE_NEED_WAKEUP | XDP_ZEROCOPY);
	assert_int_equal(fk.sock_queue, 2);
	assert_int_equal(fk.map_update_calls, 1);
	assert_int_equal(fk.map_update_key, 2);

	/* The fill ring is full with the offsets of the Rx chunks, starting with the first one. */
	assert_int_equal(fk.fq.producer, NUM_DESCS);
	for (i = 0; i < NUM_DESCS; i++)
		assert_int_equal(((uint64_t *)fk.fq.mem)[i],
				 mem_pool_chunk_offset(&xsk->umem.pool, i));

	xdp_close_socket(xsk, cfg.interface, cfg.skb_mode);
	assert_nothing_leaked();
	assert_int_equal(fk.attach_calls, 1);
	assert_int_equal(fk.detach_calls, 1);
	assert_int_equal(fk.close_calls, 1);

	/* Closing nothing is fine. */
	xdp_close_socket(NULL, cfg.interface, cfg.skb_mode);
}

static void test_open_skb_copy_flags(void **state)
{
	struct xdp_config cfg = make_config();
	struct xdp_socket *xsk;

	(void)state;

	cfg.skb_mode = true;
	cfg.zero_copy_mode = false;
	xsk = xdp_open_socket(&cfg);
	assert_non_null(xsk);
	assert_int_equal(fk.sock_cfg.xdp_flags, XDP_FLAGS_SKB_MODE);
	assert_int_equal(fk.sock_cfg.bind_flags, XDP_COPY);
	xdp_close_socket(xsk, cfg.interface, cfg.skb_mode);
	assert_nothing_leaked();
}

static void test_open_shared_program(void **state)
{
	struct xdp_config cfg = make_config();
	struct xdp_socket *a, *b;

	(void)state;

	/* The second socket of the instance does not attach the program again; the last one
	 * detaches. */
	a = xdp_open_socket(&cfg);
	cfg.queue = 3;
	b = xdp_open_socket(&cfg);
	assert_non_null(a);
	assert_non_null(b);
	assert_int_equal(fk.attach_calls, 1);
	assert_int_equal(fk.map_update_calls, 2);
	assert_int_equal(fk.map_update_key, 3);
	xdp_close_socket(b, cfg.interface, cfg.skb_mode);
	assert_int_equal(fk.detach_calls, 0);
	xdp_close_socket(a, cfg.interface, cfg.skb_mode);
	assert_int_equal(fk.detach_calls, 1);
}

static void test_open_invalid_arguments(void **state)
{
	struct xdp_config cfg = make_config();

	(void)state;

	assert_null(xdp_open_socket(NULL));
	cfg.xdp_program = NULL;
	assert_null(xdp_open_socket(&cfg));
	cfg = make_config();
	fk.ifindex = 0;
	assert_null(xdp_open_socket(&cfg));
	assert_int_equal(fk.open_file_calls, 0);
}

struct open_failure {
	const char *name;
	void (*inject)(struct xdp_config *cfg);
};

static void fail_open_file_both(struct xdp_config __unused *cfg)
{
	fk.open_file_fail = 2;
}

static void fail_attach(struct xdp_config __unused *cfg)
{
	fk.attach_ret = -EBUSY;
}

static void fail_map_lookup(struct xdp_config __unused *cfg)
{
	fk.map_fd = -ENOENT;
}

static void fail_pool(struct xdp_config *cfg)
{
	/* Not a power of two: mem_pool_create() refuses it. */
	cfg->mem_cfg.chunk_size = 3000;
}

static void fail_umem_einval(struct xdp_config __unused *cfg)
{
	fk.umem_error = EINVAL;
}

static void fail_umem_enomem(struct xdp_config __unused *cfg)
{
	fk.umem_error = ENOMEM;
}

static void fail_fill_reserve(struct xdp_config __unused *cfg)
{
	fk.fill_ring_size = NUM_DESCS / 2;
}

static void fail_socket(struct xdp_config __unused *cfg)
{
	fk.sock_error = EBUSY;
}

static void fail_map_update(struct xdp_config __unused *cfg)
{
	fk.map_update_ret = -E2BIG;
}

static void fail_busy_poll(struct xdp_config *cfg)
{
	cfg->busy_poll_mode = true;
	fk.setsockopt_ret = -1;
}

/* The busy polling options are set one after the other: each one can be the failing one. */
static void fail_busy_poll_second(struct xdp_config *cfg)
{
	cfg->busy_poll_mode = true;
	fk.setsockopt_fail_at = 2;
}

static void fail_busy_poll_third(struct xdp_config *cfg)
{
	cfg->busy_poll_mode = true;
	fk.setsockopt_fail_at = 3;
}

#ifdef TX_TIMESTAMP
static void fail_hw_timestamp(struct xdp_config *cfg)
{
	cfg->tx_hwtstamp_mode = true;
	cfg->mem_cfg.tx_metadata_len = sizeof(struct xsk_tx_metadata);
	fk.hwts_ret = -EOPNOTSUPP;
}
#endif

static const struct open_failure open_failures[] = {
	{"xdp_program__open_file() twice", fail_open_file_both},
	{"xdp_program__attach()", fail_attach},
	{"xsks_map not found", fail_map_lookup},
	{"mem_pool_create()", fail_pool},
	{"UMEM -EINVAL (hint)", fail_umem_einval},
	{"UMEM -ENOMEM", fail_umem_enomem},
	{"fill ring too small", fail_fill_reserve},
	{"xsk_socket__create()", fail_socket},
	{"bpf_map_update_elem()", fail_map_update},
	{"busy poll options", fail_busy_poll},
	{"busy poll timeout option", fail_busy_poll_second},
	{"busy poll budget option", fail_busy_poll_third},
#ifdef TX_TIMESTAMP
	{"enable Tx HW timestamping", fail_hw_timestamp},
#endif
};

/*
 * Every step of xdp_open_socket() that can fail, failing: no socket, and everything created before
 * the failure is released again, so that the next try starts from scratch.
 */
static void test_open_failures_unwind(void **state)
{
	size_t i;

	(void)state;

	for (i = 0; i < sizeof(open_failures) / sizeof(open_failures[0]); i++) {
		struct xdp_config cfg = make_config();
		struct xdp_socket *xsk;

		setup(NULL);
		open_failures[i].inject(&cfg);
		print_message("[ failure ] %s\n", open_failures[i].name);

		assert_null(xdp_open_socket(&cfg));
		assert_nothing_leaked();

		/* The instance is usable again afterwards. */
		memset(&fk, 0, sizeof(fk));
		fk.ifindex = 7;
		fk.map_fd = 5;
		cfg = make_config();
		xsk = xdp_open_socket(&cfg);
		assert_non_null(xsk);
		xdp_close_socket(xsk, cfg.interface, cfg.skb_mode);
		assert_int_equal(fk.attach_calls, 1);
		assert_int_equal(fk.detach_calls, 1);
	}
}

static void test_open_umem_hint(void **state)
{
	struct xdp_config cfg = make_config();

	(void)state;

	/* -EINVAL is the kernel refusing the headroom, any other error gets no hint. The hints go
	 * to stderr, the unwinding is the same. */
	fk.umem_error = EINVAL;
	assert_null(xdp_open_socket(&cfg));
	assert_int_equal(fk.umem_alive, 0);
	setup(NULL);
	fk.umem_error = ENOMEM;
	assert_null(xdp_open_socket(&cfg));
	assert_int_equal(fk.umem_alive, 0);
}

static void test_open_bind_hint(void **state)
{
	struct xdp_config cfg = make_config();

	(void)state;

	/*
	 * The kernel refuses to bind a zero-copy socket whose Rx part of the chunk is smaller than
	 * the MTU (-EINVAL): hint on stderr, only for zero-copy. Other errors, and copy mode, get
	 * no hint, the unwinding is the same.
	 */
	cfg.zero_copy_mode = true;
	fk.sock_error = EINVAL;
	assert_null(xdp_open_socket(&cfg));
	assert_nothing_leaked();

	setup(NULL);
	cfg.zero_copy_mode = false;
	fk.sock_error = EINVAL;
	assert_null(xdp_open_socket(&cfg));
	assert_nothing_leaked();

	setup(NULL);
	cfg.zero_copy_mode = true;
	fk.sock_error = EBUSY;
	assert_null(xdp_open_socket(&cfg));
	assert_nothing_leaked();
}

static void test_open_busy_poll_ok(void **state)
{
	struct xdp_config cfg = make_config();
	struct xdp_socket *xsk;

	(void)state;

	cfg.busy_poll_mode = true;
	xsk = xdp_open_socket(&cfg);
	assert_non_null(xsk);
	assert_true(xsk->busy_poll_mode);
	assert_true(fk.setsockopt_calls > 0);
	xdp_close_socket(xsk, cfg.interface, cfg.skb_mode);
}

#if defined(HAVE_XDP_TX_TIME) || defined(TX_TIMESTAMP)
static void test_open_tx_metadata_flags(void **state)
{
	struct xdp_config cfg = make_config();
	struct xdp_socket *xsk;

	(void)state;

	cfg.tx_time_mode = true;
	cfg.mem_cfg.tx_metadata_len = sizeof(struct xsk_tx_metadata);
	xsk = xdp_open_socket(&cfg);
	assert_non_null(xsk);
	assert_true(fk.umem_opts.flags & XDP_UMEM_TX_METADATA_LEN);
	assert_int_equal(fk.umem_opts.tx_metadata_len, sizeof(struct xsk_tx_metadata));
	assert_true(xsk->tx_time_mode);
	assert_false(xsk->tx_hwtstamp_mode);
	xdp_close_socket(xsk, cfg.interface, cfg.skb_mode);

	/* The Tx hardware timestamp alone asks for the Tx metadata as well. */
	cfg.tx_time_mode = false;
	cfg.tx_hwtstamp_mode = true;
	xsk = xdp_open_socket(&cfg);
	assert_non_null(xsk);
	assert_true(fk.umem_opts.flags & XDP_UMEM_TX_METADATA_LEN);
	assert_int_equal(fk.umem_opts.tx_metadata_len, sizeof(struct xsk_tx_metadata));
	assert_false(xsk->tx_time_mode);
	assert_true(xsk->tx_hwtstamp_mode);
	xdp_close_socket(xsk, cfg.interface, cfg.skb_mode);

	/* Neither of them: no Tx metadata. */
	cfg.tx_hwtstamp_mode = false;
	cfg.mem_cfg.tx_metadata_len = 0;
	xsk = xdp_open_socket(&cfg);
	assert_non_null(xsk);
	assert_false(fk.umem_opts.flags & XDP_UMEM_TX_METADATA_LEN);
	assert_int_equal(fk.umem_opts.tx_metadata_len, 0);
	xdp_close_socket(xsk, cfg.interface, cfg.skb_mode);
}
#endif

/* ------------------------------------------------------------------------- */
/* Tx path                                                                   */
/* ------------------------------------------------------------------------- */

#define META_OFFSET 18 /* sequence counter location inside the frame */
#define FRAME_LENGTH 128

struct tx_fixture {
	struct xdp_config cfg;
	struct xdp_socket *xsk;
	struct xdp_gen_config gen;
	struct xdp_tx_time tx_time;
	uint32_t frame_number;
};

static void tx_open(struct tx_fixture *f, bool hwts, bool launch_time, size_t frames)
{
	f->cfg = make_config();
	f->cfg.busy_poll_mode = true;
#if defined(HAVE_XDP_TX_TIME) || defined(TX_TIMESTAMP)
	f->cfg.tx_hwtstamp_mode = hwts;
	f->cfg.tx_time_mode = launch_time;
	if (hwts || launch_time)
		f->cfg.mem_cfg.tx_metadata_len = sizeof(struct xsk_tx_metadata);
#else
	(void)hwts;
	(void)launch_time;
#endif
	f->xsk = xdp_open_socket(&f->cfg);
	assert_non_null(f->xsk);
	/* The kernel has taken the buffers of the initial fill. */
	fk.fq.consumer = fk.fq.producer;

	/* As tc_xdp_tx_thread(): the first Tx chunk follows the Rx chunks. */
	f->frame_number = f->xsk->umem.pool.cfg.num_rx_chunks;
	f->tx_time = (struct xdp_tx_time){
		.traffic_class = "TsnHigh", .duration = 1000, .num_frames_per_cycle = frames};
	f->gen = (struct xdp_gen_config){
		.mode = SECURITY_MODE_NONE,
		.frame_length = FRAME_LENGTH,
		.num_frames_per_cycle = frames,
		.frame_number = &f->frame_number,
		.meta_data_offset = META_OFFSET,
		.frame_type = TSN_HIGH_FRAME_TYPE,
		.tx_time = &f->tx_time,
		.protocol_type = GENERICL2_PROTOCOL_TYPE,
	};
}

static void tx_close(struct tx_fixture *f)
{
	xdp_close_socket(f->xsk, f->cfg.interface, f->cfg.skb_mode);
}

/* The kernel transmits everything on the Tx ring: the descriptors go to the completion ring. */
static void fk_transmit_all(struct xdp_socket *xsk, uint64_t hw_timestamp)
{
	while (fk.tx.consumer != fk.tx.producer) {
		struct xdp_desc *d = &((struct xdp_desc *)fk.tx.mem)[fk.tx.consumer & xsk->tx.mask];

		((uint64_t *)fk.cq.mem)[fk.cq.producer & xsk->umem.cq.mask] = d->addr;
#ifdef TX_TIMESTAMP
		if (d->options & XDP_TX_METADATA) {
			struct xsk_tx_metadata *meta =
				(struct xsk_tx_metadata *)(xsk->umem.pool.region.addr + d->addr -
							   sizeof(*meta));

			if (meta->flags & XDP_TXMD_FLAGS_TIMESTAMP)
				meta->completion.tx_timestamp = hw_timestamp++;
		}
#else
		(void)hw_timestamp;
#endif
		fk.cq.producer++;
		fk.tx.consumer++;
	}
}

static void test_tx_two_frames_layout(void **state)
{
	struct tx_fixture f;
	struct xdp_desc *d;
	size_t i;

	(void)state;

	tx_open(&f, false, false, 2);
	xdp_gen_and_send_frames(f.xsk, &f.gen);

	/* Two descriptors for the first two Tx chunks, behind the Rx chunks, at the data offset. */
	assert_int_equal(fk.tx.producer, 2);
	assert_int_equal(f.xsk->outstanding_tx, 2);
	assert_int_equal(f.frame_number, NUM_DESCS + 2);
	assert_int_equal(prep.calls, 2);
	for (i = 0; i < 2; i++) {
		d = &((struct xdp_desc *)fk.tx.mem)[i];
		assert_int_equal(d->addr, mem_pool_chunk_offset(&f.xsk->umem.pool, NUM_DESCS + i) +
						  f.xsk->umem.pool.data_offset);
		assert_int_equal(d->len, FRAME_LENGTH);
		assert_int_equal(get_sequence_counter(f.xsk->umem.pool.region.addr + d->addr,
						      META_OFFSET, 2),
				 i);
	}
	/* Busy polling: the kernel was kicked, the SW timestamps are taken per frame. */
	assert_int_equal(fk.sendto_calls, 1);
	assert_int_equal(st.sent, 2);
	assert_int_equal(lg.errors, 0);

	/* Completions return the chunks to the fill ring, as chunk base addresses. */
	fk_transmit_all(f.xsk, 0);
	xdp_complete_tx(f.xsk);
	assert_int_equal(f.xsk->outstanding_tx, 0);
	assert_int_equal(fk.fq.producer, NUM_DESCS + 2);
	for (i = 0; i < 2; i++)
		assert_int_equal(((uint64_t *)fk.fq.mem)[(NUM_DESCS + i) & f.xsk->umem.fq.mask],
				 mem_pool_chunk_offset(&f.xsk->umem.pool, NUM_DESCS + i));
	tx_close(&f);
}

static void test_tx_chunk_wrap(void **state)
{
	struct tx_fixture f;
	int cycle;

	(void)state;

	tx_open(&f, false, false, 3);
	for (cycle = 0; cycle < 5; cycle++) {
		xdp_gen_and_send_frames(f.xsk, &f.gen);
		fk_transmit_all(f.xsk, 0);
		xdp_complete_tx(f.xsk);
		fk.fq.consumer = fk.fq.producer;
	}
	/* 15 frames over 8 Tx chunks: the chunk wraps to the first Tx chunk, after the Rx ones. */
	assert_int_equal(f.frame_number, NUM_DESCS + 15 % NUM_DESCS);
	assert_int_equal(f.xsk->outstanding_tx, 0);
	assert_int_equal(lg.errors, 0);
	tx_close(&f);
}

static void test_tx_nothing_to_send(void **state)
{
	struct tx_fixture f;

	(void)state;

	tx_open(&f, false, false, 2);
	f.gen.num_frames_per_cycle = 0;
	xdp_gen_and_send_frames(f.xsk, &f.gen);
	assert_int_equal(fk.tx.producer, 0);
	xdp_complete_tx(f.xsk);
	xdp_complete_tx_only(f.xsk);
	assert_int_equal(fk.sendto_calls, 0);
	tx_close(&f);
}

static void test_tx_ring_full(void **state)
{
	struct tx_fixture f;

	(void)state;

	/* Nothing consumes the Tx ring: the third cycle of 3 frames does not find 3 free slots. */
	tx_open(&f, false, false, 3);
	xdp_gen_and_send_frames(f.xsk, &f.gen);
	xdp_gen_and_send_frames(f.xsk, &f.gen);
	assert_int_equal(lg.errors, 0);
	xdp_gen_and_send_frames(f.xsk, &f.gen);
	assert_int_equal(lg.errors, 1);
	assert_int_equal(fk.tx.producer, 6);
	assert_int_equal(f.xsk->outstanding_tx, 6);
	tx_close(&f);
}

static void test_tx_prepare_failure_and_debug_monitor(void **state)
{
	static const unsigned char monitor[ETH_ALEN] = {0x44, 0x44, 0x44, 0x44, 0x44, 0x44};
	struct tx_fixture f;
	unsigned char *first, *second;

	(void)state;

	tx_open(&f, false, false, 2);
	prep.ret = -EINVAL;
	app_config.debug_monitor_mode = true;
	memcpy(app_config.debug_monitor_destination, monitor, ETH_ALEN);
	xdp_gen_and_send_frames(f.xsk, &f.gen);

	/* Both frames are sent, the error is reported for each, only the first gets the monitor DA.
	 */
	assert_int_equal(lg.errors, 2);
	assert_int_equal(fk.tx.producer, 2);
	first = (unsigned char *)f.xsk->umem.pool.region.addr +
		((struct xdp_desc *)fk.tx.mem)[0].addr;
	second = (unsigned char *)f.xsk->umem.pool.region.addr +
		 ((struct xdp_desc *)fk.tx.mem)[1].addr;
	assert_memory_equal(first, monitor, ETH_ALEN);
	assert_memory_not_equal(second, monitor, ETH_ALEN);
	tx_close(&f);
}

static void test_kick_errors(void **state)
{
	struct tx_fixture f;

	(void)state;

	tx_open(&f, false, false, 1);

	/*
	 * A real-time application has to submit its whole burst in every cycle: every failure of
	 * the kick is reported, whatever errno it has, and the flow continues.
	 */
	fk.sendto_errno = EAGAIN;
	xdp_gen_and_send_frames(f.xsk, &f.gen);
	fk.sendto_errno = EBUSY;
	xdp_complete_tx_only(f.xsk);
	fk.sendto_errno = ENOBUFS;
	xdp_complete_tx_only(f.xsk);
	assert_int_equal(fk.sendto_calls, 3);
	assert_int_equal(lg.errors, 3);
	fk.sendto_errno = EIO;
	xdp_complete_tx_only(f.xsk);
	assert_int_equal(lg.errors, 4);
	/* The same in xdp_complete_tx(), which the mirror uses. */
	xdp_complete_tx(f.xsk);
	assert_int_equal(fk.sendto_calls, 5);
	assert_int_equal(lg.errors, 5);
	fk.sendto_errno = 0;
	tx_close(&f);
}

static void test_kick_only_when_needed(void **state)
{
	struct tx_fixture f;

	(void)state;

	/* Without busy polling the kernel is only kicked when the Tx ring asks for it. */
	tx_open(&f, false, false, 1);
	f.xsk->busy_poll_mode = false;
	xdp_gen_and_send_frames(f.xsk, &f.gen);
	assert_int_equal(fk.sendto_calls, 0);
	fk.tx.flags = XDP_RING_NEED_WAKEUP;
	xdp_complete_tx_only(f.xsk);
	assert_int_equal(fk.sendto_calls, 1);
	fk.tx.flags = 0;
	/* Same for xdp_complete_tx(). */
	xdp_complete_tx(f.xsk);
	assert_int_equal(fk.sendto_calls, 1);
	fk.tx.flags = XDP_RING_NEED_WAKEUP;
	xdp_complete_tx(f.xsk);
	assert_int_equal(fk.sendto_calls, 2);
	tx_close(&f);
}

/* The application fills the whole fill ring and the kernel does not take anything from it. */
static void fill_the_fill_ring(struct xdp_socket *xsk)
{
	uint32_t idx;

	assert_int_equal(xsk_ring_prod__reserve(&xsk->umem.fq, NUM_DESCS, &idx), NUM_DESCS);
	xsk_ring_prod__submit(&xsk->umem.fq, NUM_DESCS);
}

static void test_complete_tx_fill_ring_full(void **state)
{
	struct tx_fixture f;

	(void)state;

	tx_open(&f, false, false, 2);
	f.xsk->busy_poll_mode = false;
	xdp_gen_and_send_frames(f.xsk, &f.gen);
	fk_transmit_all(f.xsk, 0);

	/* The fill ring is full: the completions have no place to go. */
	fill_the_fill_ring(f.xsk);
	xdp_complete_tx(f.xsk);
	assert_int_equal(lg.errors, 2);
	/* The completions stay on the ring for the next try and are not lost. */
	assert_int_equal(f.xsk->outstanding_tx, 2);
	assert_int_equal(fk.cq.consumer, 0);
	assert_int_equal(fk.recvfrom_calls, 0);

	/* With the need wakeup flag on the fill ring the kernel is asked to refill; a failing
	 * recvfrom() is reported too. */
	fk.fq.flags = XDP_RING_NEED_WAKEUP;
	fk.recvfrom_errno = EIO;
	lg.errors = 0;
	xdp_complete_tx(f.xsk);
	assert_int_equal(fk.recvfrom_calls, 1);
	assert_int_equal(lg.errors, 3);
	fk.recvfrom_errno = 0;
	fk.fq.flags = 0;

	/* In busy poll mode the kernel is polled without being asked. */
	f.xsk->busy_poll_mode = true;
	fk.recvfrom_calls = 0;
	xdp_complete_tx(f.xsk);
	assert_int_equal(fk.recvfrom_calls, 1);
	f.xsk->busy_poll_mode = false;

	/* The kernel consumes the fill ring: the completions go through. */
	fk.fq.consumer = fk.fq.producer;
	xdp_complete_tx(f.xsk);
	assert_int_equal(f.xsk->outstanding_tx, 0);
	tx_close(&f);
}

static void test_complete_tx_wakes_fill_ring(void **state)
{
	struct tx_fixture f;

	(void)state;

	/* The kernel frees fill ring slots only when asked: the retry after the recvfrom() works.
	 */
	tx_open(&f, false, false, 2);
	f.xsk->busy_poll_mode = false;
	xdp_gen_and_send_frames(f.xsk, &f.gen);
	fk_transmit_all(f.xsk, 0);
	fill_the_fill_ring(f.xsk);
	fk.fq.flags = XDP_RING_NEED_WAKEUP;
	xdp_complete_tx(f.xsk);
	assert_int_equal(fk.recvfrom_calls, 1);
	/* Still full: the retry fails as well. */
	assert_int_equal(f.xsk->outstanding_tx, 2);
	assert_int_equal(lg.errors, 2);
	tx_close(&f);
}

#if defined(TX_TIMESTAMP)
static struct rtt_entry rtt_backlog[8];

static void rtt_setup(struct tx_fixture *f, size_t frames, uint64_t sw_ts)
{
	struct round_trip_context *rtt = &round_trip_contexts[TSN_HIGH_FRAME_TYPE];

	memset(rtt_backlog, 0, sizeof(rtt_backlog));
	rtt->backlog = rtt_backlog;
	rtt->backlog_len = 8;
	f->xsk->tx_hwts.rtt = rtt;
	f->xsk->tx_hwts.frames_per_cycle = frames;
	f->xsk->tx_hwts.meta_data_offset = META_OFFSET;
	rtt_backlog[0].sw_ts = sw_ts;
}

/* Two frames per cycle with Tx timestamps: first and last frame are stamped and processed. */
static void test_tx_timestamp_two_frames(void **state)
{
	struct tx_fixture f;
	struct xsk_tx_metadata *meta;
	struct xdp_desc *d;

	(void)state;

	tx_open(&f, true, false, 2);
	rtt_setup(&f, 2, 100);
	log_stat_user_selected = LOG_TX_TIMESTAMPS;
	xdp_gen_and_send_frames(f.xsk, &f.gen);

	/* Metadata in front of the data of every frame: timestamp requested for both frames of the
	 * cycle (the first and the last one), and the batch is accounted once. */
	assert_int_equal(st.sent_batch, 1);
	assert_int_equal(st.sent_batch_frames, 2);
	assert_int_equal(st.sent, 0);
	for (size_t i = 0; i < 2; i++) {
		d = &((struct xdp_desc *)fk.tx.mem)[i];
		assert_true(d->options & XDP_TX_METADATA);
		meta = (struct xsk_tx_metadata *)((unsigned char *)f.xsk->umem.pool.region.addr +
						  d->addr - sizeof(*meta));
		assert_true(meta->flags & XDP_TXMD_FLAGS_TIMESTAMP);
		assert_int_equal(d->addr % f.xsk->umem.pool.chunk_stride,
				 f.xsk->umem.pool.data_offset);
	}
	assert_true(f.xsk->umem.pool.data_offset >=
		    f.cfg.mem_cfg.buffer_headroom + sizeof(struct xsk_tx_metadata));

	fk_transmit_all(f.xsk, 1000);
	xdp_complete_tx(f.xsk);
	assert_int_equal(f.xsk->outstanding_tx, 0);
	assert_int_equal(lg.warnings, 0);
	/* The first completion records the Tx latency of the cycle. */
	assert_int_equal(st.sent_latency, 1);
	assert_int_equal(st.sent_latency_cycle[0], 0);
	assert_int_equal(rtt_backlog[0].hw_ts, 1000);
#ifdef RX_TIMESTAMP
	/* ProcFirst for the first frame, ProcBatch for the last one. */
	assert_int_equal(st.proc_first, 1);
	assert_int_equal(st.proc_batch, 1);
	assert_int_equal(st.proc_batch_cycle[0], 0);
	assert_int_equal(st.proc_batch_ts[0], 1001);
#else
	assert_int_equal(st.proc_first, 0);
	assert_int_equal(st.proc_batch, 0);
#endif
	tx_close(&f);
}

/* One frame per cycle: only ProcFirst (the one frame is the first and the last). */
static void test_tx_timestamp_one_frame(void **state)
{
	struct tx_fixture f;

	(void)state;

	tx_open(&f, true, false, 1);
	rtt_setup(&f, 1, 100);
	log_stat_user_selected = LOG_TX_TIMESTAMPS;
	xdp_gen_and_send_frames(f.xsk, &f.gen);
	fk_transmit_all(f.xsk, 1000);
	xdp_complete_tx(f.xsk);
	assert_int_equal(st.sent_latency, 1);
	assert_int_equal(st.proc_batch, 0);
#ifdef RX_TIMESTAMP
	assert_int_equal(st.proc_first, 1);
#endif
	tx_close(&f);
}

static void test_tx_timestamp_problems(void **state)
{
	struct tx_fixture f;

	(void)state;

	tx_open(&f, true, false, 2);
	rtt_setup(&f, 2, 100);
	log_stat_user_selected = LOG_TX_TIMESTAMPS;

	/* The hardware did not stamp the frame: warning, nothing accounted (xdp_complete_tx_only()
	 * and xdp_complete_tx() differ in how they look at the metadata). */
	xdp_gen_and_send_frames(f.xsk, &f.gen);
	fk_transmit_all(f.xsk, 0);
	{
		struct xsk_tx_metadata *m;

		/* flag cleared by the kernel: no timestamp delivered */
		for (size_t i = 0; i < 2; i++) {
			struct xdp_desc *d = &((struct xdp_desc *)fk.tx.mem)[i];

			m = (struct xsk_tx_metadata *)((unsigned char *)
							       f.xsk->umem.pool.region.addr +
						       d->addr - sizeof(*m));
			m->flags = 0;
		}
	}
	xdp_complete_tx_only(f.xsk);
	assert_int_equal(lg.warnings, 1);
	assert_int_equal(st.sent_latency, 0);
	assert_int_equal(f.xsk->outstanding_tx, 0);

	/* A stamped completion of a cycle without a valid software timestamp is skipped. */
	f.gen.sequence_counter_begin = 2;
	xdp_gen_and_send_frames(f.xsk, &f.gen);
	fk_transmit_all(f.xsk, 1000);
	lg.debugs = 0;
	xdp_complete_tx_only(f.xsk);
	assert_true(lg.debugs > 0);
	assert_int_equal(st.sent_latency, 0);
	assert_int_equal(st.proc_first, 0);
	assert_int_equal(lg.warnings, 1);
	tx_close(&f);
}

/* A hardware timestamp older than the software one is not used for the processing latency. */
static void test_tx_timestamp_before_software_time(void **state)
{
	struct tx_fixture f;

	(void)state;

	tx_open(&f, true, false, 2);
	rtt_setup(&f, 2, 5000);
	log_stat_user_selected = LOG_TX_TIMESTAMPS;
	xdp_gen_and_send_frames(f.xsk, &f.gen);
	fk_transmit_all(f.xsk, 1000);
	xdp_complete_tx(f.xsk);
	assert_int_equal(st.proc_first, 0);
	assert_int_equal(st.proc_batch, 0);
	tx_close(&f);
}

/* An unstamped completion in xdp_complete_tx() is ignored (flag not set), the counters balance. */
static void test_tx_timestamp_mixed_completions(void **state)
{
	struct tx_fixture f;

	(void)state;

	tx_open(&f, true, false, 3);
	rtt_setup(&f, 3, 100);
	log_stat_user_selected = LOG_TX_TIMESTAMPS;
	xdp_gen_and_send_frames(f.xsk, &f.gen);
	fk_transmit_all(f.xsk, 1000);
	xdp_complete_tx(f.xsk);
	/* Three frames: the middle one is not stamped, so two timestamps are processed. */
	assert_int_equal(st.sent_latency, 1);
	assert_int_equal(f.xsk->outstanding_tx, 0);
	tx_close(&f);
}
#endif /* TX_TIMESTAMP */

#ifdef HAVE_XDP_TX_TIME
static void test_tx_launch_time_two_frames(void **state)
{
	struct tx_fixture f;
	struct xsk_tx_metadata *meta;

	(void)state;

	tx_open(&f, false, true, 2);
	f.tx_time.sequence_counter_begin = 10;
	f.gen.sequence_counter_begin = 10;
	xdp_gen_and_send_frames(f.xsk, &f.gen);
	for (size_t i = 0; i < 2; i++) {
		struct xdp_desc *d = &((struct xdp_desc *)fk.tx.mem)[i];

		assert_true(d->options & XDP_TX_METADATA);
		meta = (struct xsk_tx_metadata *)((unsigned char *)f.xsk->umem.pool.region.addr +
						  d->addr - sizeof(*meta));
		assert_true(meta->flags & XDP_TXMD_FLAGS_LAUNCH_TIME);
		assert_int_equal(meta->request.launch_time, 1000000 + 10 + i);
	}
	tx_close(&f);
}
#endif

/* ------------------------------------------------------------------------- */
/* Rx path                                                                   */
/* ------------------------------------------------------------------------- */

static struct {
	int calls;
	unsigned char *packet[16];
	size_t len[16];
} rxcb;

static int rx_callback(void __unused *data, unsigned char *frame, size_t len)
{
	if (rxcb.calls < 16) {
		rxcb.packet[rxcb.calls] = frame;
		rxcb.len[rxcb.calls] = len;
	}
	rxcb.calls++;

	return 0;
}

/* The kernel receives a frame in Rx chunk idx, in the format of the UMEM mode. */
static void fk_receive(struct xdp_socket *xsk, size_t chunk, size_t len)
{
	const size_t offset = XDP_PACKET_HEADROOM + xsk->umem.pool.cfg.buffer_headroom;
	const uint64_t base = mem_pool_chunk_offset(&xsk->umem.pool, chunk);
	struct xdp_desc *d = &((struct xdp_desc *)fk.rx.mem)[fk.rx.producer & xsk->rx.mask];

	if (xsk->unaligned_mode)
		d->addr = base | ((uint64_t)offset << XSK_UNALIGNED_BUF_OFFSET_SHIFT);
	else
		d->addr = base + offset;
	d->len = len;
	fk.rx.producer++;
}

struct rx_fixture {
	struct xdp_config cfg;
	struct xdp_socket *xsk;
};

static void rx_open(struct rx_fixture *f, bool unaligned, size_t headroom, bool mirror)
{
	memset(&rxcb, 0, sizeof(rxcb));
	f->cfg = make_config();
	f->cfg.unaligned_mode = unaligned;
	f->cfg.mem_cfg.buffer_headroom = headroom;
	if (unaligned)
		f->cfg.mem_cfg.chunk_alignment = mem_get_base_page_size();
	f->cfg.busy_poll_mode = true;
	f->xsk = xdp_open_socket(&f->cfg);
	assert_non_null(f->xsk);
	(void)mirror;
}

static void rx_close(struct rx_fixture *f)
{
	xdp_close_socket(f->xsk, f->cfg.interface, f->cfg.skb_mode);
}

/*
 * The frame pointer given to the receive function is the start of the frame: behind the XDP
 * headroom and the buffer headroom of its chunk, in both UMEM modes and with and without headroom.
 */
static void test_rx_frame_pointer_and_recycling(void **state)
{
	static const struct {
		bool unaligned;
		size_t headroom;
	} cases[] = {{false, 0}, {false, 64}, {true, 0}, {true, 64}, {true, 100}};
	size_t c;

	(void)state;

	for (c = 0; c < sizeof(cases) / sizeof(cases[0]); c++) {
		struct rx_fixture f;
		unsigned int received;

		setup(NULL);
		rx_open(&f, cases[c].unaligned, cases[c].headroom, false);
		print_message("[ case ] unaligned %d headroom %zu\n", cases[c].unaligned,
			      cases[c].headroom);

		/* No fill ring slot is free after the set up (it is full): the kernel consumed it.
		 */
		fk.fq.consumer = fk.fq.producer;
		fk_receive(f.xsk, 3, 100);
		fk_receive(f.xsk, 5, 100);
		received = xdp_receive_frames(f.xsk, FRAME_LENGTH, false, rx_callback, NULL, NULL);
		assert_int_equal(received, 2);
		assert_int_equal(rxcb.calls, 2);
		assert_ptr_equal(rxcb.packet[0],
				 (unsigned char *)f.xsk->umem.pool.region.addr +
					 mem_pool_chunk_offset(&f.xsk->umem.pool, 3) +
					 XDP_PACKET_HEADROOM + cases[c].headroom);
		assert_ptr_equal(rxcb.packet[1],
				 (unsigned char *)f.xsk->umem.pool.region.addr +
					 mem_pool_chunk_offset(&f.xsk->umem.pool, 5) +
					 XDP_PACKET_HEADROOM + cases[c].headroom);
		assert_int_equal(rxcb.len[0], 100);
		/* The chunks go back to the fill ring (the kernel takes the address as base, in
		 * unaligned mode without the offset, in aligned mode masked by itself). */
		assert_int_equal(fk.fq.producer - fk.fq.consumer, 2);
		assert_int_equal(fk.rx.consumer, 2);
		for (size_t i = 0; i < 2; i++) {
			uint64_t addr =
				((uint64_t *)fk.fq.mem)[(fk.fq.consumer + i) & f.xsk->umem.fq.mask];
			uint64_t chunk = i ? 5 : 3;

			assert_int_equal(mem_pool_chunk_base(&f.xsk->umem.pool, addr),
					 mem_pool_chunk_offset(&f.xsk->umem.pool, chunk));
			assert_true(addr < mem_pool_chunk_offset(&f.xsk->umem.pool, chunk) +
						   f.xsk->umem.pool.chunk_stride);
		}
		rx_close(&f);
		assert_nothing_leaked();
	}
}

static void test_rx_nothing_received(void **state)
{
	struct rx_fixture f;

	(void)state;

	rx_open(&f, false, 0, false);
	f.xsk->busy_poll_mode = false;
	assert_int_equal(xdp_receive_frames(f.xsk, FRAME_LENGTH, false, rx_callback, NULL, NULL),
			 0);
	assert_int_equal(fk.recvfrom_calls, 0);

	/* The fill ring asks for a wake up: a failing recvfrom() is reported. */
	fk.fq.flags = XDP_RING_NEED_WAKEUP;
	assert_int_equal(xdp_receive_frames(f.xsk, FRAME_LENGTH, false, rx_callback, NULL, NULL),
			 0);
	assert_int_equal(fk.recvfrom_calls, 1);
	assert_int_equal(lg.errors, 0);
	fk.recvfrom_errno = EIO;
	assert_int_equal(xdp_receive_frames(f.xsk, FRAME_LENGTH, false, rx_callback, NULL, NULL),
			 0);
	assert_int_equal(lg.errors, 1);
	fk.recvfrom_errno = 0;

	/* In busy poll mode every call polls first, and reports a failure. */
	f.xsk->busy_poll_mode = true;
	fk.fq.flags = 0;
	fk.recvfrom_calls = 0;
	assert_int_equal(xdp_receive_frames(f.xsk, FRAME_LENGTH, false, rx_callback, NULL, NULL),
			 0);
	assert_int_equal(fk.recvfrom_calls, 1);
	fk.recvfrom_errno = EIO;
	lg.errors = 0;
	assert_int_equal(xdp_receive_frames(f.xsk, FRAME_LENGTH, false, rx_callback, NULL, NULL),
			 0);
	assert_int_equal(lg.errors, 1);
	rx_close(&f);
}

static void test_rx_fill_ring_full(void **state)
{
	struct rx_fixture f;

	(void)state;

	/* Not mirrored: the fill ring is full (nobody consumed the initial fill), so the frames
	 * cannot be recycled; they stay on the Rx ring and the callback is not called. */
	rx_open(&f, false, 0, false);
	f.xsk->busy_poll_mode = false;
	fk_receive(f.xsk, 0, 100);
	assert_int_equal(xdp_receive_frames(f.xsk, FRAME_LENGTH, false, rx_callback, NULL, NULL),
			 0);
	assert_int_equal(rxcb.calls, 0);
	assert_int_equal(lg.errors, 2);
	assert_int_equal(fk.rx.consumer, 0);

	/* With a wake up request and a failing recvfrom() there is one more error each. */
	fk.fq.flags = XDP_RING_NEED_WAKEUP;
	fk.recvfrom_errno = EIO;
	lg.errors = 0;
	assert_int_equal(xdp_receive_frames(f.xsk, FRAME_LENGTH, false, rx_callback, NULL, NULL),
			 0);
	assert_int_equal(lg.errors, 3);
	fk.recvfrom_errno = 0;

	/* In busy poll mode the kernel is polled without a wake up request. */
	f.xsk->busy_poll_mode = true;
	fk.fq.flags = 0;
	fk.recvfrom_calls = 0;
	assert_int_equal(xdp_receive_frames(f.xsk, FRAME_LENGTH, false, rx_callback, NULL, NULL),
			 0);
	assert_true(fk.recvfrom_calls >= 1);
	f.xsk->busy_poll_mode = false;

	/* The kernel takes the fill ring entries: the same frame is received. */
	fk.fq.consumer = fk.fq.producer;
	assert_int_equal(xdp_receive_frames(f.xsk, FRAME_LENGTH, false, rx_callback, NULL, NULL),
			 1);
	assert_int_equal(rxcb.calls, 1);
	rx_close(&f);
}

static void test_rx_mirror(void **state)
{
	static const struct {
		bool unaligned;
		size_t headroom;
	} cases[] = {{false, 0}, {false, 64}, {true, 0}, {true, 100}};
	size_t c;

	(void)state;

	for (c = 0; c < sizeof(cases) / sizeof(cases[0]); c++) {
		struct rx_fixture f;
		struct xdp_desc *d;

		setup(NULL);
		rx_open(&f, cases[c].unaligned, cases[c].headroom, true);
		print_message("[ case ] unaligned %d headroom %zu\n", cases[c].unaligned,
			      cases[c].headroom);
		f.xsk->busy_poll_mode = false;
		fk_receive(f.xsk, 2, 100);
		fk_receive(f.xsk, 4, 100);

		assert_int_equal(
			xdp_receive_frames(f.xsk, FRAME_LENGTH, true, rx_callback, NULL, NULL), 2);
		assert_int_equal(rxcb.calls, 2);
		/* The frames are transmitted from where they were received (frame start, headroom
		 * applied), with the configured frame length; the chunks do not go to the fill
		 * ring. */
		assert_int_equal(fk.tx.producer, 0);
		assert_int_equal(f.xsk->tx.cached_prod, 2);
		d = &((struct xdp_desc *)fk.tx.mem)[0];
		assert_int_equal(d->addr, mem_pool_chunk_offset(&f.xsk->umem.pool, 2) +
						  XDP_PACKET_HEADROOM + cases[c].headroom);
		assert_int_equal(d->len, FRAME_LENGTH);
		d = &((struct xdp_desc *)fk.tx.mem)[1];
		assert_int_equal(d->addr, mem_pool_chunk_offset(&f.xsk->umem.pool, 4) +
						  XDP_PACKET_HEADROOM + cases[c].headroom);
		assert_int_equal(fk.fq.producer, NUM_DESCS);
		rx_close(&f);
		assert_nothing_leaked();
	}
}

static void test_rx_mirror_tx_ring_full(void **state)
{
	struct rx_fixture f;
	uint32_t idx;

	(void)state;

	rx_open(&f, false, 0, true);
	f.xsk->busy_poll_mode = false;
	fk_receive(f.xsk, 0, 100);

	/* Tx ring full: the frame stays on the Rx ring, two errors for the two attempts. */
	assert_int_equal(xsk_ring_prod__reserve(&f.xsk->tx, NUM_DESCS, &idx), NUM_DESCS);
	assert_int_equal(xdp_receive_frames(f.xsk, FRAME_LENGTH, true, rx_callback, NULL, NULL), 0);
	assert_int_equal(lg.errors, 2);
	assert_int_equal(rxcb.calls, 0);
	assert_int_equal(fk.rx.consumer, 0);

	/* A wake up of the Tx ring with a failing recvfrom() reports one more error. */
	fk.tx.flags = XDP_RING_NEED_WAKEUP;
	fk.recvfrom_errno = EIO;
	lg.errors = 0;
	assert_int_equal(xdp_receive_frames(f.xsk, FRAME_LENGTH, true, rx_callback, NULL, NULL), 0);
	assert_int_equal(lg.errors, 3);
	assert_int_equal(fk.recvfrom_calls, 1);

	/* In busy poll mode the kernel is polled without a wake up request. */
	f.xsk->busy_poll_mode = true;
	fk.tx.flags = 0;
	fk.recvfrom_errno = 0;
	fk.recvfrom_calls = 0;
	assert_int_equal(xdp_receive_frames(f.xsk, FRAME_LENGTH, true, rx_callback, NULL, NULL), 0);
	assert_true(fk.recvfrom_calls >= 1);
	rx_close(&f);
}

#ifdef TX_TIMESTAMP
/* The mirror stamps the first and the last frame of the sender's cycle, by their sequence number.
 */
static void test_rx_mirror_timestamps_first_and_last(void **state)
{
	struct rx_fixture f;
	size_t i;

	(void)state;

	memset(&rxcb, 0, sizeof(rxcb));
	f.cfg = make_config();
	f.cfg.tx_hwtstamp_mode = true;
	f.cfg.mem_cfg.tx_metadata_len = sizeof(struct xsk_tx_metadata);
	f.cfg.busy_poll_mode = false;
	f.xsk = xdp_open_socket(&f.cfg);
	assert_non_null(f.xsk);
	f.xsk->tx_hwts.frames_per_cycle = 3;
	f.xsk->tx_hwts.meta_data_offset = META_OFFSET;

	/* Three frames per cycle, seen starting in the middle of a cycle: sequence 1 2 3 4. */
	for (i = 1; i <= 4; i++) {
		unsigned char *frame = (unsigned char *)f.xsk->umem.pool.region.addr +
				       mem_pool_chunk_offset(&f.xsk->umem.pool, i) +
				       XDP_PACKET_HEADROOM + f.cfg.mem_cfg.buffer_headroom;

		set_sequence_counter(frame, META_OFFSET, i, 3);
		fk_receive(f.xsk, i, 100);
	}
	assert_int_equal(xdp_receive_frames(f.xsk, FRAME_LENGTH, true, rx_callback, NULL, NULL), 4);

	for (i = 0; i < 4; i++) {
		struct xdp_desc *d = &((struct xdp_desc *)fk.tx.mem)[i];
		struct xsk_tx_metadata *meta;
		bool expect = (i + 1) % 3 == 0 || (i + 1) % 3 == 2;

		assert_true(d->options & XDP_TX_METADATA);
		meta = (struct xsk_tx_metadata *)((unsigned char *)f.xsk->umem.pool.region.addr +
						  d->addr - sizeof(*meta));
		/* seq % 3 == 0 is the first frame of a cycle, == 2 the last one. */
		assert_int_equal(!!(meta->flags & XDP_TXMD_FLAGS_TIMESTAMP), expect);
	}
	rx_close(&f);
}
#endif

static void test_get_timestamp_metadata(void **state)
{
	unsigned char area[128] = {0};
	unsigned char *frame = area + 64;
	struct xdp_meta *meta = (struct xdp_meta *)(frame - sizeof(*meta));
	uint64_t hw = 1, sw = 2;

	(void)state;

	/* Written by the XDP program directly in front of the frame, valid flag decides. */
	meta->hint_valid = XDP_META_FIELD_TS;
	meta->rx_hw_timestamp = 111;
	meta->rx_sw_timestamp = 222;
	xdp_get_timestamp_metadata(frame, &hw, &sw);
	assert_int_equal(hw, 111);
	assert_int_equal(sw, 222);

	meta->hint_valid = 0;
	xdp_get_timestamp_metadata(frame, &hw, &sw);
	assert_int_equal(hw, 0);
	assert_int_equal(sw, 0);
}

static void test_buffer_data_size(void **state)
{
	const size_t page_size = mem_get_base_page_size();
	struct mem_pool_config cfg = {
		.num_rx_chunks = 1,
		.num_tx_chunks = 1,
		.chunk_size = 2048,
		.chunk_alignment = page_size,
		.buffer_headroom = 0,
	};
	struct xdp_socket xsk = {0};

	(void)state;

	/* The size is what is left of the buffer behind the headrooms: not the default chunk size,
	 * the same for the Rx and the Tx buffers.
	 */
	assert_int_equal(mem_pool_create(&xsk.umem.pool, &cfg), 0);
	assert_int_equal(xdp_buffer_data_size(&xsk), 2048 - XDP_PACKET_HEADROOM);
	mem_pool_destroy(&xsk.umem.pool);

	cfg.buffer_headroom = 1024;
	assert_int_equal(mem_pool_create(&xsk.umem.pool, &cfg), 0);
	assert_int_equal(xdp_buffer_data_size(&xsk), 2048 - XDP_PACKET_HEADROOM - 1024);
	mem_pool_destroy(&xsk.umem.pool);

	cfg.chunk_size = 4096;
	cfg.chunk_alignment = page_size;
	cfg.buffer_headroom = 64;
	assert_int_equal(mem_pool_create(&xsk.umem.pool, &cfg), 0);
	assert_int_equal(xdp_buffer_data_size(&xsk), 4096 - XDP_PACKET_HEADROOM - 64);
	mem_pool_destroy(&xsk.umem.pool);
}

#define T(fn) cmocka_unit_test_setup(fn, setup)

int main(void)
{
	const struct CMUnitTest tests[] = {
		T(test_open_close_socket),
		T(test_open_skb_copy_flags),
		T(test_open_shared_program),
		T(test_open_invalid_arguments),
		T(test_open_failures_unwind),
		T(test_open_umem_hint),
		T(test_open_bind_hint),
		T(test_open_busy_poll_ok),
#if defined(HAVE_XDP_TX_TIME) || defined(TX_TIMESTAMP)
		T(test_open_tx_metadata_flags),
#endif
		T(test_tx_two_frames_layout),
		T(test_tx_chunk_wrap),
		T(test_tx_nothing_to_send),
		T(test_tx_ring_full),
		T(test_tx_prepare_failure_and_debug_monitor),
		T(test_kick_errors),
		T(test_kick_only_when_needed),
		T(test_complete_tx_fill_ring_full),
		T(test_complete_tx_wakes_fill_ring),
#if defined(TX_TIMESTAMP)
		T(test_tx_timestamp_two_frames),
		T(test_tx_timestamp_one_frame),
		T(test_tx_timestamp_problems),
		T(test_tx_timestamp_before_software_time),
		T(test_tx_timestamp_mixed_completions),
#endif
#ifdef HAVE_XDP_TX_TIME
		T(test_tx_launch_time_two_frames),
#endif
		T(test_rx_frame_pointer_and_recycling),
		T(test_rx_nothing_received),
		T(test_rx_fill_ring_full),
		T(test_rx_mirror),
		T(test_rx_mirror_tx_ring_full),
#ifdef TX_TIMESTAMP
		T(test_rx_mirror_timestamps_first_and_last),
#endif
		T(test_get_timestamp_metadata),
		T(test_buffer_data_size),
	};

	return cmocka_run_group_tests(tests, NULL, NULL);
}
