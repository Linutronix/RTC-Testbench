// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (C) 2026 Intel Corporation
 * Author Hector Blanco Alcaine <hector.blanco.alcaine@intel.com>
 */

#include <errno.h>
#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <unistd.h>

#include <linux/bpf.h>
#include <linux/types.h>

#include <cmocka.h>

#include "mem.h"
#include "page_size_wrap.h"
#include "xdp_metadata.h"

static void test_pow2_helpers(void **state)
{
	(void)state;

	assert_false(mem_is_power_of_two(0));
	assert_true(mem_is_power_of_two(64));
	assert_false(mem_is_power_of_two(3072));

	assert_int_equal(mem_prev_power_of_two(1000), 512);
	assert_int_equal(mem_next_power_of_two(84), 128);
	assert_int_equal(mem_next_power_of_two(512), 512);
}

static void test_region_aligned_alloc(void **state)
{
	const size_t page_size = mem_get_page_size();
	struct mem_region region;

	(void)state;

	/* Default alignment uses page_size and rounds size up to a page multiple. */
	assert_int_equal(mem_region_alloc(&region, 100, 0), 0);
	assert_non_null(region.addr);
	assert_int_equal((uintptr_t)region.addr % page_size, 0);
	assert_int_equal(region.alignment, page_size);
	assert_int_equal(region.size, page_size);
	mem_region_free(&region);
	assert_null(region.addr);

	/* Alignment > page_size rounds allocation size up to alignment. */
	assert_int_equal(mem_region_alloc(&region, 100, page_size * 2), 0);
	assert_non_null(region.addr);
	assert_int_equal((uintptr_t)region.addr % (page_size * 2), 0);
	assert_int_equal(region.alignment, page_size * 2);
	assert_int_equal(region.size, page_size * 2);
	mem_region_free(&region);

	/* Zero size, non-power-of-2 alignment, and sub-page alignment are rejected. */
	assert_int_equal(mem_region_alloc(&region, 0, page_size), -EINVAL);
	assert_int_equal(mem_region_alloc(&region, page_size, page_size + 64), -EINVAL);
	assert_int_equal(mem_region_alloc(&region, 128, 64), -EINVAL);
}

static void test_pool_unaligned_chunks_no_page_crossing(void **state)
{
	const size_t page_size = mem_get_page_size();
	struct mem_pool_config cfg = {
		.num_rx_chunks = 4,
		.num_tx_chunks = 4,
		.chunk_size = 2048,
		.chunk_alignment = page_size,
		.buffer_headroom = 0,
		.tx_metadata_len = 16,
	};
	struct mem_pool pool;

	(void)state;

	assert_int_equal(mem_pool_create(&pool, &cfg), 0);
	assert_int_equal(pool.chunk_stride, page_size);
	assert_int_equal(pool.tx_data_offset, MEM_ALIGN_UP(16, MEM_CACHE_LINE_SIZE));

	for (size_t i = 0; i < pool.total_chunks; i++) {
		uint64_t off = mem_pool_chunk_offset(&pool, i);

		assert_int_equal(off % page_size, 0);
		assert_int_equal((off + pool.tx_data_offset) % MEM_CACHE_LINE_SIZE, 0);
		assert_int_equal(off / page_size, (off + cfg.chunk_size - 1) / page_size);
		assert_int_equal(mem_pool_chunk_base(&pool, off + 256), off);
	}

	mem_pool_destroy(&pool);
}

static void test_pool_rejects_invalid_params(void **state)
{
	const size_t page_size = mem_get_page_size();
	struct mem_pool_config bad_pow2 = {.num_rx_chunks = 4, .chunk_size = 3072};
	struct mem_pool_config bad_page = {.num_rx_chunks = 4, .chunk_size = page_size * 2};
	struct mem_pool_config bad_chunk_align = {
		.num_rx_chunks = 4,
		.chunk_size = page_size,
		.chunk_alignment = 2048,
	};
	struct mem_pool_config bad_small_chunk = {
		.num_rx_chunks = 4,
		.chunk_size = 32,
	};
	struct mem_pool_config bad_headroom_wrap = {
		.num_rx_chunks = 4,
		.chunk_size = 2048,
		.buffer_headroom = SIZE_MAX,
		.tx_metadata_len = 16,
	};
	struct mem_pool_config bad_count_wrap = {
		.num_rx_chunks = SIZE_MAX,
		.num_tx_chunks = 1,
		.chunk_size = 2048,
	};
	struct mem_pool_config bad_stride_wrap = {
		.num_rx_chunks = 4,
		.chunk_size = 2048,
		.chunk_alignment = (SIZE_MAX / 2) + 1,
	};
	struct mem_pool pool;

	(void)state;

	assert_int_equal(mem_pool_create(&pool, &bad_pow2), -EINVAL);
	assert_int_equal(mem_pool_create(&pool, &bad_page), -EINVAL);
	assert_int_equal(mem_pool_create(&pool, &bad_chunk_align), -EINVAL);
	assert_int_equal(mem_pool_create(&pool, &bad_small_chunk), -EINVAL);
	assert_int_equal(mem_pool_create(&pool, &bad_headroom_wrap), -EINVAL);
	assert_int_equal(mem_pool_create(&pool, &bad_count_wrap), -EOVERFLOW);
	assert_int_equal(mem_pool_create(&pool, &bad_stride_wrap), -EOVERFLOW);
}

static void test_pow2_edges(void **state)
{
	(void)state;

	assert_true(mem_is_power_of_two(1));
	assert_true(mem_is_power_of_two((size_t)1 << (sizeof(size_t) * 8 - 1)));
	assert_false(mem_is_power_of_two(SIZE_MAX));

	assert_int_equal(mem_prev_power_of_two(0), 0);
	assert_int_equal(mem_prev_power_of_two(1), 1);
	assert_int_equal(mem_prev_power_of_two(3), 2);
	assert_int_equal(mem_prev_power_of_two(4), 4);
	assert_int_equal(mem_prev_power_of_two(SIZE_MAX), (size_t)1 << (sizeof(size_t) * 8 - 1));

	assert_int_equal(mem_next_power_of_two(0), 1);
	assert_int_equal(mem_next_power_of_two(1), 1);
	assert_int_equal(mem_next_power_of_two(3), 4);
	assert_int_equal(mem_next_power_of_two((size_t)1 << (sizeof(size_t) * 8 - 1)),
			 (size_t)1 << (sizeof(size_t) * 8 - 1));
	assert_int_equal(mem_next_power_of_two(((size_t)1 << (sizeof(size_t) * 8 - 1)) + 1), 0);
	assert_int_equal(mem_next_power_of_two(SIZE_MAX), 0);
}

static void test_region_edges(void **state)
{
	const size_t page_size = mem_get_page_size();
	struct mem_region region = {0};

	(void)state;

	assert_int_equal(mem_region_alloc(NULL, page_size, 0), -EINVAL);
	assert_int_equal(mem_region_alloc(&region, SIZE_MAX, 0), -EOVERFLOW);
	assert_int_equal(mem_region_alloc(&region, SIZE_MAX - (page_size - 1) + 1, 0), -EOVERFLOW);
	/* Largest size that does not overflow: aligned_alloc() itself must fail. */
	assert_int_equal(mem_region_alloc(&region, SIZE_MAX - (page_size - 1), 0), -ENOMEM);
	assert_null(region.addr);
	/* alignment == page_size accepted, page_size / 2 rejected */
	assert_int_equal(mem_region_alloc(&region, 1, page_size), 0);
	mem_region_free(&region);
	assert_int_equal(mem_region_alloc(&region, 1, page_size / 2), -EINVAL);

	/* free of NULL / zeroed / already freed region is a no-op */
	mem_region_free(NULL);
	mem_region_free(&region);
	mem_pool_destroy(NULL);
}

static void test_pool_invalid_args_and_boundaries(void **state)
{
	const size_t page_size = mem_get_page_size();
	struct mem_pool_config cfg = {.num_rx_chunks = 1, .chunk_size = 2048};
	struct mem_pool pool;

	(void)state;

	assert_int_equal(mem_pool_create(NULL, &cfg), -EINVAL);
	assert_int_equal(mem_pool_create(&pool, NULL), -EINVAL);

	cfg.chunk_size = 0;
	assert_int_equal(mem_pool_create(&pool, &cfg), -EINVAL);
	cfg = (struct mem_pool_config){.chunk_size = 2048};
	assert_int_equal(mem_pool_create(&pool, &cfg), -EINVAL); /* no chunks at all */

	/* Rx-only and Tx-only pools are accepted */
	cfg = (struct mem_pool_config){.num_rx_chunks = 3, .chunk_size = 2048};
	assert_int_equal(mem_pool_create(&pool, &cfg), 0);
	assert_int_equal(pool.total_chunks, 3);
	mem_pool_destroy(&pool);
	cfg = (struct mem_pool_config){.num_tx_chunks = 3, .chunk_size = 2048};
	assert_int_equal(mem_pool_create(&pool, &cfg), 0);
	assert_int_equal(pool.total_chunks, 3);
	mem_pool_destroy(&pool);

	/* chunk size boundaries: 64 accepted, 32 rejected (already), page accepted */
	cfg = (struct mem_pool_config){.num_rx_chunks = 1, .chunk_size = MEM_CACHE_LINE_SIZE};
	assert_int_equal(mem_pool_create(&pool, &cfg), 0);
	mem_pool_destroy(&pool);
	cfg.chunk_size = page_size;
	assert_int_equal(mem_pool_create(&pool, &cfg), 0);
	mem_pool_destroy(&pool);

	/* alignment: == chunk size accepted (stride = chunk), non power of 2 / < chunk rejected */
	cfg = (struct mem_pool_config){
		.num_rx_chunks = 2, .chunk_size = 2048, .chunk_alignment = 2048};
	assert_int_equal(mem_pool_create(&pool, &cfg), 0);
	assert_int_equal(pool.chunk_stride, 2048);
	mem_pool_destroy(&pool);
	cfg.chunk_alignment = 3072;
	assert_int_equal(mem_pool_create(&pool, &cfg), -EINVAL);
	cfg.chunk_alignment = 1024;
	assert_int_equal(mem_pool_create(&pool, &cfg), -EINVAL);

	/* headroom + tx metadata: no byte left for frame data is rejected, as is one beyond */
	cfg = (struct mem_pool_config){.num_rx_chunks = 1,
				       .chunk_size = 2048,
				       .buffer_headroom = 2048 - 16,
				       .tx_metadata_len = 16};
	assert_int_equal(mem_pool_create(&pool, &cfg), -EINVAL);
	cfg.tx_metadata_len = 17;
	assert_int_equal(mem_pool_create(&pool, &cfg), -EINVAL);
	cfg.tx_metadata_len = 0;
	cfg.buffer_headroom = 2048;
	assert_int_equal(mem_pool_create(&pool, &cfg), -EINVAL);
	/* the last cache line of the chunk is still usable for frame data */
	cfg.buffer_headroom = 2048 - 64;
	assert_int_equal(mem_pool_create(&pool, &cfg), 0);
	assert_int_equal(pool.tx_data_offset, 2048 - 64);
	mem_pool_destroy(&pool);
	cfg = (struct mem_pool_config){.num_rx_chunks = 1,
				       .chunk_size = 2048,
				       .buffer_headroom = 100,
				       .tx_metadata_len = 32};
	assert_int_equal(mem_pool_create(&pool, &cfg), 0);
	assert_int_equal(pool.tx_data_offset, 192);
	mem_pool_destroy(&pool);
}

static void test_pool_overflow_and_alloc_failure(void **state)
{
	struct mem_pool_config cfg;
	struct mem_pool pool;

	(void)state;

#if SIZE_MAX == UINT64_MAX
	/* stride 64, page aligned region: product fits SIZE_MAX but its page round up does not */
	cfg = (struct mem_pool_config){
		.num_rx_chunks = SIZE_MAX / 64, .chunk_size = 64, .chunk_alignment = 64};
	assert_int_equal(mem_pool_create(&pool, &cfg), -EOVERFLOW);
	/* does not wrap, huge (4 PiB) -> aligned_alloc() fails */
	cfg = (struct mem_pool_config){.num_rx_chunks = (size_t)1 << 40,
				       .chunk_size = mem_get_page_size()};
	assert_int_equal(mem_pool_create(&pool, &cfg), -ENOMEM);
#endif
}

static void test_page_size_and_alloc_failures(void **state)
{
	struct mem_pool_config cfg = {.num_rx_chunks = 2, .chunk_size = 2048};
	struct mem_region region;
	struct mem_pool pool;

	(void)state;

	/* sysconf() fails: fall back to the default page size. */
	test_set_page_size(-1);
	assert_int_equal(mem_get_page_size(), MEM_DEFAULT_PAGE_SIZE);
	test_set_page_size(0);

	/* aligned_alloc() fails without setting errno: -ENOMEM, otherwise the errno. */
	test_set_aligned_alloc_failure(0);
	assert_int_equal(mem_region_alloc(&region, 4096, 0), -ENOMEM);
	assert_int_equal(mem_pool_create(&pool, &cfg), -ENOMEM);
	test_set_aligned_alloc_failure(EINVAL);
	assert_int_equal(mem_region_alloc(&region, 4096, 0), -EINVAL);
	assert_int_equal(mem_pool_create(&pool, &cfg), -EINVAL);
	test_set_aligned_alloc_failure(-1);

	/* A failed allocation leaves nothing behind: the next one works. */
	assert_int_equal(mem_pool_create(&pool, &cfg), 0);
	mem_pool_destroy(&pool);
}

static void test_pool_layout_and_zeroed(void **state)
{
	struct mem_pool_config cfg = {.num_rx_chunks = 2,
				      .num_tx_chunks = 2,
				      .chunk_size = 2048,
				      .chunk_alignment = 2048};
	struct mem_pool pool;
	const unsigned char *p;
	size_t i;

	(void)state;

	assert_int_equal(mem_pool_create(&pool, &cfg), 0);
	assert_int_equal(pool.chunk_stride, 2048);
	assert_int_equal(pool.region.size % mem_get_page_size(), 0);
	assert_true(pool.region.size >= 4 * 2048);
	assert_ptr_equal(mem_pool_chunk_ptr(&pool, 3),
			 (unsigned char *)pool.region.addr + 3 * 2048);
	assert_int_equal(mem_pool_chunk_base(&pool, 3 * 2048 + 2047), 3 * 2048);
	assert_int_equal(mem_pool_chunk_base(&pool, 3 * 2048), 3 * 2048);
	p = pool.region.addr;
	for (i = 0; i < pool.region.size; i++)
		assert_int_equal(p[i], 0);
	mem_pool_destroy(&pool);
	assert_null(pool.region.addr);
}

static void test_pool_tx_metadata_offsets(void **state)
{
	static const struct {
		size_t headroom, metadata, offset;
	} tests[] = {
		/* no headroom, no metadata: frames start at the chunk base (legacy layout) */
		{0, 0, 0},
		/* struct xsk_tx_metadata is 24 bytes: the frame starts on the next cache line */
		{0, 24, 64},
		{40, 24, 64},
		{41, 24, 128},
		{64, 24, 128},
		{100, 24, 128},
		{104, 24, 128},
		{105, 24, 192},
		{0, 16, 64},
		{100, 0, 128},
		{64, 0, 64},
	};
	struct mem_pool_config cfg = {.num_rx_chunks = 1, .num_tx_chunks = 1, .chunk_size = 2048};
	struct mem_pool pool;
	size_t i;

	(void)state;

	for (i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
		cfg.buffer_headroom = tests[i].headroom;
		cfg.tx_metadata_len = tests[i].metadata;

		assert_int_equal(mem_pool_create(&pool, &cfg), 0);
		assert_int_equal(pool.tx_data_offset, tests[i].offset);
		/* The metadata sits right in front of the frame, inside the same chunk. */
		assert_true(pool.tx_data_offset >= tests[i].headroom + tests[i].metadata);
		mem_pool_destroy(&pool);
	}

	/* The same with unaligned-mode style strides (alignment above the chunk size). */
	cfg.chunk_alignment = 4096;
	cfg.buffer_headroom = 64;
	cfg.tx_metadata_len = 24;
	assert_int_equal(mem_pool_create(&pool, &cfg), 0);
	assert_int_equal(pool.chunk_stride, 4096);
	assert_int_equal(pool.tx_data_offset, 128);
	mem_pool_destroy(&pool);
}

static void test_rx_metadata_fits_before_rx_data(void **state)
{
	static const size_t headrooms[] = {0, 64, 100, 512};
	struct mem_pool_config cfg = {
		.num_rx_chunks = 1,
		.num_tx_chunks = 1,
		.chunk_size = 4096,
		.tx_metadata_len = 24,
	};
	struct mem_pool pool;
	size_t i, rx_data, rx_meta;

	(void)state;

	/* The Rx metadata (written by the XDP program with bpf_xdp_adjust_meta()) is 24 bytes. */
	assert_int_equal(sizeof(struct xdp_meta), 24);

	for (i = 0; i < sizeof(headrooms) / sizeof(headrooms[0]); i++) {
		cfg.buffer_headroom = headrooms[i];
		assert_int_equal(mem_pool_create(&pool, &cfg), 0);

		/*
		 * On Rx the kernel places the frame XDP_PACKET_HEADROOM bytes behind the buffer
		 * headroom of the chunk; the XDP program puts its metadata right in front of it.
		 */
		rx_data = XDP_PACKET_HEADROOM + cfg.buffer_headroom;
		rx_meta = rx_data - sizeof(struct xdp_meta);
		assert_true(rx_meta >= cfg.buffer_headroom);

		/*
		 * The mirror sends the received buffer back: its Tx metadata is written at the same
		 * place, over the Rx metadata, and has to stay out of the buffer headroom.
		 */
		assert_true(cfg.tx_metadata_len <= XDP_PACKET_HEADROOM);
		assert_true(rx_data - cfg.tx_metadata_len >= cfg.buffer_headroom);

		/* A Tx buffer of the reference needs the same 24 bytes in front of its frame. */
		assert_true(pool.tx_data_offset - cfg.tx_metadata_len >= cfg.buffer_headroom);

		/* Rx and Tx frames of 128 bytes fit into the chunk. */
		assert_true(rx_data + 128 <= cfg.chunk_size);
		assert_true(pool.tx_data_offset + 128 <= cfg.chunk_size);
		mem_pool_destroy(&pool);
	}
}

static void test_pool_chunk_size_alignment_combinations(void **state)
{
	/* Chunk size and alignment combinations (valid on 4 KiB pages), Rx + Tx chunks. */
	static const struct {
		size_t chunk, alignment, stride;
	} tests[] = {
		{4096, 0, 4096}, {4096, 4096, 4096}, {2048, 2048, 2048}, {2048, 4096, 4096},
		{2048, 0, 4096}, {1024, 1024, 1024}, {64, 64, 64},
	};
	struct mem_pool pool;
	size_t i;

	(void)state;

	for (i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
		const struct mem_pool_config cfg = {.num_rx_chunks = 5,
						    .num_tx_chunks = 3,
						    .chunk_size = tests[i].chunk,
						    .chunk_alignment = tests[i].alignment};
		size_t n;

		assert_int_equal(mem_pool_create(&pool, &cfg), 0);
		assert_int_equal(pool.chunk_stride, tests[i].stride);
		assert_int_equal(pool.total_chunks, 8);
		assert_int_equal((uintptr_t)pool.region.addr % mem_get_page_size(), 0);
		assert_true(pool.region.size >= 8 * tests[i].stride);

		for (n = 0; n < 8; n++) {
			unsigned char *chunk = mem_pool_chunk_ptr(&pool, n);

			assert_int_equal(mem_pool_chunk_offset(&pool, n), n * tests[i].stride);
			assert_ptr_equal(chunk,
					 (unsigned char *)pool.region.addr + n * tests[i].stride);
			/* Any address inside the chunk or its padding maps back to the chunk base.
			 */
			assert_int_equal(mem_pool_chunk_base(&pool, n * tests[i].stride),
					 n * tests[i].stride);
			assert_int_equal(mem_pool_chunk_base(&pool, n * tests[i].stride +
									    tests[i].chunk - 1),
					 n * tests[i].stride);
			assert_int_equal(mem_pool_chunk_base(&pool, (n + 1) * tests[i].stride - 1),
					 n * tests[i].stride);
		}
		mem_pool_destroy(&pool);
	}
}

static void test_pool_simulated_page_sizes(void **state)
{
	static const long page_sizes[] = {4096, 16384, 65536};
	struct mem_pool pool;
	struct mem_region region;
	size_t i;

	(void)state;

	for (i = 0; i < sizeof(page_sizes) / sizeof(page_sizes[0]); i++) {
		const size_t page = page_sizes[i];
		struct mem_pool_config cfg = {.num_rx_chunks = 3, .num_tx_chunks = 2};

		test_set_page_size(page_sizes[i]);
		assert_int_equal(mem_get_page_size(), page);

		/* A chunk of a page is the largest accepted one, two pages are rejected. */
		cfg.chunk_size = page;
		assert_int_equal(mem_pool_create(&pool, &cfg), 0);
		assert_int_equal(pool.chunk_stride, page);
		assert_int_equal(pool.region.alignment, page);
		assert_int_equal(pool.region.size, 5 * page);
		mem_pool_destroy(&pool);
		cfg.chunk_size = page * 2;
		assert_int_equal(mem_pool_create(&pool, &cfg), -EINVAL);

		/* Smaller chunks pack evenly into a page; default alignment is the page size. */
		cfg.chunk_size = 2048;
		assert_int_equal(mem_pool_create(&pool, &cfg), 0);
		assert_int_equal(pool.chunk_stride, page);
		mem_pool_destroy(&pool);
		cfg.chunk_alignment = 2048;
		assert_int_equal(mem_pool_create(&pool, &cfg), 0);
		assert_int_equal(pool.chunk_stride, 2048);
		assert_int_equal(pool.region.size, (5 * 2048 + page - 1) / page * page);
		mem_pool_destroy(&pool);

		/* Alignment above the page size aligns (and rounds up) the whole region. */
		cfg.chunk_size = page;
		cfg.chunk_alignment = page * 2;
		assert_int_equal(mem_pool_create(&pool, &cfg), 0);
		assert_int_equal(pool.chunk_stride, page * 2);
		assert_int_equal(pool.region.alignment, page * 2);
		assert_int_equal((uintptr_t)pool.region.addr % (page * 2), 0);
		assert_int_equal(pool.region.size, 5 * page * 2);
		mem_pool_destroy(&pool);

		/* Regions are aligned to the page size at least. */
		assert_int_equal(mem_region_alloc(&region, 1, page / 2), -EINVAL);
		assert_int_equal(mem_region_alloc(&region, 1, 0), 0);
		assert_int_equal(region.alignment, page);
		assert_int_equal(region.size, page);
		mem_region_free(&region);
	}

	test_set_page_size(0);
	assert_int_equal(mem_get_page_size(), (size_t)sysconf(_SC_PAGE_SIZE));
}

int main(void)
{
	const struct CMUnitTest tests[] = {
		cmocka_unit_test(test_pow2_helpers),
		cmocka_unit_test(test_region_aligned_alloc),
		cmocka_unit_test(test_pool_unaligned_chunks_no_page_crossing),
		cmocka_unit_test(test_pool_rejects_invalid_params),
		cmocka_unit_test(test_pow2_edges),
		cmocka_unit_test(test_region_edges),
		cmocka_unit_test(test_pool_invalid_args_and_boundaries),
		cmocka_unit_test(test_pool_overflow_and_alloc_failure),
		cmocka_unit_test(test_page_size_and_alloc_failures),
		cmocka_unit_test(test_pool_layout_and_zeroed),
		cmocka_unit_test(test_pool_tx_metadata_offsets),
		cmocka_unit_test(test_rx_metadata_fits_before_rx_data),
		cmocka_unit_test(test_pool_chunk_size_alignment_combinations),
		cmocka_unit_test(test_pool_simulated_page_sizes),
	};

	return cmocka_run_group_tests(tests, NULL, NULL);
}
