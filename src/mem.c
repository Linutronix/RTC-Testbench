// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (C) 2026 Intel Corporation
 * Author Hector Blanco Alcaine <hector.blanco.alcaine@intel.com>
 */

#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "mem.h"

bool mem_is_power_of_two(size_t val)
{
	return val > 0 && (val & (val - 1)) == 0;
}

size_t mem_prev_power_of_two(size_t val)
{
	size_t p = 1;

	if (!val)
		return 0;

	while (p <= val / 2)
		p <<= 1;

	return p;
}

size_t mem_next_power_of_two(size_t val)
{
	size_t p = 1;

	if (!val)
		return 1;

	while (p < val) {
		if (p > SIZE_MAX / 2)
			return 0;
		p <<= 1;
	}

	return p;
}

size_t mem_get_page_size(void)
{
	long ps = sysconf(_SC_PAGE_SIZE);

	return ps > 0 ? (size_t)ps : MEM_DEFAULT_PAGE_SIZE;
}

int mem_region_alloc(struct mem_region *region, size_t size, size_t alignment)
{
	size_t page_size, effective_align, alloc_size;
	void *ptr;

	/* Reject a missing output region or an empty request: nothing to allocate. */
	if (!region || !size)
		return -EINVAL;

	/* Alignment, if given, must be a power of 2 and >= a page (regions are page-level). */
	page_size = mem_get_page_size();
	if (alignment && (!mem_is_power_of_two(alignment) || alignment < page_size))
		return -EINVAL;

	effective_align = alignment ? alignment : page_size;
	/* Check that rounding size up to the alignment cannot wrap around size_t. */
	if (size > SIZE_MAX - (effective_align - 1))
		return -EOVERFLOW;

	/* C11 aligned_alloc() requires size to be a multiple of alignment. */
	alloc_size = MEM_ALIGN_UP(size, effective_align);
	errno = 0;
	ptr = aligned_alloc(effective_align, alloc_size);
	/* Report why the allocation failed (errno if set), so the caller can print it. */
	if (!ptr)
		return errno ? -errno : -ENOMEM;

	/* Pre-fault every page before RT execution / mlockall(). */
	memset(ptr, 0, alloc_size);

	memset(region, 0, sizeof(*region));
	region->addr = ptr;
	region->size = alloc_size;
	region->alignment = effective_align;

	return 0;
}

void mem_region_free(struct mem_region *region)
{
	if (!region || !region->addr)
		return;

	free(region->addr);
	memset(region, 0, sizeof(*region));
}

int mem_pool_create(struct mem_pool *pool, const struct mem_pool_config *cfg)
{
	size_t page_size, chunk_align, tx_headroom, total_chunks, chunk_stride;
	size_t tx_data_offset, region_align, region_size;
	struct mem_region region;
	int ret;

	/* Reject missing arguments, a zero chunk size or no chunks at all: nothing to create. */
	if (!pool || !cfg || !cfg->chunk_size || (!cfg->num_rx_chunks && !cfg->num_tx_chunks))
		return -EINVAL;

	/* Chunk size: power of 2 in [cache line, page], so chunks never cross a page boundary. */
	page_size = mem_get_page_size();
	if (!mem_is_power_of_two(cfg->chunk_size) || cfg->chunk_size < MEM_CACHE_LINE_SIZE ||
	    cfg->chunk_size > page_size)
		return -EINVAL;

	chunk_align = cfg->chunk_alignment ? cfg->chunk_alignment : page_size;
	/* Alignment must be a power of 2 not below the chunk size: chunks must not overlap. */
	if (!mem_is_power_of_two(chunk_align) || chunk_align < cfg->chunk_size)
		return -EINVAL;

	/* Check that the total number of chunks cannot overflow size_t. */
	if (cfg->num_rx_chunks > SIZE_MAX - cfg->num_tx_chunks)
		return -EOVERFLOW;
	total_chunks = cfg->num_rx_chunks + cfg->num_tx_chunks;

	/* chunk_size <= chunk_align (a power of 2), so the round up yields chunk_align. */
	chunk_stride = MEM_ALIGN_UP(cfg->chunk_size, chunk_align);

	/* Headroom plus Tx metadata must fit in the chunk: they are carved out of it. */
	if (cfg->buffer_headroom > cfg->chunk_size ||
	    cfg->tx_metadata_len > cfg->chunk_size - cfg->buffer_headroom)
		return -EINVAL;

	/*
	 * Reserve buffer headroom and AF_XDP Tx metadata immediately ahead of the
	 * cache-line-aligned frame data (the kernel expects struct xsk_tx_metadata at tx_desc->addr
	 * - tx_metadata_len).
	 */
	tx_headroom = cfg->buffer_headroom + cfg->tx_metadata_len;
	tx_data_offset = tx_headroom ? MEM_ALIGN_UP(tx_headroom, MEM_CACHE_LINE_SIZE) : 0;
	/* The frame data must start inside the chunk, leaving some data room. */
	if (tx_data_offset >= cfg->chunk_size)
		return -EINVAL;

	/* Check that total_chunks * chunk_stride cannot overflow size_t. */
	if (total_chunks > SIZE_MAX / chunk_stride)
		return -EOVERFLOW;

	region_align = chunk_align > page_size ? chunk_align : page_size;
	/* Check that rounding the region size up to its alignment cannot overflow size_t. */
	if (total_chunks * chunk_stride > SIZE_MAX - (region_align - 1))
		return -EOVERFLOW;
	region_size = MEM_ALIGN_UP(total_chunks * chunk_stride, region_align);

	ret = mem_region_alloc(&region, region_size, region_align);
	/* Propagate the allocation failure and leave the pool untouched. */
	if (ret)
		return ret;

	memset(pool, 0, sizeof(*pool));
	pool->region = region;
	pool->cfg = *cfg;
	pool->total_chunks = total_chunks;
	pool->chunk_stride = chunk_stride;
	pool->tx_data_offset = tx_data_offset;

	return 0;
}

void mem_pool_destroy(struct mem_pool *pool)
{
	if (!pool)
		return;

	mem_region_free(&pool->region);
	memset(pool, 0, sizeof(*pool));
}
