// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (C) 2026 Intel Corporation
 * Author Hector Blanco Alcaine <hector.blanco.alcaine@intel.com>
 */

#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <linux/bpf.h>

#include "mem.h"

bool mem_is_power_of_two(size_t val)
{
	return val > 0 && (val & (val - 1)) == 0;
}

size_t mem_get_base_page_size(void)
{
	/*
	 * No fallback: sysconf(_SC_PAGE_SIZE) can neither fail nor return 0 on Linux. POSIX
	 * requires the variable and glibc returns the page size that the kernel passes at exec
	 * (AT_PAGESZ).
	 */
	return (size_t)sysconf(_SC_PAGE_SIZE);
}

int mem_region_alloc(struct mem_region *region, size_t size, size_t alignment)
{
	size_t page_size, alloc_size;
	void *ptr;
	int ret;

	/* Reject a missing output region or an empty request: nothing to allocate. */
	if (!region || !size)
		return -EINVAL;

	/* Alignment must be a power of 2 and >= a page (regions are page-level), 0 is rejected. */
	page_size = mem_get_base_page_size();
	if (!mem_is_power_of_two(alignment) || alignment < page_size)
		return -EINVAL;

	/* Check that rounding size up to the alignment cannot wrap around size_t. */
	if (size > SIZE_MAX - (alignment - 1))
		return -EOVERFLOW;

	/* The region covers whole alignment units: they are what is pre-faulted below. */
	alloc_size = MEM_ALIGN_UP(size, alignment);
	/* posix_memalign() returns the error number, it does not set errno. */
	ret = posix_memalign(&ptr, alignment, alloc_size);
	if (ret)
		return -ret;

	/* Pre-fault every page before RT execution / mlockall(). */
	memset(ptr, 0, alloc_size);

	memset(region, 0, sizeof(*region));
	region->addr = ptr;
	region->size = alloc_size;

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
	size_t page_size, total_chunks, chunk_stride;
	size_t data_offset, region_align, region_size;
	struct mem_region region;
	int ret;

	/* Reject missing arguments, a zero chunk size or no chunks at all: nothing to create. */
	if (!pool || !cfg || !cfg->chunk_size || (!cfg->num_rx_chunks && !cfg->num_tx_chunks))
		return -EINVAL;

	/* Chunk size: power of 2 up to a page, so chunks never cross a page boundary. */
	page_size = mem_get_base_page_size();
	if (!mem_is_power_of_two(cfg->chunk_size) || cfg->chunk_size > page_size)
		return -EINVAL;

	/*
	 * The alignment is required (0 is rejected) and must be a power of 2 not below the chunk
	 * size: chunks must not overlap.
	 */
	if (!mem_is_power_of_two(cfg->chunk_alignment) || cfg->chunk_alignment < cfg->chunk_size)
		return -EINVAL;

	/* Check that the total number of chunks cannot overflow size_t. */
	if (cfg->num_rx_chunks > SIZE_MAX - cfg->num_tx_chunks)
		return -EOVERFLOW;
	total_chunks = cfg->num_rx_chunks + cfg->num_tx_chunks;

	/* The chunks are chunk_alignment bytes apart: it is not below chunk_size, see above. */
	chunk_stride = cfg->chunk_alignment;

	/*
	 * Every buffer has the layout the kernel gives to Rx buffers, Tx buffers too: the buffer
	 * headroom, then XDP_PACKET_HEADROOM, whose last bytes hold the metadata, then the data.
	 * The data has to start inside the chunk, and the Tx metadata has to fit in front of it,
	 * where the Rx metadata is.
	 */
	if (cfg->chunk_size <= XDP_PACKET_HEADROOM ||
	    cfg->buffer_headroom >= cfg->chunk_size - XDP_PACKET_HEADROOM ||
	    cfg->tx_metadata_len > XDP_PACKET_HEADROOM)
		return -EINVAL;
	data_offset = cfg->buffer_headroom + XDP_PACKET_HEADROOM;

	/* Check that total_chunks * chunk_stride cannot overflow size_t. */
	if (total_chunks > SIZE_MAX / chunk_stride)
		return -EOVERFLOW;

	region_align = cfg->chunk_alignment > page_size ? cfg->chunk_alignment : page_size;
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
	pool->data_offset = data_offset;

	return 0;
}

void mem_pool_destroy(struct mem_pool *pool)
{
	if (!pool)
		return;

	mem_region_free(&pool->region);
	memset(pool, 0, sizeof(*pool));
}
