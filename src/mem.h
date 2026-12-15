/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (C) 2026 Intel Corporation
 * Author Hector Blanco Alcaine <hector.blanco.alcaine@intel.com>
 */

#ifndef _MEM_H_
#define _MEM_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define MEM_CACHE_LINE_SIZE 64
#define MEM_DEFAULT_PAGE_SIZE 4096

#define MEM_ALIGN_UP(x, align) (((x) + ((align) - 1)) & ~((size_t)(align) - 1))

/*
 * Contiguous page-aligned memory backing a pool.
 *
 * Hierarchy:
 *   mem_region (PAGE_SIZE-aligned contiguous allocation)
 *    └── Chunk [0 .. num_rx_chunks + num_tx_chunks - 1]
 *         (power-of-2 size <= PAGE_SIZE; never crosses a page boundary)
 *         └── Buffer (1 per chunk for the time being), laid out according to its use
 *              ├── Rx buffer (a chunk given to the kernel through the Fill ring)
 *              │    ├── Headroom: buffer_headroom (not touched by the kernel), followed by the
 *              │    │     XDP_PACKET_HEADROOM (256) bytes of the kernel; the frame starts at
 *              │    │     chunk base + buffer_headroom + 256 (not rounded)
 *              │    ├── Metadata: struct xdp_meta (Rx timestamps), written by the XDP program
 *              │    │     into the last bytes of the XDP_PACKET_HEADROOM, right before the frame
 *              │    └── Data:     wire frame, up to the end of the chunk
 *              │                  (chunk_size - 256 - buffer_headroom bytes, xdp_rx_data_room())
 *              └── Tx buffer (a chunk filled by the application and queued on the Tx ring)
 *                   ├── Headroom: buffer_headroom, then padding up to the metadata
 *                   ├── Metadata: struct xsk_tx_metadata (launch time / Tx timestamp request,
 *                   │     tx_metadata_len, 0 unless TxTimeEnabled or TxTimeStampEnabled),
 *                   │     immediately before the frame
 *                   └── Data:     wire frame at tx_data_offset
 *                                 = align64(buffer_headroom + tx_metadata_len), up to the end of
 *                                 the chunk
 *
 *   Rx chunk                              Tx chunk
 *   +---------------------------+ 0        +---------------------------+ 0
 *   | Headroom                  |          | Headroom                  |
 *   |   buffer_headroom, then   |          |   buffer_headroom, then   |
 *   |   XDP_PACKET_HEADROOM     |          |   padding to align Data   |
 *   |   (256) up to Metadata    |          +---------------------------+
 *   +---------------------------+          | Metadata                  |
 *   | Metadata                  |          |   xsk_tx_metadata         |
 *   |   xdp_meta                |          |                           |
 *   +---------------------------+          +---------------------------+ tx_data_offset
 *   | Data                      |          | Data                      |
 *   |   frame                   |          |   frame                   |
 *   +---------------------------+ chunk    +---------------------------+ chunk
 *
 * num_rx_chunks and num_tx_chunks dimension the pool: their sum is the number of chunks. They do
 * not reserve chunks for a direction: the pool does not know which chunk is used for Rx or for
 * Tx, that is up to its user through the Fill and Tx rings, and the same chunk can be used for
 * both. For instance a mirror re-transmits a received frame in place, from its Rx buffer: the Tx
 * metadata is then written over the Rx metadata, in front of the frame.
 */
struct mem_region {
	void *addr;
	size_t size;
	size_t alignment;
};

struct mem_pool_config {
	size_t num_rx_chunks;
	size_t num_tx_chunks;
	size_t chunk_size;
	size_t chunk_alignment;
	size_t buffer_headroom;
	size_t tx_metadata_len;
};

struct mem_pool {
	struct mem_region region;
	struct mem_pool_config cfg;
	size_t total_chunks;
	size_t chunk_stride;
	size_t tx_data_offset;
};

bool mem_is_power_of_two(size_t val);
size_t mem_prev_power_of_two(size_t val);
size_t mem_next_power_of_two(size_t val);
size_t mem_get_page_size(void);

int mem_region_alloc(struct mem_region *region, size_t size, size_t alignment);
void mem_region_free(struct mem_region *region);

int mem_pool_create(struct mem_pool *pool, const struct mem_pool_config *cfg);
void mem_pool_destroy(struct mem_pool *pool);

static inline uint64_t mem_pool_chunk_offset(const struct mem_pool *pool, size_t idx)
{
	return (uint64_t)idx * pool->chunk_stride;
}

static inline unsigned char *mem_pool_chunk_ptr(const struct mem_pool *pool, size_t idx)
{
	return (unsigned char *)pool->region.addr + mem_pool_chunk_offset(pool, idx);
}

static inline uint64_t mem_pool_chunk_base(const struct mem_pool *pool, uint64_t addr)
{
	return (addr / pool->chunk_stride) * pool->chunk_stride;
}

#endif /* _MEM_H_ */
