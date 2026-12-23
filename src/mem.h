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

#define MEM_ALIGN_UP(x, align) (((x) + ((align) - 1)) & ~((size_t)(align) - 1))

/*
 * Contiguous page-aligned memory backing a pool.
 *
 * Hierarchy:
 *   mem_region (PAGE_SIZE-aligned contiguous allocation)
 *    └── Chunk [0 .. num_rx_chunks + num_tx_chunks - 1]
 *         (power-of-2 size <= PAGE_SIZE; never crosses a page boundary)
 *         └── Buffer (1 per chunk), with the layout the kernel gives to Rx buffers
 *              ├── Headroom: buffer_headroom (not touched by the kernel), followed by the
 *              │     XDP_PACKET_HEADROOM (256) bytes of the kernel, up to the metadata
 *              ├── Metadata: the last bytes of XDP_PACKET_HEADROOM, right before the data. On Rx
 *              │     struct xdp_meta (Rx timestamps), written by the XDP program; on Tx
 *              │     struct xsk_tx_metadata (launch time / Tx timestamp request, tx_metadata_len,
 *              │     0 unless TxTimeEnabled or TxTimeStampEnabled). Empty without metadata.
 *              └── Data:     from data_offset = buffer_headroom + XDP_PACKET_HEADROOM up to
 *                            the end of the buffer (the end of the chunk, with one buffer per
 *                            chunk), mem_pool_buffer_data_size() bytes:
 *                              ├── Frame:    the wire frame, at data_offset
 *                              └── Tailroom: from the end of the frame to the end of the buffer
 *
 *   +---------------------------+ 0
 *   | Headroom                  |
 *   |   buffer_headroom, then   |
 *   |   XDP_PACKET_HEADROOM     |
 *   |   up to the Metadata      |
 *   +---------------------------+
 *   | Metadata                  |
 *   |   xdp_meta on Rx,         |
 *   |   xsk_tx_metadata on Tx   |
 *   +---------------------------+ data_offset
 *   | Data                      |
 *   |   Frame                   |
 *   |   Tailroom                |
 *   +---------------------------+ chunk_size (end of the buffer)
 *
 * The kernel defines the layout of Rx buffers only. Tx buffers are made to fit it: the headroom,
 * the metadata and the data have the same place in both directions, so a buffer received can be
 * transmitted as it is. For instance a mirror re-transmits a received frame in place, from its Rx
 * buffer: the Tx metadata is then written over the Rx metadata, in front of the frame.
 *
 * num_rx_chunks and num_tx_chunks dimension the pool: their sum is the number of chunks. They do
 * not reserve chunks for a direction: the pool does not know which chunk is used for Rx or for
 * Tx, that is up to its user through the Fill and Tx rings, and the same chunk can be used for
 * both.
 */
struct mem_region {
	void *addr;
	size_t size;
};

struct mem_pool_config {
	size_t num_rx_chunks;
	size_t num_tx_chunks;
	size_t chunk_size;
	/* Required: a power of 2 not below chunk_size, there is no default. */
	size_t chunk_alignment;
	size_t buffer_headroom;
	size_t tx_metadata_len;
};

struct mem_pool {
	struct mem_region region;
	struct mem_pool_config cfg;
	size_t total_chunks;
	size_t chunk_stride;
	/* Offset of the data in every buffer, Rx and Tx: buffer_headroom + XDP_PACKET_HEADROOM. */
	size_t data_offset;
};

bool mem_is_power_of_two(size_t val);

/*
 * Base page size of the system, as reported by sysconf(_SC_PAGE_SIZE). It is not a page size
 * configured by the program.
 */
size_t mem_get_base_page_size(void);

/* alignment is required: a power of 2 not below the base page size. */
int mem_region_alloc(struct mem_region *region, size_t size, size_t alignment);
void mem_region_free(struct mem_region *region);

int mem_pool_create(struct mem_pool *pool, const struct mem_pool_config *cfg);
void mem_pool_destroy(struct mem_pool *pool);

/*
 * Bytes of the Data part of a buffer, Rx or Tx: the frame and the tailroom, counted from the first
 * byte of the frame to the end of the buffer.
 */
static inline size_t mem_pool_buffer_data_size(const struct mem_pool *pool)
{
	return pool->cfg.chunk_size - pool->data_offset;
}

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
