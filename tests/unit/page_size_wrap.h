/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (C) 2026 Intel Corporation
 * Author Hector Blanco Alcaine <hector.blanco.alcaine@intel.com>
 *
 * Lets a unit test pretend that the system uses another page size and make the allocation of a
 * memory region fail. The test binary is linked with -Wl,--wrap=sysconf
 * -Wl,--wrap=posix_memalign, so the sysconf(_SC_PAGE_SIZE) in mem_get_base_page_size() and the
 * posix_memalign() in mem_region_alloc() end up in the wrappers.
 */

#ifndef _PAGE_SIZE_WRAP_H_
#define _PAGE_SIZE_WRAP_H_

/* Use a simulated page size (in bytes), 0 restores the real one. */
void test_set_page_size(long page_size);

/* Make posix_memalign() fail and return the error number err, 0 restores it. */
void test_set_posix_memalign_failure(int err);

#endif /* _PAGE_SIZE_WRAP_H_ */
