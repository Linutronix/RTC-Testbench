// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (C) 2026 Intel Corporation
 * Author Hector Blanco Alcaine <hector.blanco.alcaine@intel.com>
 */

#include <errno.h>
#include <stdlib.h>
#include <unistd.h>

#include "page_size_wrap.h"

long __real_sysconf(int name);
long __wrap_sysconf(int name);
void *__real_aligned_alloc(size_t alignment, size_t size);
void *__wrap_aligned_alloc(size_t alignment, size_t size);

static long simulated_page_size;
static int aligned_alloc_errno = -1;

void test_set_page_size(long page_size)
{
	simulated_page_size = page_size;
}

long __wrap_sysconf(int name)
{
	if (name == _SC_PAGE_SIZE && simulated_page_size)
		return simulated_page_size;

	return __real_sysconf(name);
}

void test_set_aligned_alloc_failure(int err)
{
	aligned_alloc_errno = err;
}

void *__wrap_aligned_alloc(size_t alignment, size_t size)
{
	if (aligned_alloc_errno >= 0) {
		errno = aligned_alloc_errno;
		return NULL;
	}

	return __real_aligned_alloc(alignment, size);
}
