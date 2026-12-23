// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (C) 2026 Intel Corporation
 * Author Hector Blanco Alcaine <hector.blanco.alcaine@intel.com>
 */

#include <stdlib.h>
#include <unistd.h>

#include "page_size_wrap.h"

long __real_sysconf(int name);
long __wrap_sysconf(int name);
int __real_posix_memalign(void **memptr, size_t alignment, size_t size);
int __wrap_posix_memalign(void **memptr, size_t alignment, size_t size);

static long simulated_page_size;
static int posix_memalign_error;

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

void test_set_posix_memalign_failure(int err)
{
	posix_memalign_error = err;
}

int __wrap_posix_memalign(void **memptr, size_t alignment, size_t size)
{
	if (posix_memalign_error)
		return posix_memalign_error;

	return __real_posix_memalign(memptr, alignment, size);
}
