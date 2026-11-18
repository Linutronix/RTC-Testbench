// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (C) 2026 Linutronix GmbH
 */

#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>

#include <cmocka.h>

#include "utils.h"

static const size_t frames_per_cycle[] = {1, 4, 7, 128, META_DATA_MAX_FRAMES_PER_CYCLE};

static uint64_t round_trip(uint64_t sequence_counter, size_t num_frames_per_cycle)
{
	struct reference_meta_data meta;

	sequence_counter_to_meta_data(&meta, sequence_counter, num_frames_per_cycle);

	return meta_data_to_sequence_counter(&meta, num_frames_per_cycle);
}

static void check_range(uint64_t first_cycle, size_t num_frames_per_cycle)
{
	uint64_t first, i;

	/* Count instead of comparing against an end value, which may overflow. */
	first = first_cycle * num_frames_per_cycle;

	for (i = 0; i < 4 * num_frames_per_cycle; i++)
		assert_int_equal(round_trip(first + i, num_frames_per_cycle), first + i);
}

static void test_round_trip(void __unused **state)
{
	size_t i;

	for (i = 0; i < ARRAY_SIZE(frames_per_cycle); i++) {
		size_t n = frames_per_cycle[i];

		check_range(0, n);
		/* Across the former 32 bit wrap. */
		check_range((1ULL << 32) - 2, n);
		/* Across a carry into the upper 16 bits. */
		check_range((1ULL << 40) - 2, n);
		/* Last cycles before the 48 bit wrap. */
		check_range((1ULL << 48) - 4, n);
	}
}

static void test_wire_format_compatible(void __unused **state)
{
	static const uint64_t cycles[] = {0, 1, 42, (1ULL << 31), (1ULL << 32) - 1};
	size_t i, j;

	/* The first 2^32 cycles are encoded exactly like with plain 32 bit counters. */
	for (i = 0; i < ARRAY_SIZE(frames_per_cycle); i++) {
		for (j = 0; j < ARRAY_SIZE(cycles); j++) {
			struct reference_meta_data meta;
			uint64_t frame, seq;
			size_t n;

			n = frames_per_cycle[i];
			frame = n - 1;
			seq = cycles[j] * n + frame;

			sequence_counter_to_meta_data(&meta, seq, n);

			assert_int_equal(be32toh(meta.frame_counter), frame);
			assert_int_equal(be32toh(meta.cycle_counter), cycles[j]);
		}
	}
}

static void test_wire_format_upper_bits(void __unused **state)
{
	struct reference_meta_data meta;
	uint64_t cycle;
	size_t n;

	n = 4;
	cycle = (0x1234ULL << 32) | 5;
	sequence_counter_to_meta_data(&meta, cycle * n + 3, n);

	assert_int_equal(be32toh(meta.frame_counter), 0x12340003);
	assert_int_equal(be32toh(meta.cycle_counter), 5);

	/* Highest frame number and cycle bits must not overlap. */
	n = META_DATA_MAX_FRAMES_PER_CYCLE;
	cycle = (0xffffULL << 32) | 0xffffffff;
	sequence_counter_to_meta_data(&meta, cycle * n + n - 1, n);

	assert_int_equal(be32toh(meta.frame_counter), 0xffffffff);
	assert_int_equal(be32toh(meta.cycle_counter), 0xffffffff);
}

static void test_wrap_48bit(void __unused **state)
{
	size_t i;

	/* After 2^48 cycles the sequence counter is reconstructed modulo 2^48 * n. */
	for (i = 0; i < ARRAY_SIZE(frames_per_cycle); i++) {
		uint64_t wrap, k;
		size_t n;

		n = frames_per_cycle[i];

		/* Here the 64 bit sequence counter itself wraps at the same point. */
		if (n > UINT64_MAX >> 48)
			continue;

		wrap = (1ULL << 48) * n;

		for (k = 0; k < 2 * n; k++)
			assert_int_equal(round_trip(wrap + k, n), k);
	}
}

int main(void)
{
	const struct CMUnitTest tests[] = {
		cmocka_unit_test(test_round_trip),
		cmocka_unit_test(test_wire_format_compatible),
		cmocka_unit_test(test_wire_format_upper_bits),
		cmocka_unit_test(test_wrap_48bit),
	};

	return cmocka_run_group_tests(tests, NULL, NULL);
}
