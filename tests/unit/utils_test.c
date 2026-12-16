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
#include <string.h>

#include <arpa/inet.h>
#include <linux/if_ether.h>

#include <cmocka.h>

#include "config.h"
#include "net_def.h"
#include "security.h"
#include "utils.h"

/* utils.c is linked as is: provide what it references outside of the code under test. */
struct application_config app_config;

int security_encrypt(struct security_context __unused *context,
		     const unsigned char __unused *plaintext, size_t __unused plaintext_length,
		     const unsigned char __unused *associated_data,
		     size_t __unused associated_data_length, const unsigned char __unused *iv,
		     unsigned char __unused *ciphertext, unsigned char __unused *tag)
{
	return 0;
}

int security_decrypt(struct security_context __unused *context,
		     const unsigned char __unused *ciphertext, size_t __unused ciphertext_length,
		     const unsigned char __unused *associated_data,
		     size_t __unused associated_data_length, unsigned char __unused *tag,
		     const unsigned char __unused *iv, unsigned char __unused *plaintext)
{
	return 0;
}

#define VLAN_TCI 0x2064 /* PCP 1, VID 100 */

/* An untagged frame: destination, source, EtherType, payload with a counting pattern. */
static void make_untagged(unsigned char *frame, size_t len)
{
	size_t i;

	for (i = 0; i < len; i++)
		frame[i] = (unsigned char)(i + 1);
	frame[12] = ETH_P_PROFINET_RT >> 8;
	frame[13] = ETH_P_PROFINET_RT & 0xff;
}

static void test_insert_vlan_tag(void **state)
{
	unsigned char frame[128], expected[128], canary[8];
	const size_t len = 60;
	struct vlan_ethernet_header *veth = (struct vlan_ethernet_header *)frame;

	(void)state;

	make_untagged(frame, len);
	memcpy(expected, frame, len);
	memset(frame + len, 0xaa, sizeof(frame) - len);

	assert_int_equal(insert_vlan_tag(frame, len, sizeof(frame), ETH_P_PROFINET_RT, VLAN_TCI),
			 0);

	/* Addresses stay, the tag follows them, EtherType and payload are shifted by four bytes. */
	assert_memory_equal(frame, expected, 12);
	assert_int_equal(veth->vlan_proto, htons(ETH_P_8021Q));
	assert_int_equal(veth->vlantci, htons(VLAN_TCI));
	assert_int_equal(veth->vlan_encapsulated_proto, htons(ETH_P_PROFINET_RT));
	assert_memory_equal(frame + 18, expected + 14, len - 14);
	/* Nothing behind the tagged frame is touched. */
	memset(canary, 0xaa, sizeof(canary));
	assert_memory_equal(frame + len + 4, canary, sizeof(canary));
}

static void test_insert_vlan_tag_room(void **state)
{
	unsigned char buf[256 + 8], expected[256 + 8];
	const size_t len = 100;

	(void)state;

	/* Exactly the room for the tagged frame: accepted, and not a byte beyond it is written. */
	memset(buf, 0xaa, sizeof(buf));
	make_untagged(buf, len);
	assert_int_equal(insert_vlan_tag(buf, len, len + 4, ETH_P_PROFINET_RT, VLAN_TCI), 0);
	memset(expected, 0xaa, sizeof(expected));
	assert_memory_equal(buf + len + 4, expected, sizeof(buf) - len - 4);

	/* One byte too little: rejected, the frame and everything behind it are untouched. */
	memset(buf, 0xaa, sizeof(buf));
	make_untagged(buf, len);
	memcpy(expected, buf, sizeof(buf));
	assert_int_equal(insert_vlan_tag(buf, len, len + 3, ETH_P_PROFINET_RT, VLAN_TCI), -ENOSPC);
	assert_memory_equal(buf, expected, sizeof(buf));

	/* No room at all and a frame shorter than the two addresses. */
	assert_int_equal(insert_vlan_tag(buf, len, 0, ETH_P_PROFINET_RT, VLAN_TCI), -ENOSPC);
	assert_int_equal(
		insert_vlan_tag(buf, 2 * ETH_ALEN - 1, sizeof(buf), ETH_P_PROFINET_RT, VLAN_TCI),
		-ENOSPC);
	assert_memory_equal(buf, expected, sizeof(buf));

	/* The minimum frame, only the two addresses, is accepted. */
	assert_int_equal(
		insert_vlan_tag(buf, 2 * ETH_ALEN, sizeof(buf), ETH_P_PROFINET_RT, VLAN_TCI), 0);
}

/*
 * The room is not the legacy chunk size: a frame that fits the 4096 byte default chunk may not fit
 * a smaller one. Before the room was passed in, the check was against the constant 4096 and a
 * frame of 1790 bytes was grown in a 2048 byte chunk with 256 bytes of XDP headroom (room 1792),
 * so the tagged frame ended two bytes behind the chunk.
 */
static void test_insert_vlan_tag_small_chunk(void **state)
{
	const size_t chunk = 2048, xdp_headroom = 256, room = chunk - xdp_headroom;
	unsigned char area[2 * 2048];
	size_t len;

	(void)state;

	for (len = room - 6; len <= room; len++) {
		const bool fits = len + sizeof(struct vlan_header) <= room;
		int ret;

		memset(area, 0x5a, sizeof(area));
		make_untagged(area + xdp_headroom, len);
		ret = insert_vlan_tag(area + xdp_headroom, len, room, ETH_P_PROFINET_RT, VLAN_TCI);
		assert_int_equal(ret, fits ? 0 : -ENOSPC);
		/* The neighbouring chunk is never written. */
		for (size_t i = chunk; i < sizeof(area); i++)
			assert_int_equal(area[i], 0x5a);
	}
}

int main(void)
{
	const struct CMUnitTest tests[] = {
		cmocka_unit_test(test_insert_vlan_tag),
		cmocka_unit_test(test_insert_vlan_tag_room),
		cmocka_unit_test(test_insert_vlan_tag_small_chunk),
	};

	return cmocka_run_group_tests(tests, NULL, NULL);
}
