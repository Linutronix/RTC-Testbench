// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (C) 2020-2026 Linutronix GmbH
 * Author Kurt Kanzenbach <kurt@linutronix.de>
 */

#include <endian.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <arpa/inet.h>

#include <sys/stat.h>
#include <sys/timex.h>
#include <sys/types.h>

#include <linux/if_ether.h>

#include "config.h"
#include "log.h"
#include "net.h"
#include "net_def.h"
#include "security.h"
#include "stat.h"
#include "thread.h"
#include "utils.h"
#include "xdp.h"

void increment_period(struct timespec *time, int64_t period_ns)
{
	time->tv_nsec += period_ns;

	while (time->tv_nsec >= NSEC_PER_SEC) {
		/* timespec nsec overflow */
		time->tv_sec++;
		time->tv_nsec -= NSEC_PER_SEC;
	}
}

void pthread_error(int ret, const char *message)
{
	fprintf(stderr, "%s: %s\n", message, strerror(ret));
}

void swap_mac_addresses(void *buffer, size_t len)
{
	unsigned char tmp[ETH_ALEN];
	struct ethhdr *eth = buffer;

	if (len < sizeof(*eth))
		return;

	memcpy(tmp, eth->h_source, sizeof(tmp));
	memcpy(eth->h_source, eth->h_dest, sizeof(tmp));
	memcpy(eth->h_dest, tmp, sizeof(tmp));
}

int insert_vlan_tag(void *buffer, size_t len, size_t room, uint16_t ether_type, uint16_t vlan_tci)
{
	struct vlan_ethernet_header *veth;

	if (len < 2 * ETH_ALEN || len + sizeof(struct vlan_header) > room)
		return -ENOSPC;

	memmove(buffer + 2 * ETH_ALEN + sizeof(struct vlan_header), buffer + 2 * ETH_ALEN,
		len - 2 * ETH_ALEN);

	veth = buffer;

	veth->vlan_encapsulated_proto = htons(ether_type);
	veth->vlan_proto = htons(ETH_P_8021Q);
	veth->vlantci = htons(vlan_tci);

	return 0;
}

void build_vlan_frame_from_rx(const unsigned char *old_frame, size_t old_frame_len,
			      unsigned char *new_frame, size_t new_frame_len, uint16_t ether_type,
			      uint16_t vlan_tci)
{
	struct vlan_ethernet_header *eth_new, *eth_old;

	if (new_frame_len < old_frame_len + sizeof(struct vlan_header))
		return;

	/* Copy payload */
	memcpy(new_frame + ETH_ALEN * 2 + sizeof(struct vlan_header), old_frame + ETH_ALEN * 2,
	       old_frame_len - ETH_ALEN * 2);

	/* Swap source destination */
	eth_new = (struct vlan_ethernet_header *)new_frame;
	eth_old = (struct vlan_ethernet_header *)old_frame;

	memcpy(eth_new->destination, eth_old->source, ETH_ALEN);
	memcpy(eth_new->source, eth_old->destination, ETH_ALEN);

	/* Inject VLAN info */
	eth_new->vlan_proto = htons(ETH_P_8021Q);
	eth_new->vlantci = htons(vlan_tci);
	eth_new->vlan_encapsulated_proto = htons(ether_type);
}

int prepare_frame_for_tx(const struct prepare_frame_config *frame_config)
{
	/* GenericL2 EtherCAT */
	if ((frame_config->frame_type == GENERICL2_FRAME_TYPE) &&
	    (frame_config->protocol_type == ETHERCAT_PROTOCOL_TYPE)) {
		__le16 ecat_length = htole16(((frame_config->frame_length - 14) & 0x7FF) | 0x1000);
		__le16 cmd_length = htole16((frame_config->frame_length - 28) & 0x7FF);

		memcpy(&frame_config->frame_data[ECAT_TX_TIMESTAMP_OFF],
		       &(frame_config->tx_timestamp), sizeof(uint64_t));
		memcpy(&frame_config->frame_data[ECAT_LENGTH_OFF], &ecat_length, sizeof(__le16));
		memcpy(&frame_config->frame_data[ECAT_CMD_LENGTH_OFF], &cmd_length, sizeof(__le16));

		return 0;
	}
	/* mode == NONE may be called from PROFINET or GenericL2 */
	else if (frame_config->mode == SECURITY_MODE_NONE) {
		/* Adjust meta data in frame */
		struct reference_meta_data *meta_data =
			(struct reference_meta_data *)(frame_config->frame_data +
						       frame_config->meta_data_offset);

		sequence_counter_to_meta_data(meta_data, frame_config->sequence_counter,
					      frame_config->num_frames_per_cycle);

		tx_timestamp_to_meta_data(meta_data, frame_config->tx_timestamp);

		return 0;
	}
	/* mode == AO is PROFINET specific */
	else if (frame_config->mode == SECURITY_MODE_AO) {
		unsigned char *begin_of_security_checksum;
		struct profinet_secure_header *srt;
		struct vlan_ethernet_header *eth;
		unsigned char *begin_of_aad_data;
		struct security_iv iv;
		size_t size_of_aad_data;

		/* Adjust meta data first */
		srt = (struct profinet_secure_header *)(frame_config->frame_data + sizeof(*eth));
		sequence_counter_to_meta_data(&srt->meta_data, frame_config->sequence_counter,
					      frame_config->num_frames_per_cycle);

		tx_timestamp_to_meta_data(&srt->meta_data, frame_config->tx_timestamp);

		/*
		 * Then, calculate checksum over data and store it at the end of the frame. The
		 * authenfication spans begins with the FrameID and ends before the final security
		 * checksum.
		 */
		prepare_iv(frame_config->iv_prefix, frame_config->sequence_counter, &iv);
		begin_of_aad_data = frame_config->frame_data + sizeof(*eth);
		size_of_aad_data = frame_config->frame_length - sizeof(*eth) -
				   sizeof(struct security_checksum);
		begin_of_security_checksum =
			frame_config->frame_data +
			(frame_config->frame_length - sizeof(struct security_checksum));
		return security_encrypt(frame_config->security_context, NULL, 0, begin_of_aad_data,
					size_of_aad_data, (unsigned char *)&iv, NULL,
					begin_of_security_checksum);
	}
	/* mode == AE is PROFINET specific too */
	else {
		unsigned char *begin_of_security_checksum;
		unsigned char *begin_of_ciphertext;
		struct profinet_secure_header *srt;
		struct vlan_ethernet_header *eth;
		unsigned char *begin_of_aad_data;
		struct security_iv iv;
		size_t size_of_aad_data;

		/* Adjust cycle counter first */
		srt = (struct profinet_secure_header *)(frame_config->frame_data + sizeof(*eth));
		sequence_counter_to_meta_data(&srt->meta_data, frame_config->sequence_counter,
					      frame_config->num_frames_per_cycle);

		tx_timestamp_to_meta_data(&srt->meta_data, frame_config->tx_timestamp);

		/*
		 * Then, calculate checksum over data and store it at the end of the frame. The
		 * authenfication spans begins with the FrameID and ends before the final security
		 * checksum. In addition, the payload pattern in encrypted and stored in the frame.
		 */
		prepare_iv(frame_config->iv_prefix, frame_config->sequence_counter, &iv);
		begin_of_aad_data = frame_config->frame_data + sizeof(*eth);
		size_of_aad_data = sizeof(*srt);
		begin_of_security_checksum =
			frame_config->frame_data +
			(frame_config->frame_length - sizeof(struct security_checksum));
		begin_of_ciphertext = frame_config->frame_data + sizeof(*eth) + sizeof(*srt);
		return security_encrypt(
			frame_config->security_context, frame_config->payload_pattern,
			frame_config->payload_pattern_length, begin_of_aad_data, size_of_aad_data,
			(unsigned char *)&iv, begin_of_ciphertext, begin_of_security_checksum);
	}
}

void prepare_iv(const unsigned char *iv_prefix, uint64_t sequence_counter, struct security_iv *iv)
{
	/*
	 * The initial vector is constructed by concatenating IvPrefix | sequenceCounter. The prefix
	 * and the counter consist of six bytes each. Therefore, the sequenceCounter is converted to
	 * LE to ignore the last two upper bytes. That leaves 2^48 possible counter values to create
	 * unique IVs.
	 */

	memcpy(iv->iv_prefix, iv_prefix, SECURITY_IV_PREFIX_LEN);
	iv->counter = htole64(sequence_counter);
}

void prepare_openssl(struct security_context *context)
{
	unsigned char iv[SECURITY_IV_LEN + 1] = "012345678901";
	unsigned char dummy_frame[2048] = {5};

	if (!context)
		return;

	security_encrypt(context, NULL, 0, dummy_frame,
			 sizeof(dummy_frame) - sizeof(struct security_checksum), iv, NULL,
			 dummy_frame + sizeof(dummy_frame) - sizeof(struct security_checksum));

	security_decrypt(context, NULL, 0, dummy_frame,
			 sizeof(dummy_frame) - sizeof(struct security_checksum),
			 dummy_frame + sizeof(dummy_frame) - sizeof(struct security_checksum), iv,
			 NULL);
}

int get_thread_start_time(uint64_t base_offset, struct timespec *wakeup_time)
{
	const uint64_t base_start_offset = app_config.application_base_start_offset_ns;
	const uint64_t base_start_time = app_config.application_base_start_time_ns;
	const clockid_t profinet_clock_id = app_config.application_clock_id;
	int ret = 0;

	if (base_start_time)
		ns_to_ts(base_start_time + base_start_offset + base_offset, wakeup_time);
	else
		ret = clock_gettime(profinet_clock_id, wakeup_time);

	return ret;
}

static int latency_fd = -1;

void configure_cpu_latency(void)
{
	/* Avoid the CPU to enter deep sleep states */
	int32_t lat = 0;
	ssize_t ret;
	int fd;

	fd = open("/dev/cpu_dma_latency", O_RDWR);
	if (fd == -1)
		return;

	ret = write(fd, &lat, sizeof(lat));
	if (ret != sizeof(lat)) {
		close(fd);
		return;
	}

	latency_fd = fd;
}

void restore_cpu_latency(void)
{
	if (latency_fd >= 0)
		close(latency_fd);
}

void print_mac_address(const unsigned char *mac_address)
{
	int i;

	for (i = 0; i < ETH_ALEN; ++i) {
		printf("%02x", mac_address[i]);
		if (i != ETH_ALEN - 1)
			printf("-");
	}
	printf("\n");
}

void print_payload_pattern(const char *payload_pattern, size_t payload_pattern_length)
{
	size_t i;

	for (i = 0; i < payload_pattern_length; ++i)
		printf("0x%02x ", payload_pattern[i]);
	printf("\n");
}

void print_cpu_list(const int *cpus, size_t cpus_len)
{
	size_t i;

	for (i = 0; i < cpus_len; i++) {
		printf("%d", cpus[i]);
		if (i != cpus_len - 1)
			printf(", ");
	}
	printf("\n");
}

static int64_t tai_offset_ns = INT64_MIN; /* Not yet queried */

/* Avoids a data race: concurrent per-traffic-class RT threads could otherwise race on lazy init. */
void init_tai_offset(void)
{
	struct timex tx = {};

	tai_offset_ns = adjtimex(&tx) < 0 ? 0 : (int64_t)tx.tai * NSEC_PER_SEC;

	if (config_have_rx_timestamp() && !tx.tai)
		fprintf(stderr, "Warning: CLOCK_TAI offset not set. Run ptp4l/phc2sys first!\n");
}

int64_t get_tai_offset_ns(void)
{
	return tai_offset_ns;
}

void print_clockid(clockid_t clock)
{
	char buf[32];
	int id;

	if (clock == CLOCK_TAI) {
		printf("CLOCK_TAI\n");
		return;
	}

	if (clock == CLOCK_MONOTONIC) {
		printf("CLOCK_MONOTONIC\n");
		return;
	}

	if (clock == CLOCK_REALTIME) {
		printf("CLOCK_REALTIME\n");
		return;
	}

	id = clock - CLOCK_AUX;
	snprintf(buf, sizeof(buf), "CLOCK_AUX%d", id);
	printf("%s\n", buf);
}

uint32_t get_meta_data_offset(enum stat_frame_type frame_type, enum security_mode security_mode)
{
	uint32_t meta_data_offset = 0;

	switch (frame_type) {
	/* PROFINET Frames w/o security headers */
	case TSN_HIGH_FRAME_TYPE:
	case TSN_LOW_FRAME_TYPE:
	case RTC_FRAME_TYPE:
	case RTA_FRAME_TYPE:
	case DCP_FRAME_TYPE:
		switch (security_mode) {
		case SECURITY_MODE_NONE:
			meta_data_offset = sizeof(struct vlan_ethernet_header) +
					   offsetof(struct profinet_rt_header, meta_data);
			break;
		default:
			meta_data_offset = sizeof(struct vlan_ethernet_header) +
					   offsetof(struct profinet_secure_header, meta_data);
		}
		break;
	/* LLDP without VLAN */
	case LLDP_FRAME_TYPE:
		meta_data_offset = sizeof(struct ethhdr);
		break;
	/* UDP without any headers */
	case UDP_HIGH_FRAME_TYPE:
	case UDP_LOW_FRAME_TYPE:
		meta_data_offset = 0;
		break;
	/* GenericL2 has its own frame layout */
	case GENERICL2_FRAME_TYPE:
		meta_data_offset = sizeof(struct vlan_ethernet_header) +
				   offsetof(struct generic_l2_header, meta_data);
		break;
	case NUM_FRAME_TYPES:
		meta_data_offset = 0;
		break;
	}

	return meta_data_offset;
}
