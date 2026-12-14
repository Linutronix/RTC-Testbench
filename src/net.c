// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (C) 2020-2026 Linutronix GmbH
 * Author Kurt Kanzenbach <kurt@linutronix.de>
 */

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <arpa/inet.h>
#include <linux/ethtool.h>
#include <linux/filter.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/net.h>
#include <linux/net_tstamp.h>
#include <linux/sockios.h>
#include <net/if.h>
#include <netdb.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/types.h>

#include "config.h"
#include "net.h"
#include "stat.h"
#include "utils.h"

/*
 * Filter for Profinet frames:
 *   ldh [12]
 *   jne #0x8892, drop
 *   ld vlan_tci
 *   jne #VlanTCI, drop
 *   ldh [14]
 *   jlt #frame_id_low, drop
 *   jgt #frame_id_high, drop
 *   ret #-1
 *   drop: ret #0
 */
#define PROFINET_FRAME_FILTER(frame_id_low, frame_id_high)                                         \
	{                                                                                          \
		{0x28, 0, 0, 0x0000000c},      {0x15, 0, 6, 0x00008892},                           \
		{0x20, 0, 0, 0xfffff02c},      {0x15, 0, 4, 0x00001234},                           \
		{0x28, 0, 0, 0x0000000e},      {0x35, 0, 2, (frame_id_low)},                       \
		{0x25, 1, 0, (frame_id_high)}, {0x06, 0, 0, 0xffffffff},                           \
		{0x06, 0, 0, 0000000000},                                                          \
	}

static struct sock_filter tsn_high_frame_filter[] = PROFINET_FRAME_FILTER(0x0100, 0x01ff);
static struct sock_filter tsn_low_frame_filter[] = PROFINET_FRAME_FILTER(0x0200, 0x03ff);
static struct sock_filter rtc_frame_filter[] = PROFINET_FRAME_FILTER(0x8000, 0xbbff);
static struct sock_filter rta_frame_filter[] = PROFINET_FRAME_FILTER(0xfc01, 0xfc02);
static struct sock_filter dcp_frame_filter[] = PROFINET_FRAME_FILTER(0xfefe, 0xfeff);

/*
 * Filter for LLDP Frames:
 *   ldh [12]
 *   jne #0x88cc, drop
 *   ret #-1
 *   drop: ret #0
 */
static struct sock_filter lldp_frame_filter[] = {
	{0x28, 0, 0, 0x0000000c},
	{0x15, 0, 1, 0x000088cc},
	{0x06, 0, 0, 0xffffffff},
	{0x06, 0, 0, 0000000000},
};

/*
 * Filter for Generic L2 Frames:
 *   ldh [12]
 *   jne #EtherType, drop
 *   ld vlan_tci
 *   jne #VlanTCI, drop
 *   ret #-1
 *   drop: ret #0
 */
static struct sock_filter generic_l2_frame_filter[] = {
	{0x28, 0, 0, 0x0000000c}, {0x15, 0, 3, 0x00001234}, {0x20, 0, 0, 0xfffff02c},
	{0x15, 0, 1, 0x00004321}, {0x06, 0, 0, 0xffffffff}, {0x06, 0, 0, 0000000000},
};

/*
 * Filter for EtherCAT Frames:
 *   ldh [12]
 *   jne #0x88a4, drop
 *   ret #-1
 *   drop: ret #0
 */
static struct sock_filter ethercat_frame_filter[] = {
	{0x28, 0, 0, 0x0000000c},
	{0x15, 0, 1, 0x000088a4},
	{0x06, 0, 0, 0xffffffff},
	{0x06, 0, 0, 0000000000},
};

static int set_promiscuous_mode(int socket, int interface)
{
	struct packet_mreq mreq;
	int ret;

	mreq.mr_ifindex = interface;
	mreq.mr_type = PACKET_MR_PROMISC;
	mreq.mr_alen = 0;

	ret = setsockopt(socket, SOL_PACKET, PACKET_ADD_MEMBERSHIP, &mreq, sizeof(mreq));
	if (ret) {
		perror("setsockopt() failed");
		return -errno;
	}

	return 0;
}

static int mark_socket_non_blocking(int socket_fd)
{
	int ret;

	ret = fcntl(socket_fd, F_GETFL);
	if (ret == -1) {
		perror("fcntl() failed");
		return -errno;
	}

	ret = fcntl(socket_fd, F_SETFL, ret | O_NONBLOCK);
	if (ret == -1) {
		perror("fcntl() failed");
		return -errno;
	}

	return 0;
}

static int create_raw_socket(const char *if_name, int socket_priority)
{
	struct sockaddr_ll address = {0};
	int socket_fd, interface, ret;

	socket_fd = socket(PF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
	if (socket_fd < 0) {
		perror("socket() failed");
		goto err_socket;
	}

	interface = if_nametoindex(if_name);
	if (!interface) {
		perror("if_nametoindex() failed");
		goto err_index;
	}

	address.sll_ifindex = interface;
	address.sll_family = AF_PACKET;
	address.sll_protocol = htons(ETH_P_ALL);

	ret = bind(socket_fd, (struct sockaddr *)&address, sizeof(address));
	if (ret < 0) {
		perror("bind() failed");
		goto err_index;
	}

	ret = setsockopt(socket_fd, SOL_SOCKET, SO_BINDTODEVICE, if_name, strlen(if_name));
	if (ret < 0) {
		perror("setsockopt() failed");
		goto err_index;
	}

	ret = setsockopt(socket_fd, SOL_SOCKET, SO_PRIORITY, &socket_priority,
			 sizeof(socket_priority));
	if (ret < 0) {
		perror("setsockopt() failed");
		goto err_index;
	}

	ret = set_promiscuous_mode(socket_fd, interface);
	if (ret)
		goto err_index;

	return socket_fd;

err_index:
	close(socket_fd);
err_socket:
	return -errno;
}

int get_interface_mac_address(const char *if_name, unsigned char *mac, size_t len)
{
	struct ifreq ifreq = {0};
	int socket_fd, ret;

	if (len < ETH_ALEN)
		return -EINVAL;

	strncpy(ifreq.ifr_name, if_name, sizeof(ifreq.ifr_name) - 1);

	socket_fd = socket(PF_INET, SOCK_DGRAM, IPPROTO_IP);
	if (socket_fd < 0) {
		perror("socket() failed");
		return -errno;
	}

	ret = ioctl(socket_fd, SIOCGIFHWADDR, &ifreq);
	close(socket_fd);
	if (ret < 0) {
		perror("ioctl() failed");
		return -errno;
	}

	memcpy(mac, ifreq.ifr_hwaddr.sa_data, ETH_ALEN);

	return 0;
}

int get_interface_link_speed(const char *if_name, uint32_t *speed)
{
	struct ethtool_cmd e_data;
	struct ifreq ifreq = {0};
	int socket_fd, ret;
	__u32 tmp;

	if (!speed)
		return -EINVAL;

	strncpy(ifreq.ifr_name, if_name, sizeof(ifreq.ifr_name) - 1);
	ifreq.ifr_data = (char *)&e_data;

	socket_fd = socket(PF_INET, SOCK_DGRAM, IPPROTO_IP);
	if (socket_fd < 0) {
		perror("socket() failed");
		return -errno;
	}

	e_data.cmd = ETHTOOL_GSET;

	ret = ioctl(socket_fd, SIOCETHTOOL, &ifreq);
	close(socket_fd);
	if (ret < 0) {
		perror("ioctl() failed");
		return -errno;
	}

	tmp = ethtool_cmd_speed(&e_data);

	/* In case of link down or AutoNeg still in progress */
	if (tmp == 0 || tmp == (__u32)SPEED_UNKNOWN) {
		fprintf(stderr, "NET: Failed to get interface link speed. Using 1G as default.\n");
		tmp = SPEED_1000;
	}

	*speed = tmp;

	return 0;
}

static const char *hwtstamp_rx_filter_to_string(int filter)
{
	switch (filter) {
	case HWTSTAMP_FILTER_NONE:
		return "NONE";
	case HWTSTAMP_FILTER_ALL:
		return "ALL";
	case HWTSTAMP_FILTER_SOME:
		return "SOME";
	default:
		return "a PTP/NTP-only filter";
	}
}

/*
 * Read-only diagnostic: does not touch rx_filter, so it can never clash with ptp4l. Explains
 * *why* the RxMin/Max/Avg, RxHw2Sw/RxSw2App stats will read 0, since that would otherwise be
 * silent and hard to debug.
 */
static void warn_if_rx_hwtstamp_disabled(enum stat_frame_type frame_type)
{
	struct hwtstamp_config hwconfig = {};
	struct ifreq ifreq = {0};
	const char *if_name = app_config.classes[frame_type].interface;
	const char *tc = stat_frame_type_to_string(frame_type);
	int socket_fd, ret;

	socket_fd = socket(PF_INET, SOCK_DGRAM, IPPROTO_IP);
	if (socket_fd < 0)
		return;

	strncpy(ifreq.ifr_name, if_name, sizeof(ifreq.ifr_name) - 1);
	ifreq.ifr_data = (char *)&hwconfig;

	ret = ioctl(socket_fd, SIOCGHWTSTAMP, &ifreq);
	close(socket_fd);

	if (ret < 0) {
		fprintf(stderr,
			"%s: Cannot query RX HW timestamp config on %s (SIOCGHWTSTAMP: %s). All "
			"Rx HW timestamp stats will read 0 -- the driver may not support HW "
			"timestamping at all.\n",
			tc, if_name, strerror(errno));
		return;
	}

	if (hwconfig.rx_filter == HWTSTAMP_FILTER_NONE) {
		fprintf(stderr,
			"%s: RX HW timestamping is not enabled on %s (rx_filter=NONE). All Rx HW "
			"timestamp stats will read 0.\n"
			"    Fix: start ptp4l with hardware timestamping (-H) before running "
			"this application.\n",
			tc, if_name);
		return;
	}

	/*
	 * ptp4l only ever requests a PTP/NTP specific filter for its own traffic. Many drivers
	 * silently upscale that to HWTSTAMP_FILTER_ALL (the kernel explicitly permits this), but
	 * some only ever timestamp the traffic they were asked for.
	 */
	if (hwconfig.rx_filter != HWTSTAMP_FILTER_ALL && hwconfig.rx_filter != HWTSTAMP_FILTER_SOME)
		fprintf(stderr,
			"%s: RX HW timestamping on %s is limited to %s, not ALL. This traffic "
			"class's own frames may not receive HW timestamps, so RxMin/Max/Avg and "
			"RxHw2Sw/RxSw2App will all read 0.\n"
			"    Check actual driver capabilities with: ethtool -T %s\n",
			tc, if_name, hwtstamp_rx_filter_to_string(hwconfig.rx_filter), if_name);
}

/* Shared by AF_XDP and AF_PACKET. Only touches tx_type; rx_filter is left to ptp4l. */
int enable_hw_tx_timestamping(const char *if_name)
{
	struct hwtstamp_config hwconfig = {};
	struct ifreq ifr = {};
	int socket_fd;

	socket_fd = socket(PF_INET, SOCK_DGRAM, 0);
	if (socket_fd < 0) {
		fprintf(stderr, "TxHwTs: Failed to create socket for interface %s: %s\n", if_name,
			strerror(errno));
		return -errno;
	}

	strncpy(ifr.ifr_name, if_name, IFNAMSIZ - 1);
	ifr.ifr_name[IFNAMSIZ - 1] = '\0';
	ifr.ifr_data = (char *)&hwconfig;

	if (ioctl(socket_fd, SIOCGHWTSTAMP, &ifr) < 0) {
		fprintf(stderr, "TxHwTs: Failed to read HW timestamp config for %s: %s\n", if_name,
			strerror(errno));
		close(socket_fd);
		return -errno;
	}

	if (hwconfig.tx_type == HWTSTAMP_TX_ON) {
		close(socket_fd);
		return 0;
	}

	/* Only change TX type, keep RX settings */
	hwconfig.tx_type = HWTSTAMP_TX_ON;
	ifr.ifr_data = (char *)&hwconfig;

	if (ioctl(socket_fd, SIOCSHWTSTAMP, &ifr) < 0) {
		if (errno == EINVAL || errno == EOPNOTSUPP)
			fprintf(stderr, "TxHwTs: HW timestamping not supported by driver on %s\n",
				if_name);
		else
			fprintf(stderr, "TxHwTs: Failed to enable HW TX timestamping on %s: %s\n",
				if_name, strerror(errno));
		close(socket_fd);
		return -errno;
	}

	close(socket_fd);
	return 0;
}

static int create_socket(enum stat_frame_type frame_type, struct sock_filter *filter,
			 size_t filter_len)
{
	const struct sock_fprog filter_program = {.len = filter_len, .filter = filter};
	struct sock_txtime sk_txtime;
	int socket_fd, ret;

	socket_fd = create_raw_socket(app_config.classes[frame_type].interface,
				      app_config.classes[frame_type].socket_priority);
	if (socket_fd < 0) {
		fprintf(stderr, "Failed to create RAW socket for %s Frames!\n",
			stat_frame_type_to_string(frame_type));
		return socket_fd;
	}

	ret = setsockopt(socket_fd, SOL_SOCKET, SO_ATTACH_FILTER, &filter_program,
			 sizeof(filter_program));
	if (ret < 0) {
		perror("setsockopt() failed");
		goto err_filter;
	}

	/* Mark socket as non-blocking */
	ret = mark_socket_non_blocking(socket_fd);
	if (ret) {
		fprintf(stderr, "Failed to mark %s socket as non-blocking!\n",
			stat_frame_type_to_string(frame_type));
		goto err_filter;
	}

	/* Enable RX/TX HW/SW timestamp reporting. Best effort: driver may not support it. */
	{
		const bool rx_hwtstamp_enabled = config_class_rx_timestamp_enabled(frame_type);
		const bool tx_hwtstamp_enabled = config_class_tx_timestamp_enabled(frame_type);

		if (rx_hwtstamp_enabled || tx_hwtstamp_enabled) {
			unsigned int ts_flags =
				SOF_TIMESTAMPING_SOFTWARE | SOF_TIMESTAMPING_RAW_HARDWARE;

			if (rx_hwtstamp_enabled) {
				ts_flags |=
					SOF_TIMESTAMPING_RX_HARDWARE | SOF_TIMESTAMPING_RX_SOFTWARE;
				warn_if_rx_hwtstamp_disabled(frame_type);
			}

			ret = setsockopt(socket_fd, SOL_SOCKET, SO_TIMESTAMPING, &ts_flags,
					 sizeof(ts_flags));
			if (ret)
				fprintf(stderr, "Failed to enable HW timestamping for %s: %s\n",
					stat_frame_type_to_string(frame_type), strerror(errno));
		}
	}

	/* Enable TX HW timestamping on the interface. Explicit opt-in, so fail loudly. */
	if (config_class_tx_timestamp_enabled(frame_type)) {
		ret = enable_hw_tx_timestamping(app_config.classes[frame_type].interface);
		if (ret) {
			fprintf(stderr, "Failed to enable TX HW timestamping for %s!\n",
				stat_frame_type_to_string(frame_type));
			goto err_filter;
		}
	}

	/* Enable SO_TXTIME */
	if (!app_config.classes[frame_type].tx_time_enabled)
		goto out;

	sk_txtime.clockid = CLOCK_TAI; /* For hardware offload CLOCK_TAI is mandatory */
	sk_txtime.flags = 0;           /* No error reporting */
	ret = setsockopt(socket_fd, SOL_SOCKET, SO_TXTIME, &sk_txtime, sizeof(sk_txtime));
	if (ret) {
		perror("setsockopt() failed");
		goto err_filter;
	}

out:
	return socket_fd;

err_filter:
	close(socket_fd);
	return -errno;
}

int create_tsn_high_socket(struct thread_context __unused *ctx)
{
	/* Adjust filter: VLAN TCI */
	tsn_high_frame_filter[3].k = app_config.classes[TSN_HIGH_FRAME_TYPE].vid |
				     app_config.classes[TSN_HIGH_FRAME_TYPE].pcp << VLAN_PCP_SHIFT;

	return create_socket(TSN_HIGH_FRAME_TYPE, tsn_high_frame_filter,
			     ARRAY_SIZE(tsn_high_frame_filter));
}

int create_tsn_low_socket(struct thread_context __unused *ctx)
{
	/* Adjust filter: VLAN TCI */
	tsn_low_frame_filter[3].k = app_config.classes[TSN_LOW_FRAME_TYPE].vid |
				    app_config.classes[TSN_LOW_FRAME_TYPE].pcp << VLAN_PCP_SHIFT;

	return create_socket(TSN_LOW_FRAME_TYPE, tsn_low_frame_filter,
			     ARRAY_SIZE(tsn_low_frame_filter));
}

int create_rtc_socket(struct thread_context __unused *ctx)
{
	/* Adjust filter: VLAN TCI */
	rtc_frame_filter[3].k = app_config.classes[RTC_FRAME_TYPE].vid |
				app_config.classes[RTC_FRAME_TYPE].pcp << VLAN_PCP_SHIFT;

	return create_socket(RTC_FRAME_TYPE, rtc_frame_filter, ARRAY_SIZE(rtc_frame_filter));
}

int create_rta_socket(struct thread_context __unused *ctx)
{
	/* Adjust filter: VLAN TCI */
	rta_frame_filter[3].k = app_config.classes[RTA_FRAME_TYPE].vid |
				app_config.classes[RTA_FRAME_TYPE].pcp << VLAN_PCP_SHIFT;

	return create_socket(RTA_FRAME_TYPE, rta_frame_filter, ARRAY_SIZE(rta_frame_filter));
}

int create_dcp_socket(struct thread_context __unused *ctx)
{
	/* Adjust filter: VLAN TCI */
	dcp_frame_filter[3].k = app_config.classes[DCP_FRAME_TYPE].vid |
				app_config.classes[DCP_FRAME_TYPE].pcp << VLAN_PCP_SHIFT;

	return create_socket(DCP_FRAME_TYPE, dcp_frame_filter, ARRAY_SIZE(dcp_frame_filter));
}

int create_lldp_socket(struct thread_context __unused *ctx)
{
	return create_socket(LLDP_FRAME_TYPE, lldp_frame_filter, ARRAY_SIZE(lldp_frame_filter));
}

int create_generic_l2_socket(struct thread_context __unused *ctx)
{
	/* Adjust filter: EtherType and VLAN TCI */
	generic_l2_frame_filter[1].k = app_config.classes[GENERICL2_FRAME_TYPE].ether_type;
	generic_l2_frame_filter[3].k = app_config.classes[GENERICL2_FRAME_TYPE].vid |
				       app_config.classes[GENERICL2_FRAME_TYPE].pcp
					       << VLAN_PCP_SHIFT;

	return create_socket(GENERICL2_FRAME_TYPE, generic_l2_frame_filter,
			     ARRAY_SIZE(generic_l2_frame_filter));
}

int create_ethercat_socket(struct thread_context __unused *ctx)
{
	return create_socket(GENERICL2_FRAME_TYPE, ethercat_frame_filter,
			     ARRAY_SIZE(ethercat_frame_filter));
}

static int dns_lookup(const char *host, const char *port, struct sockaddr_storage *addr,
		      socklen_t *addr_len, int *socket_fd)
{
	struct addrinfo *sa_head, *sa, hints;
	int ret, sock;

	memset(&hints, 0, sizeof(hints));
	hints.ai_socktype = SOCK_DGRAM;
	hints.ai_family = PF_UNSPEC;
	hints.ai_flags = AI_ADDRCONFIG;

	ret = getaddrinfo(host, port, &hints, &sa_head);
	if (ret) {
		fprintf(stderr, "getaddrinfo() for host '%s' failed: %s!\n", host,
			gai_strerror(ret));
		ret = -EINVAL;
		goto err_addrinfo;
	}

	for (sa = sa_head; sa != NULL; sa = sa->ai_next) {
		sock = socket(sa->ai_family, sa->ai_socktype, sa->ai_protocol);
		if (sock < 0) {
			perror("socket() failed");
			continue;
		}

		if (socket_fd)
			*socket_fd = sock;
		else
			close(sock);

		if (addr)
			memcpy(addr, sa->ai_addr, sa->ai_addrlen);
		if (addr_len)
			*addr_len = sa->ai_addrlen;
		break;
	}

	if (!sa) {
		fprintf(stderr, "No DNS record for host %s at %s found!\n", host, port);
		ret = -EINVAL;
		goto err_dns;
	}

	ret = 0;

err_dns:
	freeaddrinfo(sa_head);
err_addrinfo:
	return ret;
}

int create_udp_socket(const char *udp_destination, const char *udp_source, const char *udp_port,
		      int socket_priority, struct sockaddr_storage *destination,
		      socklen_t *dest_len)
{
	struct sockaddr_storage source;
	int ret, socket_fd = -1;
	socklen_t socklen;

	ret = dns_lookup(udp_destination, udp_port, destination, dest_len, NULL);
	if (ret)
		goto err_dns1;

	ret = dns_lookup(udp_source, udp_port, &source, &socklen, &socket_fd);
	if (ret)
		goto err_dns2;

	ret = bind(socket_fd, (const struct sockaddr *)&source, socklen);
	if (ret) {
		ret = -errno;
		perror("bind() failed");
		goto err_bind;
	}

	ret = setsockopt(socket_fd, SOL_SOCKET, SO_PRIORITY, &socket_priority,
			 sizeof(socket_priority));
	if (ret) {
		ret = -errno;
		perror("setsockopt() failed");
		goto err_prio;
	}

	/* Mark socket as non-blocking */
	ret = mark_socket_non_blocking(socket_fd);
	if (ret) {
		fprintf(stderr, "Failed to mark UDP socket as non-blocking!\n");
		goto err_nonblocking;
	}

	return socket_fd;

err_nonblocking:
err_prio:
err_bind:
	close(socket_fd);
err_dns2:
err_dns1:
	return ret;
}

int create_udp_cl_socket(const char *udp_destination, const char *udp_port,
			 struct sockaddr_storage *destination, socklen_t *dest_len)
{
	int ret, socket = -1;

	ret = dns_lookup(udp_destination, udp_port, destination, dest_len, &socket);
	if (ret)
		goto err;

	return socket;

err:
	return ret;
}
