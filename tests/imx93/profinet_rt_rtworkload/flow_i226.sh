#!/bin/bash
#
# Copyright (C) 2026 Linutronix GmbH
# Author Kurt Kanzenbach <kurt@linutronix.de>
#
# SPDX-License-Identifier: BSD-2-Clause
#
# Setup the Tx and Rx traffic flows for an x86 machine with Intel i226 acting as
# mirror for the imx93 PROFINET RT scenario with RT workload. The queue and Qbv
# layout matches the imx93 flow.sh.
#

set -e

source ../../lib/common.sh
source ../../lib/igc.sh

#
# Command line arguments.
#
INTERFACE=$1

[ -z $INTERFACE ] && INTERFACE="enp3s0"      # default: enp3s0
BASETIME=$(date '+%s000000000' -d '-30 sec') # default: now - 30s

load_kernel_modules

CYCLETIME_NS="1000000"
napi_defer_hard_irqs "${INTERFACE}" "${CYCLETIME_NS}"

igc_start "${INTERFACE}"

#
# Tx Assignment with Qbv and full hardware offload: 20% RT, 80% non-RT.
#
# Tx Q 0 - Everything else
# Tx Q 1 - RTC
#
tc qdisc replace dev ${INTERFACE} handle 100 parent root taprio num_tc 2 \
  map 0 0 0 0 0 0 0 1 0 0 0 0 0 0 0 0 \
  queues 1@0 1@1 \
  base-time ${BASETIME} \
  sched-entry S 0x02 200000 \
  sched-entry S 0x01 800000 \
  flags 0x02

#
# Rx Queues Assignment.
#
# Rx Q 0 - Everything else
# Rx Q 1 - RTC
#
RXQUEUES=(0 0 0 1 0 0 0 0 0 0)
igc_rx_queues_assign "${INTERFACE}" RXQUEUES

igc_end "${INTERFACE}"

setup_irqs "${INTERFACE}"

exit 0
