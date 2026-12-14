#!/usr/bin/env bash
#
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (C) 2026 Intel Corporation
# Authors:
#   Hector Blanco Alcaine <hector.blanco.alcaine@intel.com>
#
# Executed as root from a temporary staging file on target SUTs by `agent-rtctb sysinfo`.
# Collects hardware, CPU/power/RDT, RT kernel/procfs, 1s IRQ/NIC deltas, cgroup/slice
# placement (including realtime.slice), TSN/PTP state, kernel logs, and ftrace snapshots.

set -uo pipefail
exec </dev/null

OUT_STAGE="${1:?missing staging directory}"
ARCHIVE_PREFIX="${2:?missing archive path prefix}"
DATA_DIR="${OUT_STAGE}/extracted"

mkdir -p \
  "${DATA_DIR}/hardware" \
  "${DATA_DIR}/cpu-power-cache" \
  "${DATA_DIR}/kernel-rt-proc/irq-affinities" \
  "${DATA_DIR}/processes-cgroups" \
  "${DATA_DIR}/network-tsn-ptp/ifaces" \
  "${DATA_DIR}/network-tsn-ptp/ptp" \
  "${DATA_DIR}/tracing-logs/ftrace"

MISSING_TOOLS="${DATA_DIR}/00-MISSING-TOOLS.txt"
: >"${MISSING_TOOLS}"

run_cmd() {
  local out="$1"
  shift
  local bin="$1"
  if ! command -v "$bin" &>/dev/null; then
    echo "$bin" >>"${MISSING_TOOLS}"
    echo "[SKIPPED: '$bin' not installed on $(hostname)]" >"$out"
    return 0
  fi
  echo "# CMD: $* ($(date -Is))" >"$out"
  timeout --kill-after=3s 20s "$@" </dev/null >>"$out" 2>&1 || echo "# [EXIT: $?]" >>"$out"
}

read_file_safe() {
  if [[ -r $1 ]]; then
    timeout 5s cat "$1" </dev/null >"$2" 2>/dev/null || true
  fi
}

dump_cpu_power() {
  local p cpu_dir attr st
  for p in \
    /sys/devices/system/cpu/isolated \
    /sys/devices/system/cpu/nohz_full \
    /sys/devices/system/cpu/online \
    /sys/devices/system/cpu/offline \
    /sys/devices/system/cpu/smt/active \
    /sys/devices/system/cpu/smt/control \
    /sys/devices/system/cpu/intel_pstate/* \
    /sys/devices/system/cpu/intel_uncore_frequency/*/* \
    /sys/devices/system/cpu/cpuidle/*; do
    if [[ -f $p && -r $p ]]; then
      echo "=== $p === $(cat "$p" 2>/dev/null)"
    fi
  done >"${DATA_DIR}/cpu-power-cache/sysfs-cpu-global.txt"

  for cpu_dir in /sys/devices/system/cpu/cpu[0-9]*; do
    [[ -d $cpu_dir ]] || continue
    echo "### $(basename "$cpu_dir") ###"
    for attr in \
      cpufreq/scaling_governor \
      cpufreq/scaling_cur_freq \
      cpufreq/scaling_min_freq \
      cpufreq/scaling_max_freq \
      cpufreq/base_frequency \
      cpufreq/energy_performance_preference \
      power/pm_qos_resume_latency_us; do
      if [[ -r "$cpu_dir/$attr" ]]; then
        echo "  $attr = $(cat "$cpu_dir/$attr" 2>/dev/null)"
      fi
    done
    for st in "$cpu_dir"/cpuidle/state*; do
      [[ -d $st ]] || continue
      echo "  $(basename "$st") ($(cat "$st/name" 2>/dev/null)): disable=$(cat "$st/disable" 2>/dev/null) latency_us=$(cat "$st/latency" 2>/dev/null) usage=$(cat "$st/usage" 2>/dev/null)"
    done
  done >"${DATA_DIR}/cpu-power-cache/per-cpu-freq-cstates.txt"

  if [[ -d /sys/fs/resctrl/info ]]; then
    find /sys/fs/resctrl -maxdepth 3 -type f \( \
      -name 'schemata' -o -name 'cpus_list' -o -name 'tasks' -o -name 'mode' \
      -o -name 'cbm_mask' -o -name 'min_cbm_bits' -o -name 'num_closids' \
      \) -print -exec head -n 100 {} \; >"${DATA_DIR}/cpu-power-cache/resctrl-cat-mba.txt" 2>/dev/null || true
  fi

  local tz th
  for tz in /sys/class/thermal/thermal_zone*; do
    [[ -d $tz ]] || continue
    echo "$(basename "$tz"): type=$(cat "$tz/type" 2>/dev/null) temp=$(cat "$tz/temp" 2>/dev/null)"
  done >"${DATA_DIR}/cpu-power-cache/thermals-throttling.txt"
  for th in /sys/devices/system/cpu/cpu*/thermal_throttle/*_throttle_count; do
    if [[ -r $th ]]; then
      echo "$th = $(cat "$th" 2>/dev/null)" >>"${DATA_DIR}/cpu-power-cache/thermals-throttling.txt"
    fi
  done
}

dump_clocks_hugepages_rcu_wq() {
  local cs
  for cs in /sys/devices/system/clocksource/clocksource*; do
    [[ -d $cs ]] || continue
    echo "=== $cs ==="
    echo "available: $(cat "$cs/available_clocksource" 2>/dev/null)"
    echo "current:   $(cat "$cs/current_clocksource" 2>/dev/null)"
  done
  echo "=== Hugepages ==="
  head -n 5 /sys/kernel/mm/hugepages/*/* /sys/devices/system/node/node*/hugepages/*/* 2>/dev/null || true
  echo "=== Workqueue cpumasks ==="
  head -n 5 /sys/bus/workqueue/devices/*/cpumask 2>/dev/null || true
  echo "=== RCU parameters ==="
  head -n 5 /sys/module/rcutree/parameters/* 2>/dev/null || true
}

dump_irq_affinities() {
  local irq_dir irq_n aff eff act entry name
  for irq_dir in /proc/irq/[0-9]*; do
    [[ -d $irq_dir ]] || continue
    irq_n="$(basename "$irq_dir")"
    aff="$(cat "$irq_dir/smp_affinity_list" 2>/dev/null || true)"
    eff="$(cat "$irq_dir/effective_affinity_list" 2>/dev/null || true)"
    # Action names are the per-IRQ directories; skip the affinity/node/spurious attributes.
    act=""
    for entry in "$irq_dir"/*; do
      [[ -e $entry ]] || continue
      name="${entry##*/}"
      case "$name" in
      smp_affinity* | effective_affinity* | affinity_hint* | node* | spurious*) continue ;;
      esac
      act+="${name},"
    done
    printf "IRQ %-5s smp_affinity=%-12s effective=%-12s actions=%s\n" "$irq_n" "$aff" "$eff" "$act"
  done
}

dump_netdev_queues() {
  local dp="$1"
  local sf match rel
  echo "realpath_device=$(readlink -f "$dp/device" 2>/dev/null || true)"
  for sf in address mtu operstate carrier speed duplex tx_queue_len napi_defer_hard_irqs gro_flush_timeout queues/*/*_cpus; do
    for match in "$dp"/$sf; do
      if [[ -f $match && -r $match ]]; then
        rel="${match#"${dp}"/}"
        echo "${rel} = $(cat "$match" 2>/dev/null)"
      fi
    done
  done
}

dump_ptp_clocks() {
  local ptp
  for ptp in /sys/class/ptp/ptp*; do
    [[ -d $ptp ]] || continue
    echo "=== $(basename "$ptp") ==="
    head -n 5 "$ptp"/{clock_name,dev,max_adjustment,n_alarm,n_ext_ts,n_per_out,n_pins,pps_available} 2>/dev/null || true
  done
}

dump_summary() {
  local dp ifc drv bdf state spd phc rt
  # Mainline kernels have no /sys/kernel/realtime (only the out-of-tree RT patch set had it);
  # they advertise PREEMPT_RT in the version string instead.
  if [[ "$(cat /sys/kernel/realtime 2>/dev/null)" == "1" || "$(uname -v)" == *PREEMPT_RT* ]]; then
    rt="yes"
  else
    rt="no (non-RT kernel)"
  fi
  echo "================================================================================"
  echo "AGENT-RTCTB SYSINFO SUMMARY: $(hostname) ($(date -Is))"
  echo "================================================================================"
  echo "Kernel:            $(uname -r) ($(uname -v))"
  echo "PREEMPT_RT:        ${rt}"
  echo "Cmdline:           $(cat /proc/cmdline 2>/dev/null)"
  echo "Isolated CPUs:     $(cat /sys/devices/system/cpu/isolated 2>/dev/null || echo 'none')"
  echo "nohz_full CPUs:    $(cat /sys/devices/system/cpu/nohz_full 2>/dev/null || echo 'none')"
  echo "Clocksource:       $(cat /sys/devices/system/clocksource/clocksource0/current_clocksource 2>/dev/null)"
  echo "RT_GROUP_SCHED:    $(grep -E 'CONFIG_RT_GROUP_SCHED' "${DATA_DIR}/kernel-rt-proc/kernel-config.txt" 2>/dev/null || echo 'unknown') | rt_runtime_us=$(cat /proc/sys/kernel/sched_rt_runtime_us 2>/dev/null)"
  echo "systemd-run cgrp:  $(tr '\n' ' ' <"${DATA_DIR}/processes-cgroups/collector-self-cgroup.txt" 2>/dev/null)"
  echo "Active slices:     $(awk '/\.slice/ {printf "%s ", $1}' "${DATA_DIR}/processes-cgroups/systemd-slices.txt" 2>/dev/null)"
  echo "irqbalance:        $(systemctl is-active irqbalance 2>/dev/null || echo 'inactive')"
  echo ""
  echo "--- CPU Summary ---"
  grep -E '^(Architecture|Model name|CPU\(s\)|Thread\(s\) per core|Core\(s\) per socket|NUMA node)' "${DATA_DIR}/hardware/lscpu.txt" 2>/dev/null || true
  echo ""
  echo "--- Network Interfaces (Driver / BDF / Link / PHC) ---"
  for dp in /sys/class/net/*; do
    ifc="$(basename "$dp")"
    [[ $ifc == "lo" ]] && continue
    drv="$(basename "$(readlink -f "$dp/device/driver" 2>/dev/null || echo none)")"
    bdf="$(basename "$(readlink -f "$dp/device" 2>/dev/null || echo virtual)")"
    state="$(cat "$dp/operstate" 2>/dev/null || echo '?')"
    spd="$(cat "$dp/speed" 2>/dev/null || echo '?')"
    phc="$(grep -E 'PTP Hardware Clock:' "${DATA_DIR}/network-tsn-ptp/ifaces/${ifc}/ethtool-T-tstamp.txt" 2>/dev/null | awk '{print $NF}' || true)"
    printf "  %-16s driver=%-12s bdf=%-14s state=%-6s speed=%-6s phc=%s\n" "$ifc" "$drv" "$bdf" "$state" "$spd" "${phc:-none}"
  done
  echo ""
  echo "--- Active RT Threads (Top 25 by rtprio, including cgroup/slice) ---"
  head -n 28 "${DATA_DIR}/processes-cgroups/ps-threads-rt.txt" 2>/dev/null || true
  echo ""
  echo "--- Missing Optional Diagnostic Tools on This SUT ---"
  if [[ -s ${MISSING_TOOLS} ]]; then
    tr '\n' ' ' <"${MISSING_TOOLS}"
    echo ""
  else
    echo "None (all probed tools installed)"
  fi
}

# ------------------------------------------------------------------------------
# 1. Hardware, BIOS, CPUID, NUMA & PCIe
# ------------------------------------------------------------------------------
run_cmd "${DATA_DIR}/hardware/uname.txt" uname -a
run_cmd "${DATA_DIR}/hardware/hostnamectl.txt" hostnamectl
run_cmd "${DATA_DIR}/hardware/lscpu.txt" lscpu
run_cmd "${DATA_DIR}/hardware/lscpu-extended.txt" lscpu -e
run_cmd "${DATA_DIR}/hardware/numactl.txt" numactl --hardware
run_cmd "${DATA_DIR}/hardware/lstopo.txt" lstopo-no-graphics --of txt -v
run_cmd "${DATA_DIR}/hardware/dmidecode.txt" dmidecode
run_cmd "${DATA_DIR}/hardware/cpuid-decoded.txt" cpuid
run_cmd "${DATA_DIR}/hardware/cpuid-raw.txt" cpuid -r
run_cmd "${DATA_DIR}/hardware/lspci-tree.txt" lspci -tvnn
run_cmd "${DATA_DIR}/hardware/lspci-nnvvv.txt" lspci -nnvvv
run_cmd "${DATA_DIR}/hardware/lsusb-tree.txt" lsusb -t
run_cmd "${DATA_DIR}/hardware/lsusb.txt" lsusb -v
run_cmd "${DATA_DIR}/hardware/lsblk.txt" lsblk -f -m

# ------------------------------------------------------------------------------
# 2. CPU Frequency, C-States, DMA Latency Holders, Thermals & RDT/CAT
# ------------------------------------------------------------------------------
run_cmd "${DATA_DIR}/cpu-power-cache/cpupower-freq.txt" cpupower frequency-info
run_cmd "${DATA_DIR}/cpu-power-cache/cpupower-idle.txt" cpupower idle-info
run_cmd "${DATA_DIR}/cpu-power-cache/turbostat-1s.txt" turbostat --Summary --quiet --num_iterations 1 --interval 1
run_cmd "${DATA_DIR}/cpu-power-cache/cpu_dma_latency-holders.txt" lsof -n -P -b /dev/cpu_dma_latency
dump_cpu_power

# ------------------------------------------------------------------------------
# 3. Kernel Config, Procfs RT State & 1-Second IRQ/SoftIRQ/NIC Deltas
# ------------------------------------------------------------------------------
for f in cmdline version cpuinfo meminfo buddyinfo pagetypeinfo zoneinfo slabinfo mounts iomem ioports locks timer_list timers cgroups; do
  read_file_safe "/proc/${f}" "${DATA_DIR}/kernel-rt-proc/proc-${f}.txt"
done
read_file_safe /sys/kernel/realtime "${DATA_DIR}/kernel-rt-proc/sys-kernel-realtime.txt"

if [[ -r /proc/config.gz ]]; then
  zcat /proc/config.gz >"${DATA_DIR}/kernel-rt-proc/kernel-config.txt" 2>/dev/null || true
elif [[ -r "/boot/config-$(uname -r)" ]]; then
  cp "/boot/config-$(uname -r)" "${DATA_DIR}/kernel-rt-proc/kernel-config.txt" 2>/dev/null || true
fi

run_cmd "${DATA_DIR}/kernel-rt-proc/sysctl-all.txt" sysctl -a
run_cmd "${DATA_DIR}/kernel-rt-proc/lsmod.txt" lsmod

# modinfo for the kernel modules that actually drive the NICs on this SUT. Prefer the
# driver/module symlink; it is absent for some drivers, so fall back to the driver name.
declare -A modinfo_seen=()
for dp in /sys/class/net/*; do
  [[ -e "$dp/device/driver" ]] || continue
  if [[ -L "$dp/device/driver/module" ]]; then
    mod="$(basename "$(readlink -f "$dp/device/driver/module")")"
  else
    mod="$(basename "$(readlink -f "$dp/device/driver")")"
    mod="${mod//-/_}"
  fi
  [[ -n $mod && -d "/sys/module/${mod}" && -z ${modinfo_seen[$mod]:-} ]] || continue
  modinfo_seen[$mod]=1
  run_cmd "${DATA_DIR}/kernel-rt-proc/modinfo-${mod}.txt" modinfo "$mod"
done

dump_clocks_hugepages_rcu_wq >"${DATA_DIR}/kernel-rt-proc/clocks-hugepages-rcu-wq.txt"
dump_irq_affinities >"${DATA_DIR}/kernel-rt-proc/irq-affinities/irq-affinity-map.txt"

for pf in interrupts softirqs stat vmstat schedstat; do
  read_file_safe "/proc/${pf}" "${DATA_DIR}/kernel-rt-proc/proc-${pf}.t0.txt"
done
for dp in /sys/class/net/*; do
  ifc="$(basename "$dp")"
  [[ $ifc == "lo" ]] && continue
  mkdir -p "${DATA_DIR}/network-tsn-ptp/ifaces/${ifc}"
  run_cmd "${DATA_DIR}/network-tsn-ptp/ifaces/${ifc}/ethtool-S.t0.txt" ethtool -S "$ifc"
done

sleep 1

for pf in interrupts softirqs stat vmstat schedstat; do
  read_file_safe "/proc/${pf}" "${DATA_DIR}/kernel-rt-proc/proc-${pf}.t1_after_1s.txt"
done

# ------------------------------------------------------------------------------
# 4. Processes, RT Priorities, Systemd Slices (realtime.slice) & Cgroups
# ------------------------------------------------------------------------------
read_file_safe /proc/self/cgroup "${DATA_DIR}/processes-cgroups/collector-self-cgroup.txt"
run_cmd "${DATA_DIR}/processes-cgroups/ps-threads-rt.txt" \
  ps -eLo pid,tid,ppid,cls,rtprio,pri,nice,psr,pcpu,pmem,stat,wchan:24,cgroup:48,comm,args --sort=-rtprio,psr
run_cmd "${DATA_DIR}/processes-cgroups/ps-auxww.txt" ps auxww
run_cmd "${DATA_DIR}/processes-cgroups/systemctl-running.txt" systemctl list-units --type=service --state=running --no-pager
run_cmd "${DATA_DIR}/processes-cgroups/systemd-slices.txt" systemctl list-units --type=slice --all --no-pager
run_cmd "${DATA_DIR}/processes-cgroups/systemd-slice-props.txt" systemctl show system.slice user.slice realtime.slice --no-pager
run_cmd "${DATA_DIR}/processes-cgroups/irqbalance-status.txt" systemctl status irqbalance --no-pager
run_cmd "${DATA_DIR}/processes-cgroups/tuned-status.txt" tuned-adm active
run_cmd "${DATA_DIR}/processes-cgroups/systemd-cgls.txt" systemd-cgls --no-pager
run_cmd "${DATA_DIR}/processes-cgroups/systemd-cgtop.txt" systemd-cgtop -b -n 1

head -n 100 /etc/security/limits.conf /etc/security/limits.d/* >"${DATA_DIR}/processes-cgroups/pam-limits.txt" 2>/dev/null || true
find /sys/fs/cgroup -maxdepth 4 -type f \( \
  -name 'cgroup.controllers' -o -name 'cgroup.subtree_control' -o -name 'cgroup.type' \
  -o -name 'cpuset.cpus*' -o -name 'cpuset.mems*' \
  -o -name 'cpu.max' -o -name 'cpu.weight' -o -name 'cpu.rt_*' -o -name 'cpu.uclamp*' \
  -o -name 'irq.pressure' -o -name 'memory.max' -o -name 'memory.current' \
  \) -print -exec head -n 50 {} \; >"${DATA_DIR}/processes-cgroups/cgroup-hierarchy-configs.txt" 2>/dev/null || true

# ------------------------------------------------------------------------------
# 5. Network, TSN Qdiscs, eBPF/XDP, Per-NIC Ethtool & PTP/TAI
# ------------------------------------------------------------------------------
run_cmd "${DATA_DIR}/network-tsn-ptp/ip-addr.txt" ip -d -s addr show
run_cmd "${DATA_DIR}/network-tsn-ptp/ip-link.txt" ip -d -s link show
run_cmd "${DATA_DIR}/network-tsn-ptp/ip-route-all.txt" ip -d route show table all
run_cmd "${DATA_DIR}/network-tsn-ptp/ip-neigh.txt" ip -d neigh show
run_cmd "${DATA_DIR}/network-tsn-ptp/ss-sockets.txt" ss -tulnapx
run_cmd "${DATA_DIR}/network-tsn-ptp/bpftool-net.txt" bpftool net show
run_cmd "${DATA_DIR}/network-tsn-ptp/bpftool-prog.txt" bpftool prog show
run_cmd "${DATA_DIR}/network-tsn-ptp/bpftool-map.txt" bpftool map show

for nf in softnet_stat snmp netstat packet dev; do
  read_file_safe "/proc/net/${nf}" "${DATA_DIR}/network-tsn-ptp/proc-net-${nf}.txt"
done

for dp in /sys/class/net/*; do
  ifc="$(basename "$dp")"
  [[ $ifc == "lo" ]] && continue
  idir="${DATA_DIR}/network-tsn-ptp/ifaces/${ifc}"
  mkdir -p "$idir"

  run_cmd "${idir}/ethtool-base.txt" ethtool "$ifc"
  run_cmd "${idir}/ethtool-i-driver.txt" ethtool -i "$ifc"
  run_cmd "${idir}/ethtool-k-offload.txt" ethtool -k "$ifc"
  run_cmd "${idir}/ethtool-g-rings.txt" ethtool -g "$ifc"
  run_cmd "${idir}/ethtool-c-coalesce.txt" ethtool -c "$ifc"
  run_cmd "${idir}/ethtool-l-channels.txt" ethtool -l "$ifc"
  run_cmd "${idir}/ethtool-x-rss.txt" ethtool -x "$ifc"
  run_cmd "${idir}/ethtool-n-ntuple.txt" ethtool -n "$ifc"
  run_cmd "${idir}/ethtool-T-tstamp.txt" ethtool -T "$ifc"
  run_cmd "${idir}/ethtool-a-pause.txt" ethtool -a "$ifc"
  run_cmd "${idir}/ethtool-eee.txt" ethtool --show-eee "$ifc"
  run_cmd "${idir}/ethtool-mm-fpe.txt" ethtool --show-mm "$ifc"
  run_cmd "${idir}/ethtool-S.t1_after_1s.txt" ethtool -S "$ifc"

  run_cmd "${idir}/tc-qdisc.txt" tc -d -s qdisc show dev "$ifc"
  run_cmd "${idir}/tc-class.txt" tc -d -s class show dev "$ifc"
  run_cmd "${idir}/tc-filter-ingress.txt" tc -d -s filter show dev "$ifc" ingress
  run_cmd "${idir}/tc-filter-egress.txt" tc -d -s filter show dev "$ifc" egress

  dump_netdev_queues "$dp" >"${idir}/sysfs-netdev-queues.txt"
done

run_cmd "${DATA_DIR}/network-tsn-ptp/ptp/timedatectl.txt" timedatectl status
run_cmd "${DATA_DIR}/network-tsn-ptp/ptp/adjtimex.txt" adjtimex --print
run_cmd "${DATA_DIR}/network-tsn-ptp/ptp/pmc-status.txt" pmc -u -b 0 "GET CURRENT_DATA_SET" "GET TIME_STATUS_NP" "GET PORT_DATA_SET"
dump_ptp_clocks >"${DATA_DIR}/network-tsn-ptp/ptp/sysfs-ptp-clocks.txt"

# ------------------------------------------------------------------------------
# 6. Kernel Logs, Journal & Ftrace (Snapshot + Bounded 3s trace_pipe Sample)
# ------------------------------------------------------------------------------
run_cmd "${DATA_DIR}/tracing-logs/dmesg-T.txt" dmesg -T
run_cmd "${DATA_DIR}/tracing-logs/dmesg-raw.txt" dmesg
run_cmd "${DATA_DIR}/tracing-logs/journalctl-kernel.txt" journalctl -k -b --no-pager
run_cmd "${DATA_DIR}/tracing-logs/journalctl-boot-tail.txt" journalctl -b --no-pager -n 5000

TRACE_DIR=""
if [[ -r /sys/kernel/tracing/tracing_on ]]; then
  TRACE_DIR="/sys/kernel/tracing"
elif [[ -r /sys/kernel/debug/tracing/tracing_on ]]; then
  TRACE_DIR="/sys/kernel/debug/tracing"
fi

if [[ -n $TRACE_DIR ]]; then
  TRACING_ON="$(cat "${TRACE_DIR}/tracing_on" 2>/dev/null || echo 0)"
  CUR_TRACER="$(cat "${TRACE_DIR}/current_tracer" 2>/dev/null || echo nop)"
  SET_EVENT="$(cat "${TRACE_DIR}/set_event" 2>/dev/null || true)"

  for tf in tracing_on current_tracer set_event set_ftrace_filter tracing_cpumask buffer_size_kb buffer_total_size_kb trace_clock trace_options saved_cmdlines; do
    read_file_safe "${TRACE_DIR}/${tf}" "${DATA_DIR}/tracing-logs/ftrace/${tf}.txt"
  done
  head -n 50 "${TRACE_DIR}"/per_cpu/cpu*/stats >"${DATA_DIR}/tracing-logs/ftrace/per-cpu-stats.txt" 2>/dev/null || true
  head -n 50 "${TRACE_DIR}"/osnoise/* "${TRACE_DIR}"/hwlat_detector/* >"${DATA_DIR}/tracing-logs/ftrace/osnoise-hwlat-config.txt" 2>/dev/null || true

  timeout 10s head -c 67108864 "${TRACE_DIR}/trace" </dev/null >"${DATA_DIR}/tracing-logs/ftrace/trace-snapshot.txt" 2>/dev/null || true

  if [[ $TRACING_ON == "1" && ($CUR_TRACER != "nop" || -n $SET_EVENT) ]]; then
    timeout 3s head -c 33554432 "${TRACE_DIR}/trace_pipe" </dev/null >"${DATA_DIR}/tracing-logs/ftrace/trace_pipe-3s-sample.txt" 2>/dev/null || true
  else
    echo "Skipped live trace_pipe read: tracing_on=${TRACING_ON}, current_tracer=${CUR_TRACER}" \
      >"${DATA_DIR}/tracing-logs/ftrace/trace_pipe-skipped.txt"
  fi
fi

sort -u -o "${MISSING_TOOLS}" "${MISSING_TOOLS}"

# ------------------------------------------------------------------------------
# 7. Summary & Compressed Archive (.tar.zst or .tar.gz)
# ------------------------------------------------------------------------------
dump_summary >"${DATA_DIR}/00-SUMMARY.txt"

if command -v zstd &>/dev/null; then
  tar -C "${OUT_STAGE}" -I 'zstd -T0 -3' -cf "${ARCHIVE_PREFIX}.tar.zst" extracted
else
  tar -C "${OUT_STAGE}" -czf "${ARCHIVE_PREFIX}.tar.gz" extracted
fi

rm -rf "${DATA_DIR}"
