---
name: agent-rtctb
description: "Remote workflow for running RTC-Testbench (Real-Time Communication Testbench) scenarios on target hardware: discover configured SUTs over SSH, sync the current Git worktree, build on the targets, collect RT/TSN sysinfo diagnostics, reset test NICs safely, and run paired reference/mirror experiments. Use only when asked to run or debug a test scenario on target hardware."
allowed-tools: Bash(agent-rtctb *) Bash(*/agent-rtctb *) Read Grep Glob
---

<!--
SPDX-License-Identifier: BSD-2-Clause
Copyright (C) 2026 Intel Corporation
Authors:
  Hector Blanco Alcaine <hector.blanco.alcaine@intel.com>
-->

# Remote target hardware workflow (`agent-rtctb`)

Use `agent-rtctb` (`scripts/agent-rtctb` next to this file, or on `PATH`) to sync the current
worktree to target DUTs, build and run `RTC-Testbench` there, and bring results back. It adds
nothing to the repository checkout: results are stored under `agent-rtctb results-dir`.

Use it only when asked to run or debug a test scenario on target hardware. For builds, unit tests,
code changes and documentation work locally, follow `AGENTS.md` instead.

Full user documentation: `Documentation/agentic_coding.rst`.

## 1. One-time setup (the user normally does this)

- `agent-rtctb init [--link-skill <skills-dir>] [--link-bin <bin-dir>]` creates
  `${XDG_CONFIG_HOME:-~/.config}/agent-rtctb/config.env` from `assets/config.env.example` (never
  overwrites it), creates the results directory and optionally links this skill or the CLI.
- Host entries for the SUTs go to `~/.ssh/config` (see `assets/ssh_config.example`).
- `agent-rtctb setup-dut [--pubkey <key.pub>] [--agent-user agent-rtctb] [--rtprio 98] [--verify-alias <alias>] <admin@dut> [...]`
  provisions a DUT: unprivileged `agent-rtctb` user, PAM `rtprio`/`memlock` limits, management-NIC
  guard and sudoers. It needs admin credentials and gives the agent account unrestricted
  passwordless root on the DUT, so never run it unprompted: ask the user.
- The agent needs read access to the results directory (`agent-rtctb results-dir`). If reads there
  are denied, tell the user to add that directory to the agent's readable directories.

## 2. Host discovery and role selection

- Run `agent-rtctb list-hosts` first to see the configured SUT aliases and lab notes.
- Any configured SUT may act as reference or mirror depending on the physical cabling. **Ask the
  user which two hosts, test NICs and scenario/config to use if the prompt does not say.**

## 3. Subcommands

- **Collect target diagnostics (`sysinfo`):** `agent-rtctb sysinfo <sutA> [sutB ...]` writes
  `<results-dir>/sysinfo-<ts>/<host>/`.
  - Read `extracted/00-SUMMARY.txt` and `extracted/00-MISSING-TOOLS.txt` first, then selectively
    `Read` or `Grep` files under `hardware/`, `cpu-power-cache/`, `kernel-rt-proc/` (compare `.t0`
    and `.t1_after_1s`), `processes-cgroups/`, `network-tsn-ptp/` or `tracing-logs/`. Do not read
    the raw dumps wholesale.
  - Dumps contain hostnames, MAC addresses, serial numbers and process arguments. Keep them out of
    commits, issues and pull requests.
- **Recover or clean a test NIC (`reset-nic`):**
  `agent-rtctb reset-nic <sutA[,sutB]> <iface-or-bdf> [--mode soft|adapter|driver|module|pci] [--lock KEY|--no-lock]`.
  Never call `modprobe -r` or write to `/sys/bus/pci/.../{unbind,reset}` directly; always use
  `reset-nic`:
  - `--mode soft` (default): detach XDP, delete VLANs and `taprio`/`etf` qdiscs, bounce the link,
    wait for carrier.
  - `--mode adapter`: `soft` cleanup plus `ethtool --reset <iface> all`. Fails with a hint on
    drivers that do not support it (`igc`): use `driver` or `module` there.
  - `--mode driver`: single-port sysfs `unbind`/`bind` (safe when sibling ports on the same driver
    are busy).
  - `--mode module`: full `modprobe -r` plus `modprobe` of the backing module. It resets state for
    **all** ports bound to that driver on that SUT, so avoid it if a parallel run uses a sibling
    port.
  - `--mode pci`: PCIe FLR plus driver rebind (hung NIC firmware or DMA).
  - `driver`, `module` and `pci` probe the driver again, which discards `ethtool` settings (for
    example restricted advertised link modes) and queue configuration: apply them again afterwards.
  - A NIC guard on the DUT refuses USB NICs, the default-route NIC, onboard management NICs and
    non-network PCI devices.
- **Mirror the active worktree (`sync`):** `agent-rtctb sync <sutA> <sutB>` copies the current Git
  worktree to `<remote-worktree>/RTC-Testbench/` on the selected hosts (`.git`, `.claude`,
  `.agents` and build directories are excluded).
- **Compile on the targets (`build`):**
  `agent-rtctb build [--no-ctest] <sutA> <sutB> [-- <cmake-args>]` builds
  `<remote-worktree>/RTC-Testbench/build/{reference,mirror}` so `../../build/*` in `tests/` resolves.
  It configures `-DWITH_TESTS=OFF` when `cmocka` is missing on a SUT.
- **Run commands (`exec` / `run-pair`):**
  - `agent-rtctb exec <sutA[,sutB]> [--slice SLICE] [--timeout SEC] [--lock <nic-or-bdf>] -- <cmd>`
  - `agent-rtctb run-pair --ref-host <sutA> --mirror-host <sutB> [--slice SLICE] [--timeout SEC] [--lock <nic-or-bdf>] --mirror "<cmd>" --ref "<cmd>"`
  - Commands run as root on the DUT, in the synced worktree (created by `sync`, so run that
    first), with `build/` first in `PATH`. The command is passed as a single shell string, so quote
    it as one unit.
  - `run-pair` starts the mirror, waits briefly, runs the reference, and fetches both logs to
    `<results-dir>/<run-id>/{ref-<host>,mirror-<host>}/`. Keep the applications in the foreground:
    each command runs in a transient unit that ends with it, so the `tests/*/mirror.sh` and
    `ref.sh` wrappers, which background the application, do not work here. The testbench's own
    statistics go to the YAML `LogFile` (`/var/log/...` in `tests/`), which `run-pair` does not
    fetch: read it afterwards with `exec <host> -- cat <LogFile>`.
  - The YAML pins threads to CPUs. Where CPUs are isolated, the default `system.slice` excludes
    them and `pthread_create()` fails with `Invalid argument`: pass `--slice <slice>` for a slice
    that allows them (`systemctl show -p AllowedCPUs <slice>`), `Log` thread CPU included.
  - Without `ApplicationBaseStartTimeNS` the threads start 30 s after the program; use `0` to
    start at once (no PTP) or run longer. The applications do not stop by themselves: bound them
    with `timeout -s INT <s> reference -c ...`. The command's exit status (124 for `timeout`) is
    the one `agent-rtctb` returns. One-way figures need PTP; round-trip figures do not.
  - `--lock` takes a real non-blocking lock for `exec` and `reset-nic` only (reset-nic locks by
    default). A held lock fails at once with exit status 75 and a message. For `run-pair` the key
    just becomes part of the run directory name.
- **Locate results (`results-dir`):** `agent-rtctb results-dir` prints (and creates) the results
  directory for the current worktree.
