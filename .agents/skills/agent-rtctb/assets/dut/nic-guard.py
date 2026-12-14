#!/usr/bin/env python3
#
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (C) 2026 Intel Corporation
# Authors:
#   Hector Blanco Alcaine <hector.blanco.alcaine@intel.com>
#
# Installed on target DUTs at /usr/local/libexec/agent-rtctb-guard/nic-guard.py.
# Stateless PATH shim (ip, tc, ethtool, devlink, modprobe) and guarded NIC reset
# utility (agent-rtctb-reset-nic) invoked via sudo secure_path.
# Blocks mutating/reset/unload operations on:
#   1. Onboard LOM management NICs (see PROTECTED_DRIVERS / LOM_* below)
#   2. Any USB-attached Ethernet interface (USB dongles/docks)
#   3. Loopback and default-route management interfaces
#   4. Any non-network PCI device (class != 0x02*, protecting USB controllers/NVMe/bridges)
#
# This is a safety rail against accidentally cutting off the management link of a
# DUT, not a security boundary: the agent account has unrestricted sudo, so
# calling the real binaries by absolute path bypasses it.

import glob
import os
import re
import subprocess
import sys
import time

REAL_DIRS = ("/usr/sbin", "/sbin", "/usr/bin", "/bin")
BDF_RE = re.compile(r"^(?:([0-9a-fA-F]{4}):)?([0-9a-fA-F]{2}:[0-9a-fA-F]{2}\.[0-7])$")
SKIP_DRV_ENTRIES = {"module", "bind", "unbind", "new_id", "remove_id", "uevent"}

# Heuristic for the management NIC of a typical x86 board: the onboard PCH LAN
# controller, driven by e1000e (Intel vendor ID at PCI slot 00:1f.6). This covers
# the common case, not every board. The other rules (USB NICs, default-route NIC,
# non-network PCI devices, loopback) do not depend on it.
PROTECTED_DRIVERS = frozenset({"e1000e"})
LOM_VENDOR_ID = "0x8086"
LOM_SLOT_SUFFIX = ":00:1f.6"


def is_onboard_lom(driver: str, vendor: str, bdf: str) -> bool:
    if driver in PROTECTED_DRIVERS:
        return True
    return vendor == LOM_VENDOR_ID and bdf.endswith(LOM_SLOT_SUFFIX)


def read_sysfs(path: str) -> str:
    try:
        with open(path, encoding="utf-8") as fh:
            return fh.read().strip()
    except OSError:
        return ""


def write_sysfs(path: str, val: str) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(val)


def find_real_binary(name: str) -> str:
    for d in REAL_DIRS:
        candidate = os.path.join(d, name)
        if os.path.exists(candidate) and not os.path.samefile(candidate, __file__):
            return candidate
    sys.exit(f"agent-rtctb-guard: real binary for {name} not found")


def run_udev_settle(timeout_s: int = 10) -> None:
    for d in REAL_DIRS:
        udevadm = os.path.join(d, "udevadm")
        if os.path.exists(udevadm):
            subprocess.run(
                [udevadm, "settle", f"--timeout={timeout_s}"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )
            return


def normalize_bdf(token: str) -> str | None:
    m = BDF_RE.match(token.strip())
    if not m:
        return None
    domain = (m.group(1) or "0000").lower()
    return f"{domain}:{m.group(2).lower()}"


def default_route_ifaces() -> set[str]:
    mgmt = {"lo"}
    try:
        with open("/proc/net/route", encoding="utf-8") as fh:
            for line in fh:
                cols = line.strip().split()
                if len(cols) >= 2:
                    iface, dest, *_ = cols
                    if iface != "Iface" and dest == "00000000":
                        mgmt.add(iface)
    except OSError:
        pass
    return mgmt


def resolve_phys_ifaces(iface: str) -> list[str]:
    base, *_ = iface.split("@", maxsplit=1)
    net_dir = f"/sys/class/net/{base}"
    if not os.path.isdir(net_dir):
        if "." in base:
            parent, *_ = base.split(".", maxsplit=1)
            if os.path.isdir(f"/sys/class/net/{parent}"):
                return [parent]
        return []
    lowers = glob.glob(f"{net_dir}/lower_*")
    if lowers:
        return [os.path.basename(p).removeprefix("lower_") for p in lowers]
    return [base]


def check_iface_permitted(iface: str, mgmt_routes: set[str]) -> None:
    for phys in resolve_phys_ifaces(iface):
        if phys == "lo":
            sys.exit(f"agent-rtctb-guard REFUSED: '{iface}' resolves to loopback.")

        dev_link = f"/sys/class/net/{phys}/device"
        real_dev = os.path.realpath(dev_link) if os.path.islink(dev_link) else ""
        bdf = os.path.basename(real_dev).lower() if real_dev else ""

        subsys_link = f"{dev_link}/subsystem"
        subsys = (
            os.path.basename(os.path.realpath(subsys_link))
            if os.path.islink(subsys_link)
            else ""
        )

        drv_link = f"{dev_link}/driver"
        driver = (
            os.path.basename(os.path.realpath(drv_link))
            if os.path.islink(drv_link)
            else ""
        )
        vendor = read_sysfs(f"{dev_link}/vendor").lower()

        if subsys == "usb" or "/usb" in real_dev:
            sys.exit(
                f"agent-rtctb-guard REFUSED: '{iface}' ({phys}) is a USB management NIC."
            )

        if is_onboard_lom(driver, vendor, bdf):
            sys.exit(
                f"agent-rtctb-guard REFUSED: '{iface}' ({phys}) is an onboard LOM management NIC."
            )

        if phys in mgmt_routes:
            sys.exit(
                f"agent-rtctb-guard REFUSED: '{iface}' ({phys}) carries the default route."
            )


def check_pci_bdf_permitted(bdf: str, mgmt_routes: set[str]) -> str:
    dev_dir = f"/sys/bus/pci/devices/{bdf}"
    if not os.path.isdir(dev_dir):
        sys.exit(f"agent-rtctb-guard REFUSED: PCI device '{bdf}' does not exist.")

    pci_class = read_sysfs(f"{dev_dir}/class").lower()
    if not pci_class.startswith("0x02"):
        sys.exit(
            f"agent-rtctb-guard REFUSED: PCI '{bdf}' (class={pci_class or 'unknown'}) "
            "is not a network controller (0x02*)."
        )

    drv_link = f"{dev_dir}/driver"
    driver = (
        os.path.basename(os.path.realpath(drv_link)) if os.path.islink(drv_link) else ""
    )
    vendor = read_sysfs(f"{dev_dir}/vendor").lower()
    if is_onboard_lom(driver, vendor, bdf):
        sys.exit(
            f"agent-rtctb-guard REFUSED: PCI '{bdf}' is an onboard LOM management NIC."
        )

    for net_path in glob.glob(f"{dev_dir}/net/*"):
        check_iface_permitted(os.path.basename(net_path), mgmt_routes)

    return os.path.realpath(dev_dir)


def check_module_unload_permitted(mod_name: str, mgmt_routes: set[str]) -> list[str]:
    norm = mod_name.replace("-", "_")
    if norm in PROTECTED_DRIVERS:
        sys.exit(
            "agent-rtctb-guard REFUSED: Cannot unload management NIC module "
            f"'{norm}'."
        )

    mod_dir = f"/sys/module/{norm}"
    if not os.path.isdir(mod_dir):
        return []

    bound_dev_dirs: list[str] = []
    for drv_link in glob.glob(f"{mod_dir}/drivers/*"):
        if drv_link.startswith(f"{mod_dir}/drivers/usb:"):
            sys.exit(
                f"agent-rtctb-guard REFUSED: Module '{mod_name}' drives a USB interface."
            )
        drv_real = os.path.realpath(drv_link)
        for entry in os.listdir(drv_real):
            if entry in SKIP_DRV_ENTRIES:
                continue
            p = os.path.join(drv_real, entry)
            if os.path.islink(p):
                dev_real = os.path.realpath(p)
                bound_dev_dirs.append(dev_real)
                for net_path in glob.glob(f"{dev_real}/net/*"):
                    check_iface_permitted(os.path.basename(net_path), mgmt_routes)
    return bound_dev_dirs


def resolve_module_for_device(dev_dir: str, modprobe_bin: str) -> str:
    mod_link = f"{dev_dir}/driver/module"
    if os.path.islink(mod_link):
        mod_name = os.path.basename(os.path.realpath(mod_link))
        if not os.path.exists(f"/sys/module/{mod_name}/initstate"):
            sys.exit(
                f"Module '{mod_name}' is built into the kernel (=y); "
                "use '--mode driver' or '--mode pci'."
            )
        return mod_name

    if os.path.islink(f"{dev_dir}/driver"):
        drv_name = os.path.basename(os.path.realpath(f"{dev_dir}/driver"))
        sys.exit(
            f"Driver '{drv_name}' is built into the kernel (=y); "
            "use '--mode driver' or '--mode pci'."
        )

    modalias = read_sysfs(f"{dev_dir}/modalias")
    if modalias:
        res = subprocess.run(
            [modprobe_bin, "-R", modalias], capture_output=True, text=True, check=False
        )
        if res.returncode == 0 and res.stdout.strip():
            first_mod, *_ = res.stdout.strip().splitlines()
            return first_mod.strip()

    sys.exit(f"Cannot determine loadable kernel module for '{dev_dir}'.")


def current_netdev_for_dev(dev_dir: str, preferred: str | None = None) -> str | None:
    if not dev_dir:
        return (
            preferred
            if (preferred and os.path.isdir(f"/sys/class/net/{preferred}"))
            else None
        )
    nets = sorted(os.path.basename(p) for p in glob.glob(f"{dev_dir}/net/*"))
    if not nets:
        return None
    if preferred and preferred in nets:
        return preferred
    for n in nets:
        if read_sysfs(f"/sys/class/net/{n}/name_assign_type") != "1":
            return n
    return nets[0]


def wait_for_settled_netdev(
    dev_dir: str,
    expected_name: str | None,
    timeout_s: float = 10.0,
) -> tuple[str | None, str | None]:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if glob.glob(f"{dev_dir}/net/*"):
            break
        time.sleep(0.05)

    rem = max(1, int(deadline - time.monotonic()))
    run_udev_settle(timeout_s=rem)

    if expected_name:
        while time.monotonic() < deadline:
            if os.path.isdir(f"{dev_dir}/net/{expected_name}"):
                return expected_name, None
            run_udev_settle(timeout_s=1)
            time.sleep(0.1)
        actual = current_netdev_for_dev(dev_dir)
        if actual:
            return actual, (
                f"Expected interface '{expected_name}' did not reappear under {dev_dir}/net/ "
                f"within {timeout_s:.0f}s (settled as '{actual}')."
            )
        return (
            None,
            f"No netdev reappeared under {dev_dir}/net/ within {timeout_s:.0f}s "
            f"(expected '{expected_name}').",
        )

    last_seen: str | None = None
    while time.monotonic() < deadline:
        cur = current_netdev_for_dev(dev_dir)
        if cur:
            assign_type = read_sysfs(f"/sys/class/net/{cur}/name_assign_type")
            if assign_type in {"3", "4"} or cur == last_seen:
                return cur, None
            last_seen = cur
        time.sleep(0.2)

    actual = current_netdev_for_dev(dev_dir)
    if actual:
        return actual, None
    return None, f"No netdev registered under {dev_dir}/net/ within {timeout_s:.0f}s."


def bring_link_up(
    ip_bin: str, dev_dir: str, preferred_iface: str | None
) -> tuple[str | None, str | None]:
    last_err = "interface not found"
    for _ in range(3):
        cur_iface = current_netdev_for_dev(dev_dir, preferred_iface)
        if not cur_iface:
            time.sleep(0.2)
            continue
        res = subprocess.run(
            [ip_bin, "link", "set", "dev", cur_iface, "up"],
            capture_output=True,
            text=True,
            check=False,
        )
        if res.returncode == 0:
            return cur_iface, None
        last_err = res.stderr.strip() or f"ip exited {res.returncode}"
        run_udev_settle(timeout_s=2)
        time.sleep(0.2)
    cur_iface = current_netdev_for_dev(dev_dir, preferred_iface)
    return cur_iface, f"Failed to bring '{cur_iface or preferred_iface}' UP: {last_err}"


def clean_netdev_state(iface: str, ip_bin: str, tc_bin: str) -> None:
    for mode in ("xdp", "xdpgeneric", "xdpoffload"):
        subprocess.run(
            [ip_bin, "link", "set", "dev", iface, mode, "off"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
    for up in glob.glob(f"/sys/class/net/{iface}/upper_*"):
        up_iface = os.path.basename(up).removeprefix("upper_")
        subprocess.run(
            [ip_bin, "link", "del", "dev", up_iface],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
    for root_kind in ("root", "ingress"):
        subprocess.run(
            [tc_bin, "qdisc", "del", "dev", iface, root_kind],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )


def is_iface_admin_up(iface: str) -> bool:
    flags_hex = read_sysfs(f"/sys/class/net/{iface}/flags")
    try:
        return bool(int(flags_hex, 16) & 0x1)
    except ValueError:
        return False


def wait_for_carrier(
    dev_dir: str, preferred_iface: str | None, timeout_s: float = 5.0
) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        cur_iface = current_netdev_for_dev(dev_dir, preferred_iface)
        if cur_iface and (
            read_sysfs(f"/sys/class/net/{cur_iface}/carrier") == "1"
            or read_sysfs(f"/sys/class/net/{cur_iface}/operstate") == "up"
        ):
            return
        time.sleep(0.25)


def format_status(dev_dir: str, preferred_iface: str | None) -> str:
    cur_iface = (
        current_netdev_for_dev(dev_dir, preferred_iface) or preferred_iface or "unknown"
    )
    drv_link = f"/sys/class/net/{cur_iface}/device/driver"
    if not os.path.islink(drv_link) and dev_dir and os.path.islink(f"{dev_dir}/driver"):
        drv_link = f"{dev_dir}/driver"
    drv_name = (
        os.path.basename(os.path.realpath(drv_link))
        if os.path.islink(drv_link)
        else "unknown"
    )
    bdf_out = os.path.basename(dev_dir) if dev_dir else "virtual"
    state = read_sysfs(f"/sys/class/net/{cur_iface}/operstate") or "unknown"
    carrier = read_sysfs(f"/sys/class/net/{cur_iface}/carrier") or "?"
    speed = read_sysfs(f"/sys/class/net/{cur_iface}/speed") or "?"
    return (
        f"{cur_iface} driver={drv_name} dev={bdf_out} state={state} "
        f"carrier={carrier} speed={speed}Mb/s"
    )


def perform_reset(args: list[str]) -> None:
    if not args or len(args) > 2:
        sys.exit(
            "Usage: agent-rtctb-reset-nic <iface-or-bdf> [soft|adapter|driver|module|pci]"
        )

    target = args[0]
    mode = args[1] if len(args) == 2 else "soft"
    if mode not in {"soft", "adapter", "driver", "module", "pci"}:
        sys.exit(
            f"Unsupported reset mode '{mode}'. Choose: soft, adapter, driver, module, pci."
        )

    mgmt_routes = default_route_ifaces()
    ip_bin = find_real_binary("ip")
    tc_bin = find_real_binary("tc")
    ethtool_bin = find_real_binary("ethtool")
    modprobe_bin = find_real_binary("modprobe")

    bdf_norm = normalize_bdf(target)
    orig_iface: str | None = None
    dev_dir: str = ""

    if bdf_norm:
        dev_dir = check_pci_bdf_permitted(bdf_norm, mgmt_routes)
        orig_iface = current_netdev_for_dev(dev_dir)
    elif os.path.isdir(f"/sys/class/net/{target}"):
        if glob.glob(f"/sys/class/net/{target}/lower_*"):
            parents = resolve_phys_ifaces(target)
            sys.exit(
                f"Pass physical interface ({','.join(parents)}) "
                f"rather than virtual/VLAN '{target}'."
            )
        check_iface_permitted(target, mgmt_routes)
        orig_iface = target
        dev_link = f"/sys/class/net/{orig_iface}/device"
        if os.path.islink(dev_link):
            dev_dir = os.path.realpath(dev_link)
            subsys_link = f"{dev_dir}/subsystem"
            subsys = (
                os.path.basename(os.path.realpath(subsys_link))
                if os.path.islink(subsys_link)
                else ""
            )
            if subsys == "pci":
                check_pci_bdf_permitted(os.path.basename(dev_dir).lower(), mgmt_routes)
    else:
        sys.exit(
            f"agent-rtctb-reset-nic ERROR: Unknown interface or PCI BDF '{target}'."
        )

    if mode in {"soft", "adapter"} and not orig_iface:
        sys.exit(
            f"PCI device '{target}' currently has no bound netdev; "
            "rerun with '--mode driver', '--mode module', or '--mode pci'."
        )

    if orig_iface and mode != "module":
        clean_netdev_state(orig_iface, ip_bin, tc_bin)

    extra_note = ""
    errors: list[str] = []

    if mode == "soft":
        assert orig_iface is not None
        subprocess.run([ip_bin, "link", "set", "dev", orig_iface, "down"], check=False)
        time.sleep(0.5)
        _, up_err = bring_link_up(ip_bin, dev_dir, orig_iface)
        if up_err:
            errors.append(up_err)

    elif mode == "adapter":
        assert orig_iface is not None
        res = subprocess.run([ethtool_bin, "--reset", orig_iface, "all"], check=False)
        if res.returncode != 0:
            res2 = subprocess.run(
                [ethtool_bin, "--reset", orig_iface, "flags", "0xffffffff"], check=False
            )
            if res2.returncode != 0:
                _, _ = bring_link_up(ip_bin, dev_dir, orig_iface)
                sys.exit(
                    f"[{os.uname().nodename}] RESET FAILED (mode=adapter): "
                    "Driver rejected ethtool --reset; use '--mode driver' or "
                    f"'--mode module'. Status: {format_status(dev_dir, orig_iface)}"
                )
        subprocess.run([ip_bin, "link", "set", "dev", orig_iface, "down"], check=False)
        time.sleep(0.5)
        run_udev_settle(timeout_s=5)
        _, up_err = bring_link_up(ip_bin, dev_dir, orig_iface)
        if up_err:
            errors.append(up_err)

    elif mode in {"driver", "pci"}:
        if not dev_dir:
            sys.exit(
                f"Cannot perform '{mode}' reset on virtual device '{target}' "
                "without backing hardware device."
            )
        if orig_iface:
            subprocess.run(
                [ip_bin, "link", "set", "dev", orig_iface, "down"], check=False
            )

        dev_id = os.path.basename(dev_dir)
        subsys = os.path.basename(os.path.realpath(f"{dev_dir}/subsystem"))

        if mode == "pci":
            if subsys != "pci" or not os.path.exists(f"{dev_dir}/reset"):
                if orig_iface:
                    _, _ = bring_link_up(ip_bin, dev_dir, orig_iface)
                sys.exit(
                    f"Device '{dev_id}' (subsystem={subsys}) does not support PCIe FLR (/reset)."
                )
            write_sysfs(f"{dev_dir}/reset", "1")
            time.sleep(0.5)

        drv_link = f"{dev_dir}/driver"
        if os.path.islink(drv_link):
            drv_dir = os.path.realpath(drv_link)
            write_sysfs(f"{drv_dir}/unbind", dev_id)
            time.sleep(0.5)
            write_sysfs(f"{drv_dir}/bind", dev_id)
        else:
            write_sysfs(f"/sys/bus/{subsys}/drivers_probe", dev_id)

        settled_iface, settle_err = wait_for_settled_netdev(
            dev_dir, orig_iface, timeout_s=10.0
        )
        if settle_err:
            errors.append(settle_err)
        if settled_iface:
            _, up_err = bring_link_up(ip_bin, dev_dir, orig_iface or settled_iface)
            if up_err:
                errors.append(up_err)

    elif mode == "module":
        if not dev_dir:
            sys.exit(
                f"Cannot perform 'module' reset on virtual device '{target}' "
                "without backing hardware device."
            )
        mod_name = resolve_module_for_device(dev_dir, modprobe_bin)
        sibling_dev_dirs = check_module_unload_permitted(mod_name, mgmt_routes)

        restore_up_devs: dict[str, str | None] = {dev_dir: orig_iface}
        for s_dev in sibling_dev_dirs:
            s_orig = current_netdev_for_dev(s_dev)
            if s_orig:
                if is_iface_admin_up(s_orig):
                    restore_up_devs[s_dev] = s_orig
                clean_netdev_state(s_orig, ip_bin, tc_bin)
                subprocess.run(
                    [ip_bin, "link", "set", "dev", s_orig, "down"], check=False
                )

        if os.path.isdir(f"/sys/module/{mod_name}"):
            rm_res = subprocess.run(
                [modprobe_bin, "-r", mod_name],
                capture_output=True,
                text=True,
                check=False,
            )
            if rm_res.returncode != 0:
                for r_dev, r_name in restore_up_devs.items():
                    _, _ = bring_link_up(ip_bin, r_dev, r_name)
                refcnt = read_sysfs(f"/sys/module/{mod_name}/refcnt")
                holders = (
                    ",".join(sorted(os.listdir(f"/sys/module/{mod_name}/holders")))
                    if os.path.isdir(f"/sys/module/{mod_name}/holders")
                    else "none"
                )
                sys.exit(
                    f"modprobe -r {mod_name} failed (refcnt={refcnt or '?'}, holders={holders}): "
                    f"{rm_res.stderr.strip()} | Status: {format_status(dev_dir, orig_iface)}"
                )
            time.sleep(0.5)

        ins_res = subprocess.run(
            [modprobe_bin, mod_name], capture_output=True, text=True, check=False
        )
        if ins_res.returncode != 0:
            sys.exit(f"modprobe {mod_name} failed: {ins_res.stderr.strip()}")

        for r_dev, r_expected in restore_up_devs.items():
            s_iface, s_err = wait_for_settled_netdev(r_dev, r_expected, timeout_s=10.0)
            if s_err and r_dev == dev_dir:
                errors.append(s_err)
            if s_iface:
                _, up_err = bring_link_up(ip_bin, r_dev, r_expected or s_iface)
                if up_err and r_dev == dev_dir:
                    errors.append(up_err)

        extra_note = (
            f" module={mod_name} (ports_reprobed={max(1, len(sibling_dev_dirs))})"
        )

    wait_for_carrier(dev_dir, orig_iface, timeout_s=5.0)
    status_str = format_status(dev_dir, orig_iface)

    if errors:
        sys.exit(
            f"[{os.uname().nodename}] RESET ERROR (mode={mode}): "
            f"{' | '.join(errors)} | Final: {status_str}{extra_note}"
        )

    print(f"[{os.uname().nodename}] RESET OK (mode={mode}): {status_str}{extra_note}")


def extract_mutated_ifaces(tool: str, args: list[str]) -> list[str]:
    if tool == "tc":
        if any(tok in {"show", "list", "monitor"} for tok in args):
            return []
        targets = []
        it = iter(args)
        for tok in it:
            if tok == "dev":
                nxt = next(it, None)
                if nxt:
                    targets.append(nxt)
        return targets

    if tool == "ethtool":
        mut_flags = {
            "-s",
            "-G",
            "-A",
            "-K",
            "-L",
            "-C",
            "-X",
            "-N",
            "-U",
            "-P",
            "-E",
            "-f",
            "-W",
            "-t",
        }
        is_mut = any(
            tok in mut_flags or tok.startswith(("--set-", "--change", "--reset"))
            for tok in args
        )
        if not is_mut:
            return []
        return [
            tok
            for tok in args
            if not tok.startswith("-") and os.path.exists(f"/sys/class/net/{tok}")
        ]

    if tool == "ip":
        mut_verbs = {"add", "del", "delete", "set", "replace", "change", "flush", "xdp"}
        if not any(tok in mut_verbs for tok in args):
            return []
        targets = []
        it = iter(args)
        for tok in it:
            if tok in {"dev", "link"}:
                nxt = next(it, None)
                if nxt:
                    targets.append(nxt)
        it2 = iter(args)
        for tok in it2:
            if tok == "set":
                nxt = next(it2, None)
                if nxt and nxt != "dev" and not nxt.startswith("-"):
                    targets.append(nxt)
        return targets

    return []


def check_devlink_args(args: list[str], mgmt_routes: set[str]) -> None:
    if not any(tok in {"reload", "eswitch", "flash"} for tok in args):
        return
    for tok in args:
        if tok.startswith("pci/"):
            bdf = normalize_bdf(tok.removeprefix("pci/"))
            if bdf:
                check_pci_bdf_permitted(bdf, mgmt_routes)


def check_modprobe_args(args: list[str], mgmt_routes: set[str]) -> None:
    if not any(tok in {"-r", "--remove"} for tok in args):
        return
    for tok in args:
        if not tok.startswith("-"):
            check_module_unload_permitted(tok, mgmt_routes)


def main() -> None:
    prog, *args = sys.argv
    tool = os.path.basename(prog)
    if tool == "agent-rtctb-reset-nic":
        perform_reset(args)
        return

    real_bin = find_real_binary(tool)
    if tool == "devlink":
        check_devlink_args(args, default_route_ifaces())
    elif tool == "modprobe":
        check_modprobe_args(args, default_route_ifaces())
    else:
        targets = extract_mutated_ifaces(tool, args)
        if targets:
            mgmt_routes = default_route_ifaces()
            for iface in targets:
                check_iface_permitted(iface, mgmt_routes)
    os.execv(real_bin, [real_bin, *args])


if __name__ == "__main__":
    main()
