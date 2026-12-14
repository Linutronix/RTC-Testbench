#!/usr/bin/env bash
#
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (C) 2026 Intel Corporation
# Authors:
#   Hector Blanco Alcaine <hector.blanco.alcaine@intel.com>
#
# Idempotent root installer executed on a target DUT (typically staged via agent-rtctb-setup-dut).

set -euo pipefail

AGENT_USER="${1:-agent-rtctb}"
RTPRIO="${2:-98}"
PUBKEY_FILE="${3:?missing authorized public key file path}"
BUNDLE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [[ "$(id -u)" -ne 0 ]]; then
  echo "ERROR: install-on-dut.sh must run as root (invoke via sudo)." >&2
  exit 1
fi

if [[ ! $AGENT_USER =~ ^[a-z_][a-z0-9_-]{0,31}$ ]]; then
  echo "ERROR: Invalid DUT username '${AGENT_USER}'." >&2
  exit 1
fi

if [[ ! $RTPRIO =~ ^[0-9]+$ ]] || ((RTPRIO < 1 || RTPRIO > 99)); then
  echo "ERROR: rtprio '${RTPRIO}' must be between 1 and 99." >&2
  exit 1
fi

for req in python3 visudo; do
  if ! command -v "$req" &>/dev/null; then
    echo "ERROR: Required command '${req}' is missing on $(hostname)." >&2
    exit 1
  fi
done

# nic-guard.py uses Python 3.10+ syntax; the compile() check below cannot detect that.
if ! python3 -c 'import sys; sys.exit(sys.version_info < (3, 10))'; then
  echo "ERROR: python3 >= 3.10 is required on $(hostname) for nic-guard.py." >&2
  exit 1
fi

PUBKEY_LINE="$(grep -vE '^[[:space:]]*(#|$)' "$PUBKEY_FILE" | head -n 1 || true)"
if [[ -z $PUBKEY_LINE || ! $PUBKEY_LINE =~ ^(ssh-|ecdsa-|sk-) ]]; then
  echo "ERROR: '${PUBKEY_FILE}' does not contain a valid OpenSSH public key." >&2
  exit 1
fi

# 1. Create dedicated unprivileged account & install SSH key idempotently
if ! id -u "$AGENT_USER" &>/dev/null; then
  useradd -m -s /bin/bash "$AGENT_USER"
fi
AGENT_HOME="$(getent passwd "$AGENT_USER" | cut -d: -f6)"
AGENT_GROUP="$(id -gn "$AGENT_USER")"

install -d -m 0700 -o "$AGENT_USER" -g "$AGENT_GROUP" "${AGENT_HOME}/.ssh"
touch "${AGENT_HOME}/.ssh/authorized_keys"
if ! grep -qxF "$PUBKEY_LINE" "${AGENT_HOME}/.ssh/authorized_keys"; then
  printf '%s\n' "$PUBKEY_LINE" >>"${AGENT_HOME}/.ssh/authorized_keys"
fi
chown "${AGENT_USER}:${AGENT_GROUP}" "${AGENT_HOME}/.ssh/authorized_keys"
chmod 0600 "${AGENT_HOME}/.ssh/authorized_keys"

# 2. Install PAM RT scheduling & memlock limits
sed -e "s/@AGENT_USER@/${AGENT_USER}/g" -e "s/@RTPRIO@/${RTPRIO}/g" \
  "${BUNDLE_DIR}/90-agent-rtctb.conf.in" >"/etc/security/limits.d/90-${AGENT_USER}.conf"
chmod 0644 "/etc/security/limits.d/90-${AGENT_USER}.conf"

# 3. Install stateless NIC guard & command shims
mkdir -p /usr/local/libexec/agent-rtctb-guard
install -m 0755 -o root -g root "${BUNDLE_DIR}/nic-guard.py" /usr/local/libexec/agent-rtctb-guard/nic-guard.py
python3 -B -c "import pathlib; compile(pathlib.Path('/usr/local/libexec/agent-rtctb-guard/nic-guard.py').read_text(), 'nic-guard.py', 'exec')"

for cmd in ip tc ethtool devlink modprobe agent-rtctb-reset-nic; do
  ln -sf /usr/local/libexec/agent-rtctb-guard/nic-guard.py "/usr/local/libexec/agent-rtctb-guard/${cmd}"
done

# 4. Validate sudoers in a staging file BEFORE activating in /etc/sudoers.d/
TMP_SUDOERS="$(mktemp "/tmp/sudoers.${AGENT_USER}.XXXXXX")"
sed -e "s/@AGENT_USER@/${AGENT_USER}/g" "${BUNDLE_DIR}/sudoers.agent-rtctb.in" >"$TMP_SUDOERS"
chmod 0440 "$TMP_SUDOERS"
chown root:root "$TMP_SUDOERS"
if ! visudo -cf "$TMP_SUDOERS" >/dev/null; then
  rm -f "$TMP_SUDOERS"
  echo "ERROR: visudo validation failed; /etc/sudoers.d/${AGENT_USER} was NOT modified." >&2
  exit 1
fi
mv "$TMP_SUDOERS" "/etc/sudoers.d/${AGENT_USER}"

MISSING_WARN=()
for opt_bin in rsync cmake gcc pkg-config; do
  command -v "$opt_bin" &>/dev/null || MISSING_WARN+=("$opt_bin")
done

echo "[$(hostname)] Provisioned DUT user='${AGENT_USER}' rtprio=${RTPRIO} guard=/usr/local/libexec/agent-rtctb-guard"
if [[ ${#MISSING_WARN[@]} -gt 0 ]]; then
  echo "[$(hostname)] NOTE: Install build/sync prerequisites before running sync/build: ${MISSING_WARN[*]}"
fi
