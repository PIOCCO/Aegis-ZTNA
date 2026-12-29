#!/usr/bin/env bash
# Runs the privileged Linux TUN integration tests (build tag "privileged").
#
# Only the compiled test binaries are elevated (go test -exec); `go` itself, the
# build cache and all build outputs stay owned by the invoking user.
#
#   AEGIS_TEST_EXEC   elevation command (default: sudo when not root).
#                     Use "sudo -n" in CI so a missing password fails fast.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

if [ "$(uname -s)" != "Linux" ]; then
  echo "[x] privileged TUN tests require Linux (use WSL2 on Windows)" >&2
  exit 2
fi
if [ ! -c /dev/net/tun ]; then
  echo "[x] /dev/net/tun is missing (try: sudo modprobe tun)" >&2
  exit 2
fi

EXEC_ARGS=()
if [ "$(id -u)" -ne 0 ]; then
  ELEVATE="${AEGIS_TEST_EXEC:-sudo}"
  command -v "${ELEVATE%% *}" >/dev/null || { echo "[x] '${ELEVATE%% *}' not found; run as root or set AEGIS_TEST_EXEC" >&2; exit 2; }
  EXEC_ARGS=(-exec "${ELEVATE}")
fi

echo "[*] Privileged TUN tests (test binaries run via: ${EXEC_ARGS[*]:-<already root>})"
go test -tags privileged -count=1 -v "${EXEC_ARGS[@]}" \
  -run '^(TestLinuxTUN_|TestEndToEnd_ZTNA_mTLS_And_VPN_PacketTunnel$)' \
  ./internal/vpn ./test
echo "[+] Privileged TUN tests passed"
