#!/usr/bin/env bash
set -euo pipefail

OUT_DIR="${1:-dist/linux-amd64}"

# Privileged (real kernel TUN) tests: "run" (default, required) or "skip".
# "skip" must be chosen explicitly and is reported loudly at the end.
PRIVILEGED_TESTS="${AEGIS_PRIVILEGED_TESTS:-run}"
case "${PRIVILEGED_TESTS}" in run | skip) ;; *)
  echo "[x] AEGIS_PRIVILEGED_TESTS must be 'run' or 'skip' (got '${PRIVILEGED_TESTS}')" >&2
  exit 2
  ;;
esac

echo "[*] Stage 1/4: go vet (default and privileged build tags)..."
go vet ./...
go vet -tags privileged ./...

echo "[*] Stage 2/4: unprivileged test suite (no root, no TUN)..."
go test -count=1 ./...

if [ "${PRIVILEGED_TESTS}" = "run" ]; then
  echo "[*] Stage 3/4: privileged TUN integration tests (only the test binaries are elevated)..."
  bash scripts/test_privileged.sh
else
  echo "[!] Stage 3/4: privileged TUN integration tests SKIPPED (AEGIS_PRIVILEGED_TESTS=skip)"
fi

echo "[*] Stage 4/4: building Linux amd64 binaries into ${OUT_DIR}..."
mkdir -p "${OUT_DIR}"
# Remove previous outputs so a failed build can never leave stale binaries/checksums behind.
rm -f "${OUT_DIR}/aegisztna-gateway" "${OUT_DIR}/aegisztna-client" "${OUT_DIR}/SHA256SUMS"
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o "${OUT_DIR}/aegisztna-gateway" ./cmd/gateway
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o "${OUT_DIR}/aegisztna-client" ./cmd/client

cp scripts/setup_linux_tun.sh "${OUT_DIR}/setup_linux_tun.sh"
cp deploy/systemd/aegisztna-gateway.service "${OUT_DIR}/aegisztna-gateway.service"
cp deploy/aegisztna/policies.example.json "${OUT_DIR}/policies.example.json"
cp deploy/aegisztna/gateway.env.example "${OUT_DIR}/gateway.env.example"

(cd "${OUT_DIR}" && sha256sum aegisztna-gateway aegisztna-client > SHA256SUMS)
# Paths in SHA256SUMS are relative to OUT_DIR (so they verify wherever the bundle is unpacked).
(cd "${OUT_DIR}" && sha256sum -c SHA256SUMS)

if [ "${PRIVILEGED_TESTS}" = "run" ]; then
  echo "[+] Release artifacts ready in ${OUT_DIR} (all test stages passed)"
else
  echo "[!] Release artifacts built in ${OUT_DIR} WITHOUT privileged TUN verification (not release-grade)"
fi
