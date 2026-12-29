# Testing AegisZTNA

Tests fall into two categories. Never run `go test` or the release build under `sudo`
(root-owned build cache and artifacts, and `go` is usually not on root's `PATH`).

| Category | Needs | Command | What it covers |
|---|---|---|---|
| **Unprivileged** (default) | nothing | `go test ./...` | Policy, sessions, identity, crypto, packet parsing, and the full VPN data plane (real UDP, AEAD, anti-replay, anti-spoofing) over in-memory TUN devices (`vpn.MemoryDevice`). Runs on Linux, Windows, macOS. |
| **Privileged** (`-tags privileged`, Linux only) | `CAP_NET_ADMIN` | `scripts/test_privileged.sh` | Real kernel TUN interfaces: kernel→`Read`, `Write`→kernel, `Close` unblocking `Read`, a tunnel round trip through the kernel network stack, and the mTLS + VPN end-to-end test (`TestEndToEnd_ZTNA_mTLS_And_VPN_PacketTunnel`). |

## Why creating a TUN needs privilege

`/dev/net/tun` is normally world-accessible (`crw-rw-rw-`), so `open()` succeeds, but
`ioctl(TUNSETIFF)` that **creates** an interface needs `CAP_NET_ADMIN`; without it you
get `ioctl TUNSETIFF on <name>: operation not permitted`. A process can attach without
privilege only to a *persistent* TUN pre-created for its user
(`ip tuntap add dev aegis0 mode tun user <uid>`, as `scripts/setup_linux_tun.sh` does for
the gateway). Do not `chmod` the device node; that is not the gate and weakens the host.

## Unprivileged tests

```bash
go vet ./...
go test ./...                      # same on WSL2, a Linux VM, or Windows
go test -race ./internal/vpn       # needs CGO (gcc)
```

## Privileged tests

Only the compiled test binaries are elevated; `go`, the cache and outputs stay yours.

```bash
bash scripts/test_privileged.sh                       # prompts for sudo
AEGIS_TEST_EXEC="sudo -n" bash scripts/test_privileged.sh   # CI: fail fast, no prompt
# equivalent manual form:
go test -tags privileged -count=1 -exec sudo ./internal/vpn ./test \
  -run '^(TestLinuxTUN_|TestEndToEnd_ZTNA_mTLS_And_VPN_PacketTunnel$)'
```

Without privilege these tests **fail** with remediation text; they never skip.

Least-privilege alternative (no sudo at run time; needs an ext4/xfs path with xattr
support and a `/dev/net/tun` node that is not `0600`):

```bash
go test -c -tags privileged -o /tmp/vpn.test ./internal/vpn
sudo setcap cap_net_admin+ep /tmp/vpn.test
(cd internal/vpn && /tmp/vpn.test -test.run TestLinuxTUN_ -test.v)
```

### WSL2

* Work in the Linux filesystem (`~/src/...`), not `/mnt/c` (no xattrs, wrong file modes,
  slow). The `.sh` files need `chmod +x` if the tree came from a Windows zip.
* The WSL2 kernel ships `tun`; `/dev/net/tun` exists. Use `sudo` as above.

### Linux VM (e.g. Azure)

Same commands. In containers add `--cap-add NET_ADMIN --device /dev/net/tun`.
The gateway service gets `CAP_NET_ADMIN` from its systemd unit.

## Release build

```bash
./scripts/build_release.sh                       # vet, unprivileged tests, privileged tests, build
AEGIS_PRIVILEGED_TESTS=skip ./scripts/build_release.sh   # explicit opt-out; output is labelled not release-grade
```

Verify checksums from inside the artifact directory (paths in `SHA256SUMS` are relative):

```bash
(cd dist/linux-amd64 && sha256sum -c SHA256SUMS)
```

## Design note: `InboundInspector`

`ReadInbound`/`InjectOutbound` let a test play the OS network stack: `InjectOutbound`
emulates the OS emitting a packet (returned by `Device.Read`), `ReadInbound` observes what
the tunnel delivered via `Device.Write`. A kernel TUN fd is not a loopback, so
`linuxTUN` deliberately does not implement it; `MemoryDevice` does. Kernel behaviour is
tested with real sockets as the OS stack in `internal/vpn/device_linux_privileged_test.go`.
