# AegisZTNA

**AegisZTNA** is a production-grade Zero Trust Network Access (ZTNA) platform engineered in Go for Linux. It combines strict mutual TLS (mTLS) 1.3 cryptographic identity verification, dynamic gateway lifecycle orchestration, an independent deny-by-default policy engine, and a high-performance Layer-3 VPN packet tunneling data plane with real-time anti-spoofing enforcement.

---

## Key Features

1. **Strict Mutual TLS 1.3 Control Plane**:
   - Exposes hardened HTTPS endpoints requiring `tls.RequireAndVerifyClientCert`.
   - Validates client certificates against trusted root CAs and real-time revocation store.
   - Extracts strongly typed identities from SPIFFE SAN URIs (`spiffe://aegisztna/tenants/{tenantID}/users/{userID}`).
   - Defense-in-depth HTTP security headers (`HSTS`, `X-Content-Type-Options: nosniff`, `CSP`, `X-Frame-Options: DENY`), token-bucket rate limiting, structured audit logging, and panic recovery middleware.

2. **Deterministic Gateway Lifecycle Model**:
   - Explicit state machine: `PROVISIONING` -> `RUNNING` -> `DRAINING` -> `TERMINATING` -> `TERMINATED` (or `FAILED`).
   - Thread-safe state transitions, transition hooks, and graceful connection draining.
   - Rejects new session requests (`503 Service Unavailable`) when in `DRAINING` or `TERMINATING` states while flushing active tunnels.

3. **Independent Deny-by-Default Policy Engine**:
   - Lightweight authorization engine decoupling access decisions from external SQL stores.
   - Enforces default-deny semantics and explicit-deny precedence over allow rules.
   - Priority-based rule evaluation with pattern matching on subject, resource, and action.
   - Extensible adapter satisfying gateway access evaluation hooks.

4. **Dynamic Session Management & IPAM**:
   - Thread-safe CIDR virtual IP pool allocator (default `10.8.0.0/24`).
   - Reserves network, broadcast, and gateway addresses (`10.8.0.1`).
   - Issues ephemeral 32-byte symmetric AEAD tunnel keys per session.
   - Automated expiration sweeper and instant identity revocation propagation.

5. **Layer-3 Linux VPN Data Plane**:
   - Native Linux TUN interface management (`/dev/net/tun`) using `IFF_TUN | IFF_NO_PI` and 1420 MTU.
   - In-memory `MemoryDevice` (the TUN on non-Linux hosts, and the unprivileged test double on every platform) enabling data-plane tests without root.
   - Authenticated packet framing using standard AES-256-GCM AEAD over UDP.
   - Zero Trust anti-spoofing boundary: validates that incoming packet source IPs match allocated virtual IPs before injecting packets into the TUN interface.

---

## Directory Structure

```text
aegisztna/
├── cmd/
│   ├── client/                  # CLI client: mTLS session negotiation & VPN packet tunnel
│   └── gateway/                 # Gateway binary: mTLS Control Plane & VPN Data Plane
├── docs/
│   ├── ARCHITECTURE.md          # Architecture specification & sequence diagrams
│   ├── RUNBOOK.md               # Operational runbook & emergency procedures
│   └── SECURITY.md              # Security controls & NIST SP 800-53 Rev 5 mapping
├── infrastructure/
│   └── terraform/               # Modular Azure infrastructure configurations
├── internal/
│   ├── api/
│   │   ├── handlers/            # Decoupled HTTP handlers (health, status, session)
│   │   └── response/            # Standard JSON formatting & RFC 7807 problem details
│   ├── crypto/                  # X.509 CA & certificate issuance utilities
│   ├── database/                # Relational schema, models, and store
│   ├── device/                  # Device registry & posture evaluation service
│   ├── forensic/                # Before/after snapshot recorder & diff engine
│   ├── gateway/                 # mTLS 1.3 server, lifecycle manager, rate limiter
│   ├── iam/                     # Multi-tenant IAM, roles, sessions, OIDC verifier
│   ├── identity/                # SAN identity extraction, context, revocation store
│   ├── oci/                     # OCI workload identity & audit parser
│   ├── policy/                  # Independent policy engine (Engine, PDP, PEP)
│   ├── session/                 # Virtual IP allocator (IPAM) & session lifecycle
│   └── vpn/                     # Linux TUN driver, AEAD datagram crypto, packet routing
├── scripts/
│   └── setup_linux_tun.sh       # Linux network setup, routing, and iptables NAT
├── test/
│   ├── e2e_test.go              # End-to-end IAM & posture integration test
│   └── vpn_integration_test.go  # End-to-end mTLS session + VPN packet tunnel test
└── go.mod
```

---

## Running Automated Tests

Unprivileged suite (no root; runs on Linux, WSL2, Windows, macOS):

```bash
go test ./...
```

Privileged Linux TUN integration tests (real kernel interfaces; need `CAP_NET_ADMIN`,
only the test binaries run under `sudo`):

```bash
bash scripts/test_privileged.sh
```

See [docs/TESTING.md](docs/TESTING.md) for WSL2/VM details, privilege requirements and the release build.

Run specific subsystem tests:

```powershell
go test -v ./internal/gateway     # Gateway lifecycle & mTLS tests
go test -v ./internal/api/handlers # HTTP handlers (health, status, session)
go test -v ./internal/identity    # X.509 identity extraction & validation
go test -v ./internal/policy      # Independent policy engine tests
go test -v ./internal/session     # IPAM allocator & session manager tests
go test -v ./internal/vpn         # Linux TUN & data-plane packet tunneling tests
go test -v ./test                 # End-to-end IAM/posture test (mTLS+VPN packet-tunnel test is in the privileged suite on Linux)
```

---

## Quickstart & Verification

### 1. Start Gateway

Start the gateway with auto-generated test certificates:

```powershell
go run ./cmd/gateway -listen :8443 -tunnel :8444 -auto-certs
```

### 2. Connect Client & Establish VPN Tunnel

In a separate terminal, connect the client:

```powershell
go run ./cmd/client -url https://127.0.0.1:8443/v1/session -cert certs/client.crt -key certs/client.key -ca certs/ca.crt
```

The client will:
1. Complete a mutual TLS 1.3 handshake with the control plane.
2. Receive authorized session credentials (leased Virtual IP, Gateway VIP, and 32-byte AEAD Tunnel Key).
3. Establish the encrypted UDP packet tunnel and transmit an authenticated test packet.
