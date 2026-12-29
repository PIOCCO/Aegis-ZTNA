# AegisZTNA Architecture & Design Specification

AegisZTNA is an enterprise-grade Zero Trust Network Access (ZTNA) platform engineered in Go for Linux, implementing mutual TLS (mTLS) 1.3 cryptographic identity verification, attribute-based policy enforcement, dynamic gateway lifecycle management, and a dedicated Layer-3 VPN packet tunneling data plane.

---

## 1. System Architecture

AegisZTNA strictly bifurcates network access into two distinct architectural planes:

1. **Secure Control Plane (HTTPS mTLS on TCP :8443)**: Authenticates client certificates against a trusted CA, extracts cryptographic SPIFFE identity attributes, evaluates authorization policies against a deny-by-default engine, manages gateway lifecycle states, and negotiates tunnel session credentials.
2. **High-Performance Data Plane (AEAD UDP on UDP :8444)**: Encapsulates and forwards Layer-3 IPv4 packets between Linux TUN interfaces (`/dev/net/tun`) and authenticated client endpoints using authenticated AES-256-GCM encryption with strict anti-spoofing validation.

```mermaid
flowchart TD
    subgraph Client ["Client Device (Linux / Host)"]
        CLI["AegisZTNA Client Binary"]
        CTUN["Client TUN Device (aegis-tun)"]
        CLI --- CTUN
    end

    subgraph Perimeter ["AegisZTNA Gateway Control Plane (:8443)"]
        GW["mTLS Control Plane Gateway"]
        LM["Gateway Lifecycle Manager"]
        IS["Identity Extraction & Validation"]
        POL["Deny-by-Default Policy Engine"]
        SM["Session Manager & IPAM Pool"]
        RS["Certificate Revocation Store"]

        GW -->|State Guard| LM
        GW -->|Verify Revocation| RS
        GW -->|Derive Verified Identity| IS
        GW -->|Evaluate Authorization| POL
        GW -->|Lease Virtual IP & Tunnel Key| SM
    end

    subgraph DataPlane ["AegisZTNA VPN Data Plane (:8444)"]
        TS["TunnelServer (UDP Dispatcher)"]
        GTUN["Gateway TUN Device (/dev/net/tun)"]
        AS["Anti-Spoofing Filter (Layer 3)"]
        AEAD["AES-256-GCM Decrypt / Authenticate"]

        TS --> AEAD
        AEAD --> AS
        AS --> GTUN
    end

    subgraph TargetNetwork ["Protected Corporate Subnet"]
        GTUN -->|Route / NAT| APP["Corporate Applications & Services"]
    end

    CLI -->|1. TLS 1.3 mTLS Session Request| GW
    CLI -.->|2. Encrypted Datagrams (UDP :8444)| TS
```

---

## 2. Core Components

### 2.1 Gateway Lifecycle Model
The gateway operates under a deterministic state machine that isolates operational health from network listeners:

- `PROVISIONING`: Bootstrapping certificates, initializing IPAM pools, and binding sockets. New client sessions are rejected.
- `RUNNING`: Fully operational. Authenticating mTLS clients, evaluating policies, and tunneling packets.
- `DRAINING`: Gateway maintenance or graceful shutdown initiated. Existing active tunnel sessions continue uninterrupted, but new session creation requests are immediately rejected with `HTTP 503 Service Unavailable`.
- `TERMINATING`: Listeners are halted, active tunnel sessions are flushed, and TUN devices are closed.
- `TERMINATED`: Gateway completely halted.
- `FAILED`: Unrecoverable system or networking fault.

```mermaid
stateDiagram-v2
    [*] --> PROVISIONING
    PROVISIONING --> RUNNING: Bootstrap Complete
    PROVISIONING --> FAILED: Socket/Cert Error
    RUNNING --> DRAINING: Maintenance / SIGTERM
    RUNNING --> TERMINATING: Immediate Shutdown
    RUNNING --> FAILED: Kernel / Panic Fault
    DRAINING --> TERMINATING: Drain Complete
    TERMINATING --> TERMINATED: Interface Closed
    FAILED --> TERMINATED: Cleanup
    TERMINATED --> [*]
```

### 2.2 Identity Management & Validation
- Cryptographically verified client identity extracted directly from verified X.509 leaf certificates (`*x509.Certificate`).
- SPIFFE SAN URIs conforming to `spiffe://aegisztna/tenants/{tenantID}/users/{userID}` and `.../devices/{deviceID}`.
- Zero trust invariant: client-supplied HTTP headers or query parameters are **never** trusted for identity derivation.
- Strict certificate validation checks: validity period (`NotBefore` / `NotAfter`), key usages (`ExtKeyUsageClientAuth`), serial number presence, SHA-256 fingerprinting, and trust domain matching (`spiffe://aegisztna/*`).
- Immediate revocation tracking via thread-safe `RevocationStore`.

### 2.3 Standalone Policy Engine (Deny-by-Default)
- Structured authorization engine operating independently from external databases.
- Evaluation criteria:
  - **Subject**: canonical ID, `user:{id}`, `tenant:{id}`, `team:{team}`, or wildcard `*`.
  - **Resource**: target resource name or glob pattern (e.g. `vpn-control`, `api/v1/*`).
  - **Action**: requested verb (e.g. `connect`, `read`, `write`, `*`).
- Invariants:
  1. **Deny-by-Default**: If no rule explicitly matches and allows the request, access is denied.
  2. **Explicit-Deny Precedence**: Any matching rule with `Effect: DENY` immediately halts evaluation and overrides any `ALLOW` rule regardless of priority.
  3. **Priority Ordering**: Rules evaluated in ascending numerical order (priority 10 evaluated before 100).

### 2.4 Session Management & Virtual IP Allocation (IPAM)
- CIDR-based virtual subnet allocator (default `10.8.0.0/24`).
- Reserves network address (`10.8.0.0`), broadcast address (`10.8.0.255`), and gateway address (`10.8.0.1`).
- Thread-safe IP lease assignment, collision prevention, and release.
- Ephemeral 32-byte symmetric AEAD tunnel keys generated via `crypto/rand` per session.
- Real-time revocation hook: revoking a certificate immediately terminates all associated tunnel sessions and reclaims leased virtual IPs.

### 2.5 Linux VPN Data Plane (TUN Interface & Packet Tunnel)
- **Linux TUN Interface**: Uses `/dev/net/tun` with `IFF_TUN | IFF_NO_PI` for raw Layer-3 IP packet access.
- **Portability**: Uses Go build tags (`//go:build linux` vs `//go:build !linux`) enabling seamless testability on non-Linux development environments (Windows/macOS) while compiling directly to native Linux kernel syscalls on production hosts.
- **AEAD Datagram Framing**:
  ```text
  +------------------+-------------------+--------------------+-------------------+-----------------------------------+
  | Magic (1B: 0xA1) | SessionIDLen (1B) | SessionID (N Bytes)| Nonce (12 Bytes)  | Ciphertext + Poly1305/GCM Tag (N) |
  +------------------+-------------------+--------------------+-------------------+-----------------------------------+
  ```
- **Zero Trust Anti-Spoofing Boundary**: The gateway inspects every decrypted IPv4 packet header before injection into the TUN interface. If `packet.SourceIP != session.VirtualIP`, the packet is dropped immediately.

---

## 3. End-to-End Connection Workflow

```mermaid
sequenceDiagram
    autonumber
    actor Client as AegisZTNA Client
    participant GW as Gateway Control Plane (:8443)
    participant RS as Revocation Store
    participant POL as Policy Engine
    participant SM as Session Manager / IPAM
    participant TS as TunnelServer (UDP :8444)
    participant TUN as Linux TUN (/dev/net/tun)

    Client->>GW: 1. TLS 1.3 Handshake (Client Certificate Presented)
    GW->>RS: 2. Validate Certificate Expiration & Revocation
    RS-->>GW: Certificate Valid
    GW->>POL: 3. Evaluate Access (Identity, Resource: vpn-control, Action: connect)
    POL-->>GW: Decision: ALLOW (pol-devops-vpn)
    GW->>SM: 4. Allocate Virtual IP (e.g. 10.8.0.2) & Generate 32B TunnelKey
    SM-->>GW: Session Credentials (ID, VirtualIP, GatewayIP, TunnelKey)
    GW-->>Client: 5. 200 OK JSON (SessionID, VirtualIP, GatewayIP, TunnelKey, TunnelEndpoint)

    Client->>TS: 6. Send Encrypted IPv4 Packet (AEAD UDP Datagram)
    TS->>SM: 7. Lookup Session by SessionID & Verify Active State
    TS->>TS: 8. Authenticate & Decrypt Payload (AES-256-GCM)
    TS->>TS: 9. Anti-Spoofing Check: Verify packet.SrcIP == session.VirtualIP
    TS->>TUN: 10. Inject Verified IPv4 Packet into Kernel TUN Device
    TUN-->>Target: 11. Kernel Routes Packet to Protected Resource
```
