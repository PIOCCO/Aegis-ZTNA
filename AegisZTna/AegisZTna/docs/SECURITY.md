# AegisZTNA Security Architecture & NIST SP 800-53 Rev 5 Mapping

---

## 1. Zero Trust Principles & Threat Mitigations

| Principle | Implementation in AegisZTNA | Threat Mitigated |
| :--- | :--- | :--- |
| **Verify Explicitly** | Mandatory mTLS 1.3 certificate verification, SAN URI parsing, CRL/OCSP revocation checks, real-time device posture evaluation. | Credential theft, identity spoofing, unauthorized lateral movement. |
| **Least Privilege Access** | RBAC/ABAC policy engine with explicit deny precedence and default-deny semantics. Scoped permissions. | Privilege escalation, excessive permissions. |
| **Assume Breach** | Continuous posture verification, strict tenant isolation in database queries, immutable SHA-256 state snapshots. | Data leakage between tenants, stealth infrastructure tampering. |
| **Defense in Depth** | Multi-tier network architecture (Public Ingress -> Private Gateway -> Private DB), NSGs, firewalls. | Perimeter penetration leading to database compromise. |

---

## 2. NIST SP 800-53 Revision 5 Control Mapping

> [!NOTE]
> Implementation of selected security controls supports compliance objectives but does not constitute formal certification without organizational accreditation.

| NIST Control Family | Control ID | Control Name | AegisZTNA Implementation |
| :--- | :--- | :--- | :--- |
| **Access Control (AC)** | **AC-2** | Account Management | Multi-tenant user provisioning, status lifecycle (`ACTIVE`, `DISABLED`), and role bindings in `internal/iam/service.go`. |
| | **AC-3** | Access Enforcement | Centralized Policy Decision Point (`internal/policy/pdp.go`) evaluating ABAC/RBAC rules with default-deny and explicit-deny precedence. |
| | **AC-6** | Least Privilege | Tenant-scoped roles and prevention of privilege escalation in `internal/iam/service.go`. Least-privilege Azure RBAC & Managed Identity assignments. |
| **Audit & Accountability (AU)** | **AU-2** | Event Logging | Structured audit events recorded on all authentication, authorization, posture, and admin operations (`internal/database/store.go`). |
| | **AU-3** | Content of Audit Records | Audit records capture timestamp, tenant ID, actor identity, client IP, certificate serial, action, status, and metadata. |
| | **AU-9** | Protection of Audit Information | Azure Blob Storage container WORM immutability policies (`azurerm_storage_container_immutability_policy` locked for compliance duration), SHA-256 integrity hashes. |
| | **AU-10** | Non-Repudiation | Cryptographic client certificate binding to requests and immutable before/after change records (`internal/forensic/recorder.go`). |
| **Identification & Authentication (IA)** | **IA-2** | Identification and Authentication | Mutual TLS (mTLS) with client certificates; SPIFFE SAN URI identity derivation (`internal/identity/certificate.go`). |
| | **IA-5** | Authenticator Management | Certificate Revocation Store (`internal/identity/revocation.go`) and cryptographically hashed session management (`internal/iam/session.go`). |
| | **IA-8** | Identification of Non-Person Entities | Device registration, endpoint telemetry evaluation, and device-to-user-to-tenant binding (`internal/device/service.go`). |
| **System & Communications Protection (SC)** | **SC-8** | Transmission Confidentiality and Integrity | Strict TLS 1.3 enforcement with modern cipher suites for all data in transit (`internal/gateway/server.go`). |
| | **SC-28** | Protection at Rest | Azure Blob Storage encryption at rest (with Entra ID RBAC and disabled shared keys) and database schema isolation (`infrastructure/terraform/modules/object-storage`). |
| **System & Information Integrity (SI)** | **SI-4** | System Monitoring | Real-time Azure Activity Log Alerts, Event Grid mutation events, and change diff detection (`internal/forensic/recorder.go`). |
| | **SI-7** | Software, Firmware, and Information Integrity | Cryptographic SHA-256 hashing of all resource state snapshots and configuration diffs. |

---

## 3. Sensitive Data Handling & Redaction

AegisZTNA enforces strict automated secret redaction during structural diffing (`internal/forensic/differ.go`). Any configuration attribute matching sensitive naming patterns (`password`, `secret`, `token`, `key`, `cert`, `credential`, `private`) is stripped from forensic diffs to prevent secret leakage in audit logs.
