# AegisZTNA Operational Runbook

This runbook provides step-by-step procedures for operators and cloud engineers managing AegisZTNA.

---

## 1. Initial Setup & Certificate Generation

To bootstrap a local or staging environment with an ephemeral Root CA and TLS keypairs:

```powershell
# Run gateway with auto-certificate generation
go run ./cmd/gateway -auto-certs -listen :8443
```

This creates:
- `certs/ca.crt`: Root Certificate Authority
- `certs/gateway.crt` & `certs/gateway.key`: TLS server certificate
- `certs/client.crt` & `certs/client.key`: Test client certificate with SPIFFE URIs

---

## 2. Connecting with the mTLS Client

Run the client to initiate an mTLS session:

```powershell
go run ./cmd/client -url https://127.0.0.1:8443/v1/session -ca certs/ca.crt -cert certs/client.crt -key certs/client.key
```

Expected output:
```text
HTTP 200 OK
Status:        authenticated
Message:       mTLS identity verified and session authorized
Canonical ID:  tenant-corp/user-101
Tenant ID:     tenant-corp
User ID:       user-101
Device ID:     dev-mac-01
```

---

## 3. Terraform Infrastructure Deployment

### Prerequisites
- Azure CLI (`az`) installed and authenticated (`az login`), or running on an Azure VM with a User-Assigned Managed Identity.
- Terraform >= 1.5.0 installed.

### Deploying Development Environment

```bash
cd infrastructure/terraform/environments/dev

# 1. Copy variables file and populate required Azure subscription & SSH key
cp terraform.tfvars.example terraform.tfvars
# Edit terraform.tfvars with subscription_id, resource_group_name, location, ssh_public_key, etc.

# 2. Initialize, format, and validate
terraform init
terraform fmt -recursive
terraform validate

# 3. Plan deployment
terraform plan -out=tfplan.binary

# 4. Apply changes
terraform apply tfplan.binary
```

---

## 4. Emergency Procedures

### 4.1 Immediate Certificate Revocation

When a device or private key is reported compromised:

1. Retrieve the certificate serial number from the audit log or device inventory:
   ```bash
   # Serial format is hexadecimal (e.g., 6ab06f2eaddbad16bb43abed40651952)
   ```
2. Revoke the serial number via the Revocation Store:
   ```go
   revStore.Revoke(serialNumber, "Lost or compromised device", "security-incident-team")
   ```
3. Future mTLS handshakes presenting this certificate fail immediately during the TLS handshake before reaching application logic.

### 4.2 Account Disabling

Disable compromised or departed user accounts immediately:
```go
iamSvc.DisableUser(tenantID, adminActorID, targetUserID)
```

---

## 5. Forensic Auditing & Incident Investigation

When an unauthorized change is reported in OCI:

1. **Query Resource History**:
   ```http
   GET /v1/audit/resources/ocid1.vcn.oc1.iad.amaaaaaa100/history
   Headers:
     X-Aegis-Tenant-ID: <tenantID>
   ```
2. **Compare Snapshots**:
   ```http
   GET /v1/audit/resources/ocid1.vcn.oc1.iad.amaaaaaa100/compare?before=snap-before-id&after=snap-after-id
   Headers:
     X-Aegis-Tenant-ID: <tenantID>
   ```
3. **Inspect Output**:
   The response returns granular attribute diffs showing exactly which rules were added, modified, or removed, along with the actor identity responsible for the mutation.
