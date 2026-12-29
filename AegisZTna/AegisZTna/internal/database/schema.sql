-- AegisZTNA Multi-Tenant Relational Schema
-- Supports SQLite and PostgreSQL (ANSI SQL standard)

-- 1. Tenants Table
CREATE TABLE IF NOT EXISTS tenants (
    id VARCHAR(64) PRIMARY KEY,
    name VARCHAR(255) NOT NULL,
    description TEXT,
    status VARCHAR(32) NOT NULL DEFAULT 'ACTIVE', -- ACTIVE, SUSPENDED, DELETED
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_tenants_status ON tenants(status);

-- 2. Users Table (Tenant-scoped)
CREATE TABLE IF NOT EXISTS users (
    id VARCHAR(64) NOT NULL,
    tenant_id VARCHAR(64) NOT NULL,
    username VARCHAR(128) NOT NULL,
    email VARCHAR(255) NOT NULL,
    full_name VARCHAR(255),
    department VARCHAR(128),
    status VARCHAR(32) NOT NULL DEFAULT 'ACTIVE', -- ACTIVE, DISABLED, LOCKED
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (tenant_id, id),
    FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_users_tenant_email ON users(tenant_id, email);
CREATE UNIQUE INDEX IF NOT EXISTS uq_users_tenant_username ON users(tenant_id, username);

-- 3. Groups Table (Tenant-scoped)
CREATE TABLE IF NOT EXISTS groups (
    id VARCHAR(64) NOT NULL,
    tenant_id VARCHAR(64) NOT NULL,
    name VARCHAR(128) NOT NULL,
    description TEXT,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (tenant_id, id),
    FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_groups_tenant_name ON groups(tenant_id, name);

-- 4. User Group Memberships
CREATE TABLE IF NOT EXISTS user_group_memberships (
    tenant_id VARCHAR(64) NOT NULL,
    user_id VARCHAR(64) NOT NULL,
    group_id VARCHAR(64) NOT NULL,
    assigned_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (tenant_id, user_id, group_id),
    FOREIGN KEY (tenant_id, user_id) REFERENCES users(tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, group_id) REFERENCES groups(tenant_id, id) ON DELETE CASCADE
);

-- 5. Permissions Catalog (Global reference or Tenant-customizable)
CREATE TABLE IF NOT EXISTS permissions (
    id VARCHAR(64) PRIMARY KEY,
    name VARCHAR(128) NOT NULL UNIQUE,
    category VARCHAR(64) NOT NULL, -- IAM, POLICY, DEVICE, AUDIT, APPLICATION
    description TEXT
);

-- 6. Roles Table (Tenant-scoped)
CREATE TABLE IF NOT EXISTS roles (
    id VARCHAR(64) NOT NULL,
    tenant_id VARCHAR(64) NOT NULL,
    name VARCHAR(128) NOT NULL,
    description TEXT,
    is_system_role BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (tenant_id, id),
    FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_roles_tenant_name ON roles(tenant_id, name);

-- 7. Role Permission Bindings
CREATE TABLE IF NOT EXISTS role_permissions (
    tenant_id VARCHAR(64) NOT NULL,
    role_id VARCHAR(64) NOT NULL,
    permission_id VARCHAR(64) NOT NULL,
    PRIMARY KEY (tenant_id, role_id, permission_id),
    FOREIGN KEY (tenant_id, role_id) REFERENCES roles(tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (permission_id) REFERENCES permissions(id) ON DELETE CASCADE
);

-- 8. User Role Bindings
CREATE TABLE IF NOT EXISTS user_roles (
    tenant_id VARCHAR(64) NOT NULL,
    user_id VARCHAR(64) NOT NULL,
    role_id VARCHAR(64) NOT NULL,
    assigned_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (tenant_id, user_id, role_id),
    FOREIGN KEY (tenant_id, user_id) REFERENCES users(tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, role_id) REFERENCES roles(tenant_id, id) ON DELETE CASCADE
);

-- 9. Devices Table (Tenant-scoped)
CREATE TABLE IF NOT EXISTS devices (
    id VARCHAR(64) NOT NULL,
    tenant_id VARCHAR(64) NOT NULL,
    user_id VARCHAR(64),
    serial_number VARCHAR(128) NOT NULL,
    device_name VARCHAR(128) NOT NULL,
    os_type VARCHAR(64) NOT NULL, -- macOS, Windows, Linux, iOS, Android
    os_version VARCHAR(64) NOT NULL,
    disk_encrypted BOOLEAN NOT NULL DEFAULT FALSE,
    firewall_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    edr_active BOOLEAN NOT NULL DEFAULT FALSE,
    trust_score INTEGER NOT NULL DEFAULT 50, -- 0-100
    trust_status VARCHAR(32) NOT NULL DEFAULT 'PENDING', -- TRUSTED, UNTRUSTED, PENDING, COMPROMISED
    last_posture_check TIMESTAMP,
    registered_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (tenant_id, id),
    FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, user_id) REFERENCES users(tenant_id, id) ON DELETE SET NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_devices_tenant_serial ON devices(tenant_id, serial_number);

-- 10. Applications & Resources (Tenant-scoped)
CREATE TABLE IF NOT EXISTS applications (
    id VARCHAR(64) NOT NULL,
    tenant_id VARCHAR(64) NOT NULL,
    name VARCHAR(128) NOT NULL,
    endpoint_url VARCHAR(512) NOT NULL,
    required_trust_level VARCHAR(32) NOT NULL DEFAULT 'HIGH', -- LOW, MEDIUM, HIGH
    status VARCHAR(32) NOT NULL DEFAULT 'ACTIVE',
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (tenant_id, id),
    FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS resources (
    id VARCHAR(64) NOT NULL,
    tenant_id VARCHAR(64) NOT NULL,
    application_id VARCHAR(64) NOT NULL,
    resource_path VARCHAR(255) NOT NULL,
    action VARCHAR(32) NOT NULL, -- read, write, execute, admin
    description TEXT,
    PRIMARY KEY (tenant_id, id),
    FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, application_id) REFERENCES applications(tenant_id, id) ON DELETE CASCADE
);

-- 11. Policies & Versions (Tenant-scoped)
CREATE TABLE IF NOT EXISTS policies (
    id VARCHAR(64) NOT NULL,
    tenant_id VARCHAR(64) NOT NULL,
    name VARCHAR(128) NOT NULL,
    description TEXT,
    effect VARCHAR(16) NOT NULL, -- ALLOW, DENY
    priority INTEGER NOT NULL DEFAULT 100,
    current_version INTEGER NOT NULL DEFAULT 1,
    status VARCHAR(32) NOT NULL DEFAULT 'ACTIVE',
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (tenant_id, id),
    FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS policy_versions (
    tenant_id VARCHAR(64) NOT NULL,
    policy_id VARCHAR(64) NOT NULL,
    version INTEGER NOT NULL,
    rule_definition TEXT NOT NULL, -- JSON formatted rule payload
    created_by VARCHAR(64) NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (tenant_id, policy_id, version),
    FOREIGN KEY (tenant_id, policy_id) REFERENCES policies(tenant_id, id) ON DELETE CASCADE
);

-- 12. Sessions Table (Cryptographically indexed)
CREATE TABLE IF NOT EXISTS sessions (
    id VARCHAR(128) PRIMARY KEY, -- cryptographically random session token hash
    tenant_id VARCHAR(64) NOT NULL,
    user_id VARCHAR(64) NOT NULL,
    device_id VARCHAR(64),
    client_ip VARCHAR(64) NOT NULL,
    certificate_serial VARCHAR(128),
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at TIMESTAMP NOT NULL,
    revoked BOOLEAN NOT NULL DEFAULT FALSE,
    revocation_reason TEXT,
    FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, user_id) REFERENCES users(tenant_id, id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_sessions_tenant_user ON sessions(tenant_id, user_id);
CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions(expires_at);

-- 13. Audit & Logging Table
CREATE TABLE IF NOT EXISTS audit_events (
    id VARCHAR(64) PRIMARY KEY,
    tenant_id VARCHAR(64) NOT NULL,
    actor_id VARCHAR(64) NOT NULL,
    event_type VARCHAR(64) NOT NULL, -- AUTHENTICATION, AUTHORIZATION, ADMIN_CHANGE, POSTURE_CHANGE
    resource VARCHAR(255) NOT NULL,
    action VARCHAR(64) NOT NULL,
    status VARCHAR(32) NOT NULL, -- ALLOWED, DENIED, SUCCESS, FAILURE
    reason TEXT,
    ip_address VARCHAR(64),
    client_certificate_serial VARCHAR(128),
    metadata TEXT, -- JSON attributes
    timestamp TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_audit_tenant_time ON audit_events(tenant_id, timestamp);
CREATE INDEX IF NOT EXISTS idx_audit_actor ON audit_events(tenant_id, actor_id);

-- 14. OCI Resource Snapshots & Change Forensics
CREATE TABLE IF NOT EXISTS resource_snapshots (
    id VARCHAR(64) PRIMARY KEY,
    tenant_id VARCHAR(64) NOT NULL,
    resource_ocid VARCHAR(255) NOT NULL,
    resource_type VARCHAR(128) NOT NULL, -- VCN, Subnet, SecRule, NSG, Instance
    compartment_ocid VARCHAR(255) NOT NULL,
    configuration_json TEXT NOT NULL,
    sha256_hash VARCHAR(64) NOT NULL,
    storage_uri VARCHAR(512),
    snapshot_trigger VARCHAR(64) NOT NULL, -- TERRAFORM_PRE, TERRAFORM_POST, AUDIT_EVENT, SCHEDULED
    captured_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_snapshots_resource ON resource_snapshots(tenant_id, resource_ocid, captured_at);

CREATE TABLE IF NOT EXISTS resource_changes (
    id VARCHAR(64) PRIMARY KEY,
    tenant_id VARCHAR(64) NOT NULL,
    resource_ocid VARCHAR(255) NOT NULL,
    resource_type VARCHAR(128) NOT NULL,
    before_snapshot_id VARCHAR(64),
    after_snapshot_id VARCHAR(64) NOT NULL,
    actor_identity VARCHAR(255),
    change_type VARCHAR(64) NOT NULL, -- CREATED, MODIFIED, DELETED
    diff_json TEXT NOT NULL,
    associated_audit_event_id VARCHAR(128),
    terraform_execution_id VARCHAR(128),
    timestamp TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE,
    FOREIGN KEY (before_snapshot_id) REFERENCES resource_snapshots(id) ON DELETE SET NULL,
    FOREIGN KEY (after_snapshot_id) REFERENCES resource_snapshots(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_changes_resource ON resource_changes(tenant_id, resource_ocid, timestamp);

-- 15. Cryptographically Chained Forensic Audit Ledger
CREATE TABLE IF NOT EXISTS forensic_records (
    sequence BIGINT NOT NULL,
    tenant_id VARCHAR(64) NOT NULL,
    timestamp TIMESTAMP NOT NULL,
    source_id VARCHAR(64) NOT NULL,
    event_type VARCHAR(64) NOT NULL,
    payload_json TEXT NOT NULL,
    prev_hash VARCHAR(64) NOT NULL,
    record_hash VARCHAR(64) NOT NULL,
    signature TEXT,
    PRIMARY KEY (tenant_id, sequence),
    FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_forensic_records_time ON forensic_records(tenant_id, timestamp);
CREATE INDEX IF NOT EXISTS idx_forensic_records_type ON forensic_records(tenant_id, event_type);

-- 16. Periodic Forensic Checkpoints / External Anchors
CREATE TABLE IF NOT EXISTS forensic_checkpoints (
    checkpoint_id VARCHAR(64) PRIMARY KEY,
    tenant_id VARCHAR(64) NOT NULL,
    start_sequence BIGINT NOT NULL,
    end_sequence BIGINT NOT NULL,
    start_hash VARCHAR(64) NOT NULL,
    end_hash VARCHAR(64) NOT NULL,
    record_count BIGINT NOT NULL,
    timestamp TIMESTAMP NOT NULL,
    signer_key_id VARCHAR(64) NOT NULL,
    signature TEXT NOT NULL,
    FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_checkpoints_tenant ON forensic_checkpoints(tenant_id, timestamp);

