package database

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// SQLStore implements the Store interface backed by any database/sql compliant SQL database
// (PostgreSQL, SQLite) strictly enforcing tenant isolation on every query.
type SQLStore struct {
	db *sql.DB
}

// NewSQLStore creates a SQLStore wrapping an active SQL database connection.
func NewSQLStore(db *sql.DB) *SQLStore {
	return &SQLStore{db: db}
}

// DB returns the underlying *sql.DB instance.
func (s *SQLStore) DB() *sql.DB {
	return s.db
}

// ----------------- Tenant Operations -----------------

func (s *SQLStore) CreateTenant(t *Tenant) error {
	if t == nil || t.ID == "" {
		return ErrInvalidInput
	}
	now := time.Now().UTC()
	if t.CreatedAt.IsZero() {
		t.CreatedAt = now
	}
	t.UpdatedAt = t.CreatedAt

	query := `INSERT INTO tenants (id, name, description, status, created_at, updated_at) VALUES ($1, $2, $3, $4, $5, $6)`
	_, err := s.db.Exec(query, t.ID, t.Name, t.Description, t.Status, t.CreatedAt, t.UpdatedAt)
	if err != nil {
		return fmt.Errorf("insert tenant: %w", err)
	}
	return nil
}

func (s *SQLStore) GetTenant(tenantID string) (*Tenant, error) {
	if tenantID == "" {
		return nil, ErrInvalidInput
	}
	query := `SELECT id, name, description, status, created_at, updated_at FROM tenants WHERE id = $1`
	row := s.db.QueryRow(query, tenantID)

	var t Tenant
	var desc sql.NullString
	if err := row.Scan(&t.ID, &t.Name, &desc, &t.Status, &t.CreatedAt, &t.UpdatedAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	if desc.Valid {
		t.Description = desc.String
	}
	return &t, nil
}

func (s *SQLStore) ListTenants() ([]*Tenant, error) {
	query := `SELECT id, name, description, status, created_at, updated_at FROM tenants`
	rows, err := s.db.Query(query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []*Tenant
	for rows.Next() {
		var t Tenant
		var desc sql.NullString
		if err := rows.Scan(&t.ID, &t.Name, &desc, &t.Status, &t.CreatedAt, &t.UpdatedAt); err != nil {
			return nil, err
		}
		if desc.Valid {
			t.Description = desc.String
		}
		list = append(list, &t)
	}
	return list, rows.Err()
}

// ----------------- User Operations (Tenant-Scoped) -----------------

func (s *SQLStore) CreateUser(tenantID string, u *User) error {
	if tenantID == "" || u == nil || u.ID == "" || u.Email == "" {
		return ErrInvalidInput
	}
	if u.TenantID != "" && u.TenantID != tenantID {
		return ErrCrossTenantAccess
	}
	u.TenantID = tenantID
	now := time.Now().UTC()
	if u.CreatedAt.IsZero() {
		u.CreatedAt = now
	}
	u.UpdatedAt = u.CreatedAt
	if u.Status == "" {
		u.Status = "ACTIVE"
	}

	query := `INSERT INTO users (id, tenant_id, username, email, full_name, department, status, created_at, updated_at) 
	          VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`
	_, err := s.db.Exec(query, u.ID, tenantID, u.Username, u.Email, u.FullName, u.Department, u.Status, u.CreatedAt, u.UpdatedAt)
	if err != nil {
		return fmt.Errorf("insert user: %w", err)
	}
	return nil
}

func (s *SQLStore) GetUser(tenantID, userID string) (*User, error) {
	if tenantID == "" || userID == "" {
		return nil, ErrInvalidInput
	}
	query := `SELECT id, tenant_id, username, email, full_name, department, status, created_at, updated_at 
	          FROM users WHERE tenant_id = $1 AND id = $2`
	row := s.db.QueryRow(query, tenantID, userID)

	var u User
	var fullName, dept sql.NullString
	if err := row.Scan(&u.ID, &u.TenantID, &u.Username, &u.Email, &fullName, &dept, &u.Status, &u.CreatedAt, &u.UpdatedAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	if fullName.Valid {
		u.FullName = fullName.String
	}
	if dept.Valid {
		u.Department = dept.String
	}
	return &u, nil
}

func (s *SQLStore) GetUserByEmail(tenantID, email string) (*User, error) {
	if tenantID == "" || email == "" {
		return nil, ErrInvalidInput
	}
	query := `SELECT id, tenant_id, username, email, full_name, department, status, created_at, updated_at 
	          FROM users WHERE tenant_id = $1 AND email = $2`
	row := s.db.QueryRow(query, tenantID, email)

	var u User
	var fullName, dept sql.NullString
	if err := row.Scan(&u.ID, &u.TenantID, &u.Username, &u.Email, &fullName, &dept, &u.Status, &u.CreatedAt, &u.UpdatedAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	if fullName.Valid {
		u.FullName = fullName.String
	}
	if dept.Valid {
		u.Department = dept.String
	}
	return &u, nil
}

func (s *SQLStore) UpdateUserStatus(tenantID, userID, status string) error {
	if tenantID == "" || userID == "" {
		return ErrInvalidInput
	}
	query := `UPDATE users SET status = $1, updated_at = $2 WHERE tenant_id = $3 AND id = $4`
	res, err := s.db.Exec(query, status, time.Now().UTC(), tenantID, userID)
	if err != nil {
		return err
	}
	rowsAffected, _ := res.RowsAffected()
	if rowsAffected == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *SQLStore) ListUsers(tenantID string) ([]*User, error) {
	if tenantID == "" {
		return nil, ErrInvalidInput
	}
	query := `SELECT id, tenant_id, username, email, full_name, department, status, created_at, updated_at 
	          FROM users WHERE tenant_id = $1`
	rows, err := s.db.Query(query, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []*User
	for rows.Next() {
		var u User
		var fullName, dept sql.NullString
		if err := rows.Scan(&u.ID, &u.TenantID, &u.Username, &u.Email, &fullName, &dept, &u.Status, &u.CreatedAt, &u.UpdatedAt); err != nil {
			return nil, err
		}
		if fullName.Valid {
			u.FullName = fullName.String
		}
		if dept.Valid {
			u.Department = dept.String
		}
		list = append(list, &u)
	}
	return list, rows.Err()
}

// ----------------- Group Operations -----------------

func (s *SQLStore) CreateGroup(tenantID string, g *Group) error {
	if tenantID == "" || g == nil || g.ID == "" {
		return ErrInvalidInput
	}
	g.TenantID = tenantID
	if g.CreatedAt.IsZero() {
		g.CreatedAt = time.Now().UTC()
	}

	query := `INSERT INTO groups (id, tenant_id, name, description, created_at) VALUES ($1, $2, $3, $4, $5)`
	_, err := s.db.Exec(query, g.ID, tenantID, g.Name, g.Description, g.CreatedAt)
	if err != nil {
		return fmt.Errorf("insert group: %w", err)
	}
	return nil
}

func (s *SQLStore) AddUserToGroup(tenantID, userID, groupID string) error {
	if tenantID == "" || userID == "" || groupID == "" {
		return ErrInvalidInput
	}
	query := `INSERT INTO user_group_memberships (tenant_id, user_id, group_id, assigned_at) VALUES ($1, $2, $3, $4)`
	_, err := s.db.Exec(query, tenantID, userID, groupID, time.Now().UTC())
	return err
}

func (s *SQLStore) GetUserGroups(tenantID, userID string) ([]*Group, error) {
	if tenantID == "" || userID == "" {
		return nil, ErrInvalidInput
	}
	query := `SELECT g.id, g.tenant_id, g.name, g.description, g.created_at 
	          FROM groups g
	          INNER JOIN user_group_memberships m ON g.tenant_id = m.tenant_id AND g.id = m.group_id
	          WHERE m.tenant_id = $1 AND m.user_id = $2`
	rows, err := s.db.Query(query, tenantID, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []*Group
	for rows.Next() {
		var g Group
		var desc sql.NullString
		if err := rows.Scan(&g.ID, &g.TenantID, &g.Name, &desc, &g.CreatedAt); err != nil {
			return nil, err
		}
		if desc.Valid {
			g.Description = desc.String
		}
		list = append(list, &g)
	}
	return list, rows.Err()
}

// ----------------- Role & Permission Operations -----------------

func (s *SQLStore) CreateRole(tenantID string, role *Role) error {
	if tenantID == "" || role == nil || role.ID == "" {
		return ErrInvalidInput
	}
	role.TenantID = tenantID
	if role.CreatedAt.IsZero() {
		role.CreatedAt = time.Now().UTC()
	}

	tx, err := s.db.BeginTx(context.Background(), nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	query := `INSERT INTO roles (id, tenant_id, name, description, is_system_role, created_at) VALUES ($1, $2, $3, $4, $5, $6)`
	if _, err := tx.Exec(query, role.ID, tenantID, role.Name, role.Description, role.IsSystemRole, role.CreatedAt); err != nil {
		return fmt.Errorf("insert role: %w", err)
	}

	for _, perm := range role.Permissions {
		pQuery := `INSERT INTO role_permissions (tenant_id, role_id, permission_id) VALUES ($1, $2, $3)`
		if _, err := tx.Exec(pQuery, tenantID, role.ID, perm); err != nil {
			return fmt.Errorf("bind role permission %s: %w", perm, err)
		}
	}

	return tx.Commit()
}

func (s *SQLStore) GetRole(tenantID, roleID string) (*Role, error) {
	if tenantID == "" || roleID == "" {
		return nil, ErrInvalidInput
	}
	query := `SELECT id, tenant_id, name, description, is_system_role, created_at FROM roles WHERE tenant_id = $1 AND id = $2`
	row := s.db.QueryRow(query, tenantID, roleID)

	var r Role
	var desc sql.NullString
	if err := row.Scan(&r.ID, &r.TenantID, &r.Name, &desc, &r.IsSystemRole, &r.CreatedAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	if desc.Valid {
		r.Description = desc.String
	}

	// Fetch bound permissions
	pQuery := `SELECT permission_id FROM role_permissions WHERE tenant_id = $1 AND role_id = $2`
	pRows, err := s.db.Query(pQuery, tenantID, roleID)
	if err == nil {
		defer pRows.Close()
		for pRows.Next() {
			var perm string
			if err := pRows.Scan(&perm); err == nil {
				r.Permissions = append(r.Permissions, perm)
			}
		}
	}

	return &r, nil
}

func (s *SQLStore) AssignRoleToUser(tenantID, userID, roleID string) error {
	if tenantID == "" || userID == "" || roleID == "" {
		return ErrInvalidInput
	}
	query := `INSERT INTO user_roles (tenant_id, user_id, role_id, assigned_at) VALUES ($1, $2, $3, $4)`
	_, err := s.db.Exec(query, tenantID, userID, roleID, time.Now().UTC())
	return err
}

func (s *SQLStore) GetUserRoles(tenantID, userID string) ([]*Role, error) {
	if tenantID == "" || userID == "" {
		return nil, ErrInvalidInput
	}
	query := `SELECT r.id, r.tenant_id, r.name, r.description, r.is_system_role, r.created_at 
	          FROM roles r
	          INNER JOIN user_roles ur ON r.tenant_id = ur.tenant_id AND r.id = ur.role_id
	          WHERE ur.tenant_id = $1 AND ur.user_id = $2`
	rows, err := s.db.Query(query, tenantID, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []*Role
	for rows.Next() {
		var r Role
		var desc sql.NullString
		if err := rows.Scan(&r.ID, &r.TenantID, &r.Name, &desc, &r.IsSystemRole, &r.CreatedAt); err != nil {
			return nil, err
		}
		if desc.Valid {
			r.Description = desc.String
		}
		list = append(list, &r)
	}
	return list, rows.Err()
}

func (s *SQLStore) GetUserPermissions(tenantID, userID string) (map[string]bool, error) {
	if tenantID == "" || userID == "" {
		return nil, ErrInvalidInput
	}
	query := `SELECT rp.permission_id 
	          FROM user_roles ur
	          INNER JOIN role_permissions rp ON ur.tenant_id = rp.tenant_id AND ur.role_id = rp.role_id
	          WHERE ur.tenant_id = $1 AND ur.user_id = $2`
	rows, err := s.db.Query(query, tenantID, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	perms := make(map[string]bool)
	for rows.Next() {
		var p string
		if err := rows.Scan(&p); err == nil {
			perms[p] = true
		}
	}
	return perms, rows.Err()
}

// ----------------- Device Operations -----------------

func (s *SQLStore) RegisterDevice(tenantID string, dev *Device) error {
	if tenantID == "" || dev == nil || dev.ID == "" || dev.SerialNumber == "" {
		return ErrInvalidInput
	}
	dev.TenantID = tenantID
	now := time.Now().UTC()
	if dev.RegisteredAt.IsZero() {
		dev.RegisteredAt = now
	}
	if dev.LastPostureCheck.IsZero() {
		dev.LastPostureCheck = now
	}

	query := `INSERT INTO devices (id, tenant_id, user_id, serial_number, device_name, os_type, os_version, 
	          disk_encrypted, firewall_enabled, edr_active, trust_score, trust_status, last_posture_check, registered_at)
	          VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)`
	_, err := s.db.Exec(query, dev.ID, tenantID, dev.UserID, dev.SerialNumber, dev.DeviceName, dev.OSType, dev.OSVersion,
		dev.DiskEncrypted, dev.FirewallEnabled, dev.EDRActive, dev.TrustScore, dev.TrustStatus, dev.LastPostureCheck, dev.RegisteredAt)
	return err
}

func (s *SQLStore) GetDevice(tenantID, deviceID string) (*Device, error) {
	if tenantID == "" || deviceID == "" {
		return nil, ErrInvalidInput
	}
	query := `SELECT id, tenant_id, user_id, serial_number, device_name, os_type, os_version, 
	          disk_encrypted, firewall_enabled, edr_active, trust_score, trust_status, last_posture_check, registered_at 
	          FROM devices WHERE tenant_id = $1 AND id = $2`
	return s.scanDeviceRow(s.db.QueryRow(query, tenantID, deviceID))
}

func (s *SQLStore) GetDeviceBySerial(tenantID, serialNumber string) (*Device, error) {
	if tenantID == "" || serialNumber == "" {
		return nil, ErrInvalidInput
	}
	query := `SELECT id, tenant_id, user_id, serial_number, device_name, os_type, os_version, 
	          disk_encrypted, firewall_enabled, edr_active, trust_score, trust_status, last_posture_check, registered_at 
	          FROM devices WHERE tenant_id = $1 AND serial_number = $2`
	return s.scanDeviceRow(s.db.QueryRow(query, tenantID, serialNumber))
}

func (s *SQLStore) scanDeviceRow(row *sql.Row) (*Device, error) {
	var d Device
	var userID sql.NullString
	var lastCheck sql.NullTime
	if err := row.Scan(&d.ID, &d.TenantID, &userID, &d.SerialNumber, &d.DeviceName, &d.OSType, &d.OSVersion,
		&d.DiskEncrypted, &d.FirewallEnabled, &d.EDRActive, &d.TrustScore, &d.TrustStatus, &lastCheck, &d.RegisteredAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	if userID.Valid {
		d.UserID = userID.String
	}
	if lastCheck.Valid {
		d.LastPostureCheck = lastCheck.Time
	}
	return &d, nil
}

func (s *SQLStore) UpdateDevicePosture(tenantID, deviceID string, encrypted, firewall, edr bool, score int, status string) error {
	if tenantID == "" || deviceID == "" {
		return ErrInvalidInput
	}
	query := `UPDATE devices SET disk_encrypted = $1, firewall_enabled = $2, edr_active = $3, 
	          trust_score = $4, trust_status = $5, last_posture_check = $6 WHERE tenant_id = $7 AND id = $8`
	res, err := s.db.Exec(query, encrypted, firewall, edr, score, status, time.Now().UTC(), tenantID, deviceID)
	if err != nil {
		return err
	}
	rowsAffected, _ := res.RowsAffected()
	if rowsAffected == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *SQLStore) ListDevices(tenantID string) ([]*Device, error) {
	if tenantID == "" {
		return nil, ErrInvalidInput
	}
	query := `SELECT id, tenant_id, user_id, serial_number, device_name, os_type, os_version, 
	          disk_encrypted, firewall_enabled, edr_active, trust_score, trust_status, last_posture_check, registered_at 
	          FROM devices WHERE tenant_id = $1`
	rows, err := s.db.Query(query, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []*Device
	for rows.Next() {
		var d Device
		var userID sql.NullString
		var lastCheck sql.NullTime
		if err := rows.Scan(&d.ID, &d.TenantID, &userID, &d.SerialNumber, &d.DeviceName, &d.OSType, &d.OSVersion,
			&d.DiskEncrypted, &d.FirewallEnabled, &d.EDRActive, &d.TrustScore, &d.TrustStatus, &lastCheck, &d.RegisteredAt); err != nil {
			return nil, err
		}
		if userID.Valid {
			d.UserID = userID.String
		}
		if lastCheck.Valid {
			d.LastPostureCheck = lastCheck.Time
		}
		list = append(list, &d)
	}
	return list, rows.Err()
}

// ----------------- Application Operations -----------------

func (s *SQLStore) RegisterApplication(tenantID string, app *Application) error {
	if tenantID == "" || app == nil || app.ID == "" {
		return ErrInvalidInput
	}
	app.TenantID = tenantID
	if app.CreatedAt.IsZero() {
		app.CreatedAt = time.Now().UTC()
	}
	query := `INSERT INTO applications (id, tenant_id, name, endpoint_url, required_trust_level, status, created_at)
	          VALUES ($1, $2, $3, $4, $5, $6, $7)`
	_, err := s.db.Exec(query, app.ID, tenantID, app.Name, app.EndpointURL, app.RequiredTrustLevel, app.Status, app.CreatedAt)
	return err
}

func (s *SQLStore) GetApplication(tenantID, appID string) (*Application, error) {
	if tenantID == "" || appID == "" {
		return nil, ErrInvalidInput
	}
	query := `SELECT id, tenant_id, name, endpoint_url, required_trust_level, status, created_at 
	          FROM applications WHERE tenant_id = $1 AND id = $2`
	row := s.db.QueryRow(query, tenantID, appID)

	var a Application
	if err := row.Scan(&a.ID, &a.TenantID, &a.Name, &a.EndpointURL, &a.RequiredTrustLevel, &a.Status, &a.CreatedAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return &a, nil
}

func (s *SQLStore) ListApplications(tenantID string) ([]*Application, error) {
	if tenantID == "" {
		return nil, ErrInvalidInput
	}
	query := `SELECT id, tenant_id, name, endpoint_url, required_trust_level, status, created_at 
	          FROM applications WHERE tenant_id = $1`
	rows, err := s.db.Query(query, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []*Application
	for rows.Next() {
		var a Application
		if err := rows.Scan(&a.ID, &a.TenantID, &a.Name, &a.EndpointURL, &a.RequiredTrustLevel, &a.Status, &a.CreatedAt); err != nil {
			return nil, err
		}
		list = append(list, &a)
	}
	return list, rows.Err()
}

// ----------------- Session Operations -----------------

func (s *SQLStore) CreateSession(sess *Session) error {
	if sess == nil || sess.ID == "" || sess.TenantID == "" || sess.UserID == "" {
		return ErrInvalidInput
	}
	now := time.Now().UTC()
	if sess.CreatedAt.IsZero() {
		sess.CreatedAt = now
	}
	if sess.ExpiresAt.IsZero() {
		sess.ExpiresAt = now.Add(8 * time.Hour)
	}

	query := `INSERT INTO sessions (id, tenant_id, user_id, device_id, client_ip, certificate_serial, created_at, expires_at, revoked, revocation_reason)
	          VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`
	_, err := s.db.Exec(query, sess.ID, sess.TenantID, sess.UserID, sess.DeviceID, sess.ClientIP, sess.CertificateSerial,
		sess.CreatedAt, sess.ExpiresAt, sess.Revoked, sess.RevocationReason)
	return err
}

func (s *SQLStore) GetSession(sessionID string) (*Session, error) {
	if sessionID == "" {
		return nil, ErrInvalidInput
	}
	query := `SELECT id, tenant_id, user_id, device_id, client_ip, certificate_serial, created_at, expires_at, revoked, revocation_reason 
	          FROM sessions WHERE id = $1`
	row := s.db.QueryRow(query, sessionID)

	var sess Session
	var devID, certSerial, reason sql.NullString
	if err := row.Scan(&sess.ID, &sess.TenantID, &sess.UserID, &devID, &sess.ClientIP, &certSerial,
		&sess.CreatedAt, &sess.ExpiresAt, &sess.Revoked, &reason); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	if devID.Valid {
		sess.DeviceID = devID.String
	}
	if certSerial.Valid {
		sess.CertificateSerial = certSerial.String
	}
	if reason.Valid {
		sess.RevocationReason = reason.String
	}
	return &sess, nil
}

func (s *SQLStore) RevokeSession(sessionID, reason string) error {
	if sessionID == "" {
		return ErrInvalidInput
	}
	query := `UPDATE sessions SET revoked = TRUE, revocation_reason = $1 WHERE id = $2`
	res, err := s.db.Exec(query, reason, sessionID)
	if err != nil {
		return err
	}
	rowsAffected, _ := res.RowsAffected()
	if rowsAffected == 0 {
		return ErrNotFound
	}
	return nil
}

// ----------------- Audit Logging -----------------

func (s *SQLStore) RecordAuditEvent(event *AuditEvent) error {
	if event == nil || event.TenantID == "" {
		return ErrInvalidInput
	}
	if event.ID == "" {
		b := make([]byte, 16)
		_, _ = rand.Read(b)
		event.ID = hex.EncodeToString(b)
	}
	if event.Timestamp.IsZero() {
		event.Timestamp = time.Now().UTC()
	}

	metaJSON := ""
	if event.Metadata != nil {
		if b, err := json.Marshal(event.Metadata); err == nil {
			metaJSON = string(b)
		}
	}

	query := `INSERT INTO audit_events (id, tenant_id, actor_id, event_type, resource, action, status, reason, ip_address, client_certificate_serial, metadata, timestamp)
	          VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)`
	_, err := s.db.Exec(query, event.ID, event.TenantID, event.ActorID, event.EventType, event.Resource, event.Action,
		event.Status, event.Reason, event.IPAddress, event.ClientCertificateSerial, metaJSON, event.Timestamp)
	return err
}

func (s *SQLStore) ListAuditEvents(tenantID string, limit int) ([]*AuditEvent, error) {
	if tenantID == "" {
		return nil, ErrInvalidInput
	}
	if limit <= 0 {
		limit = 100
	}
	query := `SELECT id, tenant_id, actor_id, event_type, resource, action, status, reason, ip_address, client_certificate_serial, metadata, timestamp 
	          FROM audit_events WHERE tenant_id = $1 ORDER BY timestamp DESC LIMIT $2`
	rows, err := s.db.Query(query, tenantID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []*AuditEvent
	for rows.Next() {
		var ev AuditEvent
		var reason, ip, certSerial, meta sql.NullString
		if err := rows.Scan(&ev.ID, &ev.TenantID, &ev.ActorID, &ev.EventType, &ev.Resource, &ev.Action,
			&ev.Status, &reason, &ip, &certSerial, &meta, &ev.Timestamp); err != nil {
			return nil, err
		}
		if reason.Valid {
			ev.Reason = reason.String
		}
		if ip.Valid {
			ev.IPAddress = ip.String
		}
		if certSerial.Valid {
			ev.ClientCertificateSerial = certSerial.String
		}
		if meta.Valid && meta.String != "" {
			_ = json.Unmarshal([]byte(meta.String), &ev.Metadata)
		}
		list = append(list, &ev)
	}
	return list, rows.Err()
}
