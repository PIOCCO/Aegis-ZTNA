package database

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"sync"
	"time"
)

// Store defines the tenant-isolated data access layer contract.
type Store interface {
	// Tenant Management
	CreateTenant(tenant *Tenant) error
	GetTenant(tenantID string) (*Tenant, error)
	ListTenants() ([]*Tenant, error)

	// User Management (Tenant-Scoped)
	CreateUser(tenantID string, user *User) error
	GetUser(tenantID, userID string) (*User, error)
	GetUserByEmail(tenantID, email string) (*User, error)
	UpdateUserStatus(tenantID, userID, status string) error
	ListUsers(tenantID string) ([]*User, error)

	// Group Management (Tenant-Scoped)
	CreateGroup(tenantID string, group *Group) error
	AddUserToGroup(tenantID, userID, groupID string) error
	GetUserGroups(tenantID, userID string) ([]*Group, error)

	// Role & Permission Management (Tenant-Scoped)
	CreateRole(tenantID string, role *Role) error
	GetRole(tenantID, roleID string) (*Role, error)
	AssignRoleToUser(tenantID, userID, roleID string) error
	GetUserRoles(tenantID, userID string) ([]*Role, error)
	GetUserPermissions(tenantID, userID string) (map[string]bool, error)

	// Device Management (Tenant-Scoped)
	RegisterDevice(tenantID string, dev *Device) error
	GetDevice(tenantID, deviceID string) (*Device, error)
	GetDeviceBySerial(tenantID, serialNumber string) (*Device, error)
	UpdateDevicePosture(tenantID, deviceID string, encrypted, firewall, edr bool, score int, status string) error
	ListDevices(tenantID string) ([]*Device, error)

	// Application Management (Tenant-Scoped)
	RegisterApplication(tenantID string, app *Application) error
	GetApplication(tenantID, appID string) (*Application, error)
	ListApplications(tenantID string) ([]*Application, error)

	// Session Management
	CreateSession(session *Session) error
	GetSession(sessionID string) (*Session, error)
	RevokeSession(sessionID, reason string) error

	// Audit Logging
	RecordAuditEvent(event *AuditEvent) error
	ListAuditEvents(tenantID string, limit int) ([]*AuditEvent, error)
}

// MemoryStore provides a high-performance in-memory implementation of Store
// that strictly enforces tenant isolation on all operations.
type MemoryStore struct {
	mu           sync.RWMutex
	tenants      map[string]*Tenant
	users        map[string]*User // composite key: tenantID:userID
	usersByEmail map[string]*User // composite key: tenantID:email
	groups       map[string]*Group
	userGroups   map[string]map[string]bool // key: tenantID:userID -> set of groupIDs
	roles        map[string]*Role           // key: tenantID:roleID
	userRoles    map[string]map[string]bool // key: tenantID:userID -> set of roleIDs
	devices      map[string]*Device         // key: tenantID:deviceID
	deviceSerial map[string]*Device         // key: tenantID:serial
	applications map[string]*Application    // key: tenantID:appID
	sessions     map[string]*Session        // key: sessionID
	auditEvents  []*AuditEvent
}

// NewMemoryStore initializes an empty, thread-safe MemoryStore.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		tenants:      make(map[string]*Tenant),
		users:        make(map[string]*User),
		usersByEmail: make(map[string]*User),
		groups:       make(map[string]*Group),
		userGroups:   make(map[string]map[string]bool),
		roles:        make(map[string]*Role),
		userRoles:    make(map[string]map[string]bool),
		devices:      make(map[string]*Device),
		deviceSerial: make(map[string]*Device),
		applications: make(map[string]*Application),
		sessions:     make(map[string]*Session),
		auditEvents:  make([]*AuditEvent, 0, 1000),
	}
}

// ----------------- Tenant Operations -----------------

func (s *MemoryStore) CreateTenant(t *Tenant) error {
	if t == nil || t.ID == "" {
		return ErrInvalidInput
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, exists := s.tenants[t.ID]; exists {
		return ErrAlreadyExists
	}
	if t.CreatedAt.IsZero() {
		t.CreatedAt = time.Now().UTC()
	}
	t.UpdatedAt = t.CreatedAt
	s.tenants[t.ID] = t
	return nil
}

func (s *MemoryStore) GetTenant(tenantID string) (*Tenant, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	t, exists := s.tenants[tenantID]
	if !exists {
		return nil, ErrNotFound
	}
	return t, nil
}

func (s *MemoryStore) ListTenants() ([]*Tenant, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	list := make([]*Tenant, 0, len(s.tenants))
	for _, t := range s.tenants {
		list = append(list, t)
	}
	return list, nil
}

// ----------------- User Operations (Tenant-Scoped) -----------------

func (s *MemoryStore) CreateUser(tenantID string, u *User) error {
	if tenantID == "" || u == nil || u.ID == "" || u.Email == "" {
		return ErrInvalidInput
	}
	if u.TenantID != "" && u.TenantID != tenantID {
		return ErrCrossTenantAccess
	}
	u.TenantID = tenantID

	s.mu.Lock()
	defer s.mu.Unlock()

	if _, ok := s.tenants[tenantID]; !ok {
		return fmt.Errorf("%w: tenant %s does not exist", ErrNotFound, tenantID)
	}

	key := tenantID + ":" + u.ID
	if _, exists := s.users[key]; exists {
		return ErrAlreadyExists
	}

	emailKey := tenantID + ":" + u.Email
	if _, exists := s.usersByEmail[emailKey]; exists {
		return fmt.Errorf("%w: user with email %s already exists in tenant", ErrAlreadyExists, u.Email)
	}

	if u.CreatedAt.IsZero() {
		u.CreatedAt = time.Now().UTC()
	}
	u.UpdatedAt = u.CreatedAt
	if u.Status == "" {
		u.Status = "ACTIVE"
	}

	s.users[key] = u
	s.usersByEmail[emailKey] = u
	return nil
}

func (s *MemoryStore) GetUser(tenantID, userID string) (*User, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	key := tenantID + ":" + userID
	u, exists := s.users[key]
	if !exists {
		return nil, ErrNotFound
	}
	return u, nil
}

func (s *MemoryStore) GetUserByEmail(tenantID, email string) (*User, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	key := tenantID + ":" + email
	u, exists := s.usersByEmail[key]
	if !exists {
		return nil, ErrNotFound
	}
	return u, nil
}

func (s *MemoryStore) UpdateUserStatus(tenantID, userID, status string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	key := tenantID + ":" + userID
	u, exists := s.users[key]
	if !exists {
		return ErrNotFound
	}
	u.Status = status
	u.UpdatedAt = time.Now().UTC()
	return nil
}

func (s *MemoryStore) ListUsers(tenantID string) ([]*User, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var list []*User
	prefix := tenantID + ":"
	for k, u := range s.users {
		if len(k) > len(prefix) && k[:len(prefix)] == prefix {
			list = append(list, u)
		}
	}
	return list, nil
}

// ----------------- Group Operations -----------------

func (s *MemoryStore) CreateGroup(tenantID string, g *Group) error {
	if tenantID == "" || g == nil || g.ID == "" {
		return ErrInvalidInput
	}
	g.TenantID = tenantID

	s.mu.Lock()
	defer s.mu.Unlock()

	key := tenantID + ":" + g.ID
	if _, exists := s.groups[key]; exists {
		return ErrAlreadyExists
	}
	if g.CreatedAt.IsZero() {
		g.CreatedAt = time.Now().UTC()
	}
	s.groups[key] = g
	return nil
}

func (s *MemoryStore) AddUserToGroup(tenantID, userID, groupID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	userKey := tenantID + ":" + userID
	if _, exists := s.users[userKey]; !exists {
		return ErrNotFound
	}
	groupKey := tenantID + ":" + groupID
	if _, exists := s.groups[groupKey]; !exists {
		return ErrNotFound
	}

	if s.userGroups[userKey] == nil {
		s.userGroups[userKey] = make(map[string]bool)
	}
	s.userGroups[userKey][groupID] = true
	return nil
}

func (s *MemoryStore) GetUserGroups(tenantID, userID string) ([]*Group, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	userKey := tenantID + ":" + userID
	groupIDs := s.userGroups[userKey]
	var res []*Group
	for gID := range groupIDs {
		gKey := tenantID + ":" + gID
		if g, exists := s.groups[gKey]; exists {
			res = append(res, g)
		}
	}
	return res, nil
}

// ----------------- Role & Permission Operations -----------------

func (s *MemoryStore) CreateRole(tenantID string, role *Role) error {
	if tenantID == "" || role == nil || role.ID == "" {
		return ErrInvalidInput
	}
	role.TenantID = tenantID

	s.mu.Lock()
	defer s.mu.Unlock()

	key := tenantID + ":" + role.ID
	if _, exists := s.roles[key]; exists {
		return ErrAlreadyExists
	}
	if role.CreatedAt.IsZero() {
		role.CreatedAt = time.Now().UTC()
	}
	s.roles[key] = role
	return nil
}

func (s *MemoryStore) GetRole(tenantID, roleID string) (*Role, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	key := tenantID + ":" + roleID
	r, exists := s.roles[key]
	if !exists {
		return nil, ErrNotFound
	}
	return r, nil
}

func (s *MemoryStore) AssignRoleToUser(tenantID, userID, roleID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	userKey := tenantID + ":" + userID
	if _, exists := s.users[userKey]; !exists {
		return fmt.Errorf("%w: user %s", ErrNotFound, userID)
	}
	roleKey := tenantID + ":" + roleID
	if _, exists := s.roles[roleKey]; !exists {
		return fmt.Errorf("%w: role %s", ErrNotFound, roleID)
	}

	if s.userRoles[userKey] == nil {
		s.userRoles[userKey] = make(map[string]bool)
	}
	s.userRoles[userKey][roleID] = true
	return nil
}

func (s *MemoryStore) GetUserRoles(tenantID, userID string) ([]*Role, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	userKey := tenantID + ":" + userID
	roleIDs := s.userRoles[userKey]
	var res []*Role
	for rID := range roleIDs {
		rKey := tenantID + ":" + rID
		if r, exists := s.roles[rKey]; exists {
			res = append(res, r)
		}
	}
	return res, nil
}

func (s *MemoryStore) GetUserPermissions(tenantID, userID string) (map[string]bool, error) {
	roles, err := s.GetUserRoles(tenantID, userID)
	if err != nil {
		return nil, err
	}
	perms := make(map[string]bool)
	for _, r := range roles {
		for _, p := range r.Permissions {
			perms[p] = true
		}
	}
	return perms, nil
}

// ----------------- Device Operations -----------------

func (s *MemoryStore) RegisterDevice(tenantID string, dev *Device) error {
	if tenantID == "" || dev == nil || dev.ID == "" || dev.SerialNumber == "" {
		return ErrInvalidInput
	}
	dev.TenantID = tenantID

	s.mu.Lock()
	defer s.mu.Unlock()

	key := tenantID + ":" + dev.ID
	if _, exists := s.devices[key]; exists {
		return ErrAlreadyExists
	}
	serialKey := tenantID + ":" + dev.SerialNumber
	if _, exists := s.deviceSerial[serialKey]; exists {
		return fmt.Errorf("%w: device with serial %s already exists in tenant", ErrAlreadyExists, dev.SerialNumber)
	}

	if dev.RegisteredAt.IsZero() {
		dev.RegisteredAt = time.Now().UTC()
	}
	if dev.LastPostureCheck.IsZero() {
		dev.LastPostureCheck = dev.RegisteredAt
	}

	s.devices[key] = dev
	s.deviceSerial[serialKey] = dev
	return nil
}

func (s *MemoryStore) GetDevice(tenantID, deviceID string) (*Device, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	key := tenantID + ":" + deviceID
	d, exists := s.devices[key]
	if !exists {
		return nil, ErrNotFound
	}
	return d, nil
}

func (s *MemoryStore) GetDeviceBySerial(tenantID, serialNumber string) (*Device, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	key := tenantID + ":" + serialNumber
	d, exists := s.deviceSerial[key]
	if !exists {
		return nil, ErrNotFound
	}
	return d, nil
}

func (s *MemoryStore) UpdateDevicePosture(tenantID, deviceID string, encrypted, firewall, edr bool, score int, status string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	key := tenantID + ":" + deviceID
	d, exists := s.devices[key]
	if !exists {
		return ErrNotFound
	}

	d.DiskEncrypted = encrypted
	d.FirewallEnabled = firewall
	d.EDRActive = edr
	d.TrustScore = score
	d.TrustStatus = status
	d.LastPostureCheck = time.Now().UTC()
	return nil
}

func (s *MemoryStore) ListDevices(tenantID string) ([]*Device, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var list []*Device
	prefix := tenantID + ":"
	for k, d := range s.devices {
		if len(k) > len(prefix) && k[:len(prefix)] == prefix {
			list = append(list, d)
		}
	}
	return list, nil
}

// ----------------- Application Operations -----------------

func (s *MemoryStore) RegisterApplication(tenantID string, app *Application) error {
	if tenantID == "" || app == nil || app.ID == "" {
		return ErrInvalidInput
	}
	app.TenantID = tenantID

	s.mu.Lock()
	defer s.mu.Unlock()

	key := tenantID + ":" + app.ID
	if _, exists := s.applications[key]; exists {
		return ErrAlreadyExists
	}
	if app.CreatedAt.IsZero() {
		app.CreatedAt = time.Now().UTC()
	}
	s.applications[key] = app
	return nil
}

func (s *MemoryStore) GetApplication(tenantID, appID string) (*Application, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	key := tenantID + ":" + appID
	app, exists := s.applications[key]
	if !exists {
		return nil, ErrNotFound
	}
	return app, nil
}

func (s *MemoryStore) ListApplications(tenantID string) ([]*Application, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var list []*Application
	prefix := tenantID + ":"
	for k, app := range s.applications {
		if len(k) > len(prefix) && k[:len(prefix)] == prefix {
			list = append(list, app)
		}
	}
	return list, nil
}

// ----------------- Session Operations -----------------

func (s *MemoryStore) CreateSession(session *Session) error {
	if session == nil || session.ID == "" || session.TenantID == "" || session.UserID == "" {
		return ErrInvalidInput
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if session.CreatedAt.IsZero() {
		session.CreatedAt = time.Now().UTC()
	}
	if session.ExpiresAt.IsZero() {
		session.ExpiresAt = session.CreatedAt.Add(8 * time.Hour)
	}

	s.sessions[session.ID] = session
	return nil
}

func (s *MemoryStore) GetSession(sessionID string) (*Session, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	sess, exists := s.sessions[sessionID]
	if !exists {
		return nil, ErrNotFound
	}
	return sess, nil
}

func (s *MemoryStore) RevokeSession(sessionID, reason string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	sess, exists := s.sessions[sessionID]
	if !exists {
		return ErrNotFound
	}
	sess.Revoked = true
	sess.RevocationReason = reason
	return nil
}

// ----------------- Audit Logging -----------------

func (s *MemoryStore) RecordAuditEvent(event *AuditEvent) error {
	if event == nil || event.TenantID == "" {
		return ErrInvalidInput
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if event.ID == "" {
		b := make([]byte, 16)
		_, _ = rand.Read(b)
		event.ID = hex.EncodeToString(b)
	}
	if event.Timestamp.IsZero() {
		event.Timestamp = time.Now().UTC()
	}

	s.auditEvents = append(s.auditEvents, event)
	return nil
}

func (s *MemoryStore) ListAuditEvents(tenantID string, limit int) ([]*AuditEvent, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var result []*AuditEvent
	for i := len(s.auditEvents) - 1; i >= 0; i-- {
		ev := s.auditEvents[i]
		if ev.TenantID == tenantID {
			result = append(result, ev)
			if limit > 0 && len(result) >= limit {
				break
			}
		}
	}
	return result, nil
}
