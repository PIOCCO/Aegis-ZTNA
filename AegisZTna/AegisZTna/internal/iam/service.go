package iam

import (
	"errors"
	"fmt"
	"time"

	"aegisztna/internal/database"
)

var (
	ErrPrivilegeEscalation = errors.New("privilege escalation attempt detected: cannot grant higher permissions than actor possesses")
	ErrAccessDenied        = errors.New("access denied: insufficient permissions")
	ErrUserDisabled        = errors.New("user account is disabled or locked")
)

// Service provides high-level IAM and tenant operations.
type Service struct {
	store database.Store
}

// NewService creates an IAM service instance.
func NewService(store database.Store) *Service {
	return &Service{store: store}
}

// ProvisionTenant initializes a new tenant and bootstraps its system roles.
func (s *Service) ProvisionTenant(tenant *database.Tenant, adminUser *database.User) error {
	if err := s.store.CreateTenant(tenant); err != nil {
		return fmt.Errorf("create tenant: %w", err)
	}

	// Bootstrap standard system roles
	for _, role := range GetStandardRoles(tenant.ID) {
		if err := s.store.CreateRole(tenant.ID, role); err != nil {
			return fmt.Errorf("bootstrap role %s: %w", role.Name, err)
		}
	}

	// If initial admin is provided, create and assign Tenant Administrator role
	if adminUser != nil {
		if err := s.store.CreateUser(tenant.ID, adminUser); err != nil {
			return fmt.Errorf("create initial tenant admin: %w", err)
		}
		if err := s.store.AssignRoleToUser(tenant.ID, adminUser.ID, "role-tenant-admin"); err != nil {
			return fmt.Errorf("assign tenant admin role: %w", err)
		}
	}

	_ = s.store.RecordAuditEvent(&database.AuditEvent{
		TenantID:  tenant.ID,
		ActorID:   "SYSTEM_INIT",
		EventType: "ADMIN_CHANGE",
		Resource:  "tenant",
		Action:    "provision",
		Status:    "SUCCESS",
		Timestamp: time.Now().UTC(),
	})

	return nil
}

// AuthorizePermission checks whether a given user possesses the specified permission within their tenant.
func (s *Service) AuthorizePermission(tenantID, userID, requiredPermission string) (bool, error) {
	u, err := s.store.GetUser(tenantID, userID)
	if err != nil {
		return false, err
	}
	if u.Status != "ACTIVE" {
		return false, ErrUserDisabled
	}

	perms, err := s.store.GetUserPermissions(tenantID, userID)
	if err != nil {
		return false, err
	}

	return perms[requiredPermission], nil
}

// CreateUser handles tenant-scoped user creation with audit logging and permission checking.
func (s *Service) CreateUser(actorTenantID, actorUserID string, newUser *database.User) error {
	if newUser == nil {
		return database.ErrInvalidInput
	}
	if newUser.TenantID == "" {
		newUser.TenantID = actorTenantID
	} else if newUser.TenantID != actorTenantID {
		return database.ErrCrossTenantAccess
	}

	allowed, err := s.AuthorizePermission(actorTenantID, actorUserID, PermUserCreate)
	if err != nil || !allowed {
		s.logAdminAction(actorTenantID, actorUserID, "user", "create", "DENIED", "insufficient permission")
		return ErrAccessDenied
	}

	if err := s.store.CreateUser(actorTenantID, newUser); err != nil {
		return err
	}

	s.logAdminAction(actorTenantID, actorUserID, "user:"+newUser.ID, "create", "SUCCESS", "")
	return nil
}

// DisableUser disables a user account, preventing future access.
func (s *Service) DisableUser(actorTenantID, actorUserID, targetUserID string) error {
	allowed, err := s.AuthorizePermission(actorTenantID, actorUserID, PermUserDisable)
	if err != nil || !allowed {
		s.logAdminAction(actorTenantID, actorUserID, "user:"+targetUserID, "disable", "DENIED", "insufficient permission")
		return ErrAccessDenied
	}

	if err := s.store.UpdateUserStatus(actorTenantID, targetUserID, "DISABLED"); err != nil {
		return err
	}

	s.logAdminAction(actorTenantID, actorUserID, "user:"+targetUserID, "disable", "SUCCESS", "")
	return nil
}

// AssignRole assigns a role to a user, checking for privilege escalation.
func (s *Service) AssignRole(actorTenantID, actorUserID, targetUserID, roleID string) error {
	allowed, err := s.AuthorizePermission(actorTenantID, actorUserID, PermRoleAssign)
	if err != nil || !allowed {
		s.logAdminAction(actorTenantID, actorUserID, "role:"+roleID, "assign", "DENIED", "insufficient permission")
		return ErrAccessDenied
	}

	// Prevent privilege escalation: Actor must possess all permissions of the role they are granting
	targetRole, err := s.store.GetRole(actorTenantID, roleID)
	if err != nil {
		return err
	}

	actorPerms, err := s.store.GetUserPermissions(actorTenantID, actorUserID)
	if err != nil {
		return err
	}

	for _, p := range targetRole.Permissions {
		if !actorPerms[p] {
			s.logAdminAction(actorTenantID, actorUserID, "role:"+roleID, "assign", "DENIED", "privilege escalation attempt")
			return ErrPrivilegeEscalation
		}
	}

	if err := s.store.AssignRoleToUser(actorTenantID, targetUserID, roleID); err != nil {
		return err
	}

	s.logAdminAction(actorTenantID, actorUserID, "user:"+targetUserID+":role:"+roleID, "assign", "SUCCESS", "")
	return nil
}

func (s *Service) logAdminAction(tenantID, actorID, resource, action, status, reason string) {
	_ = s.store.RecordAuditEvent(&database.AuditEvent{
		TenantID:  tenantID,
		ActorID:   actorID,
		EventType: "ADMIN_CHANGE",
		Resource:  resource,
		Action:    action,
		Status:    status,
		Reason:    reason,
		Timestamp: time.Now().UTC(),
	})
}
