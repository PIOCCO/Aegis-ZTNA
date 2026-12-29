package iam

import "aegisztna/internal/database"

// Predefined Permission Constants
const (
	// IAM Permissions
	PermUserCreate  = "user:create"
	PermUserDisable = "user:disable"
	PermUserRead    = "user:read"
	PermGroupManage = "group:manage"
	PermRoleAssign  = "role:assign"

	// Device Permissions
	PermDeviceRegister = "device:register"
	PermDeviceManage   = "device:manage"
	PermDeviceRead     = "device:read"

	// Policy Permissions
	PermPolicyCreate = "policy:create"
	PermPolicyModify = "policy:modify"
	PermPolicyRead   = "policy:read"

	// Application Permissions
	PermAppCreate = "app:create"
	PermAppAccess = "app:access"
	PermAppRead   = "app:read"

	// Audit Permissions
	PermAuditRead = "audit:read"
)

// Predefined Standard Role Names
const (
	RoleTenantAdmin      = "Tenant Administrator"
	RoleSecurityAdmin    = "Security Administrator"
	RoleApplicationAdmin = "Application Administrator"
	RoleSecurityAnalyst  = "Security Analyst"
	RoleStandardUser     = "Standard User"
	RoleAuditor          = "Auditor"
)

// GetStandardRoles returns the default system roles and their assigned permissions for a new tenant.
func GetStandardRoles(tenantID string) []*database.Role {
	return []*database.Role{
		{
			ID:           "role-tenant-admin",
			TenantID:     tenantID,
			Name:         RoleTenantAdmin,
			Description:  "Full administrative authority over tenant resources, users, and configurations.",
			IsSystemRole: true,
			Permissions: []string{
				PermUserCreate, PermUserDisable, PermUserRead, PermGroupManage, PermRoleAssign,
				PermDeviceRegister, PermDeviceManage, PermDeviceRead,
				PermPolicyCreate, PermPolicyModify, PermPolicyRead,
				PermAppCreate, PermAppAccess, PermAppRead,
				PermAuditRead,
			},
		},
		{
			ID:           "role-sec-admin",
			TenantID:     tenantID,
			Name:         RoleSecurityAdmin,
			Description:  "Authority over Zero Trust access policies, device postures, and audit monitoring.",
			IsSystemRole: true,
			Permissions: []string{
				PermDeviceRegister, PermDeviceManage, PermDeviceRead,
				PermPolicyCreate, PermPolicyModify, PermPolicyRead,
				PermUserRead, PermAuditRead,
			},
		},
		{
			ID:           "role-app-admin",
			TenantID:     tenantID,
			Name:         RoleApplicationAdmin,
			Description:  "Authority to register, configure, and monitor applications within the tenant.",
			IsSystemRole: true,
			Permissions: []string{
				PermAppCreate, PermAppRead, PermAppAccess, PermUserRead,
			},
		},
		{
			ID:           "role-sec-analyst",
			TenantID:     tenantID,
			Name:         RoleSecurityAnalyst,
			Description:  "Read-only visibility across security policies, device trust, and audit logs.",
			IsSystemRole: true,
			Permissions: []string{
				PermDeviceRead, PermPolicyRead, PermAuditRead, PermUserRead,
			},
		},
		{
			ID:           "role-auditor",
			TenantID:     tenantID,
			Name:         RoleAuditor,
			Description:  "Dedicated role for compliance and forensic auditing across change histories.",
			IsSystemRole: true,
			Permissions: []string{
				PermAuditRead, PermPolicyRead, PermDeviceRead, PermUserRead,
			},
		},
		{
			ID:           "role-standard-user",
			TenantID:     tenantID,
			Name:         RoleStandardUser,
			Description:  "Standard employee identity with access to authorized applications.",
			IsSystemRole: true,
			Permissions: []string{
				PermAppAccess,
			},
		},
	}
}
