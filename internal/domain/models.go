// Package domain holds the core auth models shared by every layer.
// It has no dependencies on storage, transport, or frameworks.
package domain

import "time"

// Role is a user's authorization role. Permissions are granted per role
// using the "resource:action" convention (e.g. "product:create").
type Role string

const (
	RoleCustomer   Role = "customer"
	RoleSeller     Role = "seller"
	RoleStoreStaff Role = "store_staff"
	RoleAdmin      Role = "admin"
	RoleSuperAdmin Role = "super_admin"
)

// IsSensitive reports whether the role gets the shorter refresh-token
// lifetime (7 days instead of 30) and the stricter device limit.
func (r Role) IsSensitive() bool {
	switch r {
	case RoleSeller, RoleStoreStaff, RoleAdmin, RoleSuperAdmin:
		return true
	default:
		return false
	}
}

// MaxDevices is the multi-device session limit for the role:
// customers may stay signed in on 5 devices, seller/admin roles on 3.
func (r Role) MaxDevices() int {
	if r.IsSensitive() {
		return 3
	}
	return 5
}

// Permission is a single "resource:action" grant, e.g. "order:read".
type Permission string

// RolePermissions is the seed RBAC matrix. In production these rows live
// in the roles/permissions tables (see migrations) and are editable by a
// super admin; this map is the fallback used to seed and to authorize
// when the DB copy has not been loaded yet.
var RolePermissions = map[Role][]Permission{
	RoleCustomer: {
		"profile:read", "profile:update",
		"order:create", "order:read",
		"cart:read", "cart:update",
		"review:create",
	},
	RoleSeller: {
		"profile:read", "profile:update",
		"store:read", "store:update",
		"product:create", "product:read", "product:update", "product:delete",
		"order:read", "order:update",
		"payout:read",
	},
	RoleStoreStaff: {
		"store:read",
		"product:read", "product:update",
		"order:read", "order:update",
	},
	RoleAdmin: {
		"user:read", "user:update",
		"store:read", "store:update", "store:approve",
		"product:read", "product:delete",
		"order:read", "order:update",
		"category:create", "category:update", "category:delete",
	},
	RoleSuperAdmin: {"*:*"},
}

// HasPermission reports whether the role grants perm. "*:*" grants all,
// and "resource:*" grants every action on that resource.
func (r Role) HasPermission(perm Permission) bool {
	for _, granted := range RolePermissions[r] {
		if granted == "*:*" || granted == perm {
			return true
		}
		// resource:* wildcard, e.g. "order:*" matches "order:read".
		if len(granted) > 2 && granted[len(granted)-2:] == ":*" &&
			len(perm) > len(granted)-1 &&
			string(perm[:len(granted)-1]) == string(granted[:len(granted)-1]) {
			return true
		}
	}
	return false
}

// Permissions returns the role's permission list as plain strings,
// ready to embed in a JWT or return over gRPC.
func (r Role) Permissions() []string {
	perms := RolePermissions[r]
	out := make([]string, len(perms))
	for i, p := range perms {
		out[i] = string(p)
	}
	return out
}

// User is a registered account. PasswordHash is a bcrypt hash; the raw
// password is never stored or logged.
type User struct {
	ID            string
	Email         string
	Name          string
	PasswordHash  string
	Role          Role
	EmailVerified bool
	CreatedAt     time.Time
	UpdatedAt     time.Time
}

// Session is one signed-in device. Only the SHA-256 hash of the refresh
// token is stored, so a database leak does not leak usable tokens.
// Sessions created by refresh-token rotation share a FamilyID; if an
// already-rotated token is presented again (reuse), the whole family —
// in fact every session of the user — is revoked.
type Session struct {
	ID               string
	UserID           string
	FamilyID         string
	RefreshTokenHash string
	DeviceID         string
	IPAddress        string
	UserAgent        string
	CreatedAt        time.Time
	LastUsedAt       time.Time
	ExpiresAt        time.Time
	RevokedAt        *time.Time
	// RevokeReason: "logout", "rotated", "reuse_detected",
	// "device_limit", "admin". Empty while the session is active.
	RevokeReason string
}

// IsActive reports whether the session can still be used at time now.
func (s *Session) IsActive(now time.Time) bool {
	return s.RevokedAt == nil && now.Before(s.ExpiresAt)
}
