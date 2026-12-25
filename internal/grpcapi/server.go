// Package grpcapi is the real gRPC surface of auth-service: it
// implements platformv1.AuthServiceServer (generated from the vendored
// contracts/auth.proto + contracts/common.proto) on top of the service
// layer, which owns lockout, refresh rotation/reuse detection, and
// password hashing. This package only translates proto <-> domain and
// maps errors to gRPC status codes.
//
// Caller identity: the gateway forwards the authenticated caller as
// metadata — x-user-id, x-permissions (comma-separated
// "resource:action"), x-store-ids (comma-separated), x-roles
// (comma-separated). Register/Login/Refresh/Logout/VerifyEmail/
// RequestPasswordReset/ResetPassword are credential-bearing calls and
// need no caller identity. ChangePassword: when x-user-id is present
// it must match the request user_id (or x-roles must contain admin /
// super_admin), otherwise PermissionDenied. When the metadata is
// absent the call still requires the current password, which is the
// proof of identity; the gateway must always set the metadata in
// production so a stolen session cannot change another user's password
// even with a guessed current password.
package grpcapi

import (
	"context"
	"errors"
	"strconv"
	"strings"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/mahadiul-hasan/ecommerce-auth-service/internal/domain"
	platformv1 "github.com/mahadiul-hasan/ecommerce-auth-service/internal/gen/platformv1"
	"github.com/mahadiul-hasan/ecommerce-auth-service/internal/service"
)

// Server implements platformv1.AuthServiceServer.
type Server struct {
	platformv1.UnimplementedAuthServiceServer
	svc *service.AuthService
}

func NewServer(svc *service.AuthService) *Server {
	return &Server{svc: svc}
}

// callerIdentity is the gateway-forwarded identity metadata.
type callerIdentity struct {
	UserID      string
	Permissions []string
	StoreIDs    []string
	Roles       []string
}

func identityFromContext(ctx context.Context) callerIdentity {
	md, _ := metadata.FromIncomingContext(ctx)
	first := func(key string) string {
		if values := md.Get(key); len(values) > 0 {
			return strings.TrimSpace(values[0])
		}
		return ""
	}
	split := func(key string) []string {
		raw := first(key)
		if raw == "" {
			return nil
		}
		parts := strings.Split(raw, ",")
		out := parts[:0]
		for _, part := range parts {
			if part = strings.TrimSpace(part); part != "" {
				out = append(out, part)
			}
		}
		return out
	}
	return callerIdentity{
		UserID:      first("x-user-id"),
		Permissions: split("x-permissions"),
		StoreIDs:    split("x-store-ids"),
		Roles:       split("x-roles"),
	}
}

func (id callerIdentity) isAdmin() bool {
	for _, role := range id.Roles {
		if role == string(domain.RoleAdmin) || role == string(domain.RoleSuperAdmin) {
			return true
		}
	}
	return false
}

// loginContextFromMetadata picks up gateway-forwarded client facts for
// lockout/session records when the request message does not carry them.
func loginContextFromMetadata(ctx context.Context) service.LoginContext {
	md, _ := metadata.FromIncomingContext(ctx)
	first := func(key string) string {
		if values := md.Get(key); len(values) > 0 {
			return values[0]
		}
		return ""
	}
	return service.LoginContext{
		IP:        first("x-client-ip"),
		DeviceID:  first("x-device-id"),
		UserAgent: first("x-user-agent"),
	}
}

func roleToProto(role domain.Role) platformv1.Role {
	switch role {
	case domain.RoleCustomer:
		return platformv1.Role_ROLE_CUSTOMER
	case domain.RoleSeller:
		return platformv1.Role_ROLE_SELLER
	case domain.RoleStoreStaff:
		return platformv1.Role_ROLE_STORE_STAFF
	case domain.RoleAdmin:
		return platformv1.Role_ROLE_ADMIN
	case domain.RoleSuperAdmin:
		return platformv1.Role_ROLE_SUPER_ADMIN
	default:
		return platformv1.Role_ROLE_UNSPECIFIED
	}
}

func roleFromProto(role platformv1.Role) (domain.Role, bool) {
	switch role {
	case platformv1.Role_ROLE_UNSPECIFIED, platformv1.Role_ROLE_CUSTOMER:
		return domain.RoleCustomer, true
	case platformv1.Role_ROLE_SELLER:
		return domain.RoleSeller, true
	default:
		// store_staff/admin/super_admin are never self-registered.
		return "", false
	}
}

func authUser(user *domain.User) *platformv1.AuthUser {
	return &platformv1.AuthUser{
		UserId:        user.ID,
		Email:         user.Email,
		FullName:      user.Name,
		Role:          roleToProto(user.Role),
		EmailVerified: user.EmailVerified,
		Permissions:   user.Role.Permissions(),
		// Store memberships live in store-service, not here; the
		// gateway fills store scope from store-service CheckStoreAccess.
		StoreIds: []string{},
	}
}

func tokenPair(tokens *service.Tokens) *platformv1.TokenPair {
	return &platformv1.TokenPair{
		AccessToken:           tokens.AccessToken,
		RefreshToken:          tokens.RefreshToken,
		AccessTokenExpiresAt:  tokens.AccessExpiresAt,
		RefreshTokenExpiresAt: tokens.RefreshExpiresAt,
	}
}

func authResponse(tokens *service.Tokens) *platformv1.AuthResponse {
	return &platformv1.AuthResponse{User: authUser(tokens.User), Tokens: tokenPair(tokens)}
}

// mapError translates service errors to gRPC status codes without
// leaking internals. Lockout carries x-retry-after-seconds metadata.
func mapError(ctx context.Context, err error) error {
	var locked *service.LockedError
	switch {
	case errors.As(err, &locked):
		_ = grpc.SetTrailer(ctx, metadata.Pairs(
			"x-retry-after-seconds", strconv.Itoa(int(locked.RetryAfter.Seconds())+1)))
		return status.Error(codes.ResourceExhausted, locked.Error())
	case errors.Is(err, service.ErrWeakInput):
		return status.Error(codes.InvalidArgument, err.Error())
	case errors.Is(err, service.ErrEmailExists):
		return status.Error(codes.AlreadyExists, "email already registered")
	case errors.Is(err, service.ErrInvalidCredentials),
		errors.Is(err, service.ErrInvalidToken),
		errors.Is(err, service.ErrTokenReuse):
		return status.Error(codes.Unauthenticated, err.Error())
	default:
		return status.Error(codes.Internal, "internal error")
	}
}

func (s *Server) Register(ctx context.Context, req *platformv1.RegisterRequest) (*platformv1.AuthResponse, error) {
	role, ok := roleFromProto(req.GetRequestedRole())
	if !ok {
		return nil, status.Error(codes.InvalidArgument,
			"self-registration is customer or seller only")
	}
	tokens, err := s.svc.RegisterAccount(ctx, req.GetEmail(), req.GetFullName(),
		req.GetPassword(), role, loginContextFromMetadata(ctx))
	if err != nil {
		return nil, mapError(ctx, err)
	}
	return authResponse(tokens), nil
}

func (s *Server) Login(ctx context.Context, req *platformv1.LoginRequest) (*platformv1.AuthResponse, error) {
	lc := loginContextFromMetadata(ctx)
	if req.GetIpAddress() != "" {
		lc.IP = req.GetIpAddress()
	}
	if req.GetUserAgent() != "" {
		lc.UserAgent = req.GetUserAgent()
	}
	tokens, err := s.svc.Login(ctx, req.GetEmail(), req.GetPassword(), lc)
	if err != nil {
		return nil, mapError(ctx, err)
	}
	return authResponse(tokens), nil
}

func (s *Server) Refresh(ctx context.Context, req *platformv1.RefreshRequest) (*platformv1.TokenPair, error) {
	tokens, err := s.svc.Refresh(ctx, req.GetRefreshToken(), loginContextFromMetadata(ctx))
	if err != nil {
		return nil, mapError(ctx, err)
	}
	return tokenPair(tokens), nil
}

func (s *Server) Logout(ctx context.Context, req *platformv1.LogoutRequest) (*platformv1.Empty, error) {
	if err := s.svc.Logout(ctx, req.GetRefreshToken()); err != nil {
		return nil, mapError(ctx, err)
	}
	return &platformv1.Empty{}, nil
}

// ValidateToken never errors for a bad token: valid=false is the answer.
func (s *Server) ValidateToken(ctx context.Context, req *platformv1.ValidateTokenRequest) (*platformv1.ValidateTokenResponse, error) {
	_, user, err := s.svc.ValidateAccessToken(ctx, req.GetAccessToken())
	if err != nil {
		return &platformv1.ValidateTokenResponse{Valid: false}, nil
	}
	return &platformv1.ValidateTokenResponse{Valid: true, User: authUser(user)}, nil
}

func (s *Server) VerifyEmail(ctx context.Context, req *platformv1.VerifyEmailRequest) (*platformv1.Empty, error) {
	if err := s.svc.VerifyEmail(ctx, req.GetToken()); err != nil {
		return nil, mapError(ctx, err)
	}
	return &platformv1.Empty{}, nil
}

// RequestPasswordReset always succeeds outwardly (no email enumeration).
func (s *Server) RequestPasswordReset(ctx context.Context, req *platformv1.RequestPasswordResetRequest) (*platformv1.Empty, error) {
	if err := s.svc.RequestPasswordReset(ctx, req.GetEmail()); err != nil {
		return nil, mapError(ctx, err)
	}
	return &platformv1.Empty{}, nil
}

func (s *Server) ResetPassword(ctx context.Context, req *platformv1.ResetPasswordRequest) (*platformv1.Empty, error) {
	if err := s.svc.ResetPassword(ctx, req.GetToken(), req.GetNewPassword()); err != nil {
		return nil, mapError(ctx, err)
	}
	return &platformv1.Empty{}, nil
}

func (s *Server) ChangePassword(ctx context.Context, req *platformv1.ChangePasswordRequest) (*platformv1.Empty, error) {
	identity := identityFromContext(ctx)
	if identity.UserID != "" && identity.UserID != req.GetUserId() && !identity.isAdmin() {
		return nil, status.Error(codes.PermissionDenied,
			"caller identity does not match the account being changed")
	}
	if err := s.svc.ChangePassword(ctx, req.GetUserId(), req.GetCurrentPassword(), req.GetNewPassword()); err != nil {
		return nil, mapError(ctx, err)
	}
	return &platformv1.Empty{}, nil
}
