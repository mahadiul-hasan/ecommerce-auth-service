// Package grpcapi is the service-to-service gRPC surface of
// auth-service. The wire contract lives in the master repo at
// contracts/auth.proto; the generated stubs are not vendored into this
// repo, so the RPCs are defined here as a plain Go interface with the
// same shapes. When the generated code is wired in, Server becomes the
// implementation of the generated AuthServiceServer interface and the
// method bodies below carry over unchanged.
package grpcapi

import (
	"context"

	"github.com/mahadiul-hasan/auth-service/internal/service"
)

// ValidateTokenRequest mirrors auth.ValidateTokenRequest in the proto.
type ValidateTokenRequest struct {
	AccessToken string
}

// ValidateTokenResponse mirrors auth.ValidateTokenResponse: the gateway
// uses it to authorize requests and to read "resource:action" grants.
type ValidateTokenResponse struct {
	Valid       bool
	UserID      string
	Role        string
	Permissions []string
	SessionID   string
}

// RevokeUserSessionsRequest mirrors auth.RevokeUserSessionsRequest
// (admin action: force-logout a user everywhere).
type RevokeUserSessionsRequest struct {
	UserID string
	Reason string
}

// AuthGRPCService is the internal contract other services depend on.
type AuthGRPCService interface {
	ValidateToken(ctx context.Context, req *ValidateTokenRequest) (*ValidateTokenResponse, error)
	RevokeUserSessions(ctx context.Context, req *RevokeUserSessionsRequest) error
}

// Server implements AuthGRPCService on top of the service layer.
type Server struct {
	svc *service.AuthService
	// revokeAll is injected from the store to keep this package thin.
	revokeAll func(ctx context.Context, userID, reason string) error
}

func NewServer(svc *service.AuthService, revokeAll func(ctx context.Context, userID, reason string) error) *Server {
	return &Server{svc: svc, revokeAll: revokeAll}
}

func (s *Server) ValidateToken(ctx context.Context, req *ValidateTokenRequest) (*ValidateTokenResponse, error) {
	claims, err := s.svc.ValidateToken(ctx, req.AccessToken)
	if err != nil {
		// Invalid token is a normal answer, not an RPC error.
		return &ValidateTokenResponse{Valid: false}, nil
	}
	return &ValidateTokenResponse{
		Valid:       true,
		UserID:      claims.Subject,
		Role:        claims.Role,
		Permissions: claims.Permissions,
		SessionID:   claims.SessionID,
	}, nil
}

func (s *Server) RevokeUserSessions(ctx context.Context, req *RevokeUserSessionsRequest) error {
	reason := req.Reason
	if reason == "" {
		reason = "admin"
	}
	return s.revokeAll(ctx, req.UserID, reason)
}

// TODO(phase-1 wiring): start a real grpc.Server in cmd/server once the
// generated stubs from master/contracts/auth.proto are available:
//
//	grpcServer := grpc.NewServer()
//	authpb.RegisterAuthServiceServer(grpcServer, grpcapi.NewServer(...))
//	grpcServer.Serve(listener on GRPC_PORT)
