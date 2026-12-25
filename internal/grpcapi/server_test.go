package grpcapi

import (
	"context"
	"net"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"

	"github.com/mahadiul-hasan/ecommerce-auth-service/internal/auth"
	platformv1 "github.com/mahadiul-hasan/ecommerce-auth-service/internal/gen/platformv1"
	"github.com/mahadiul-hasan/ecommerce-auth-service/internal/lockout"
	"github.com/mahadiul-hasan/ecommerce-auth-service/internal/service"
	"github.com/mahadiul-hasan/ecommerce-auth-service/internal/store"
)

// newTestClient boots the real gRPC server on an in-memory listener and
// returns a real generated client — the same code path the gateway uses,
// minus TCP.
func newTestClient(t *testing.T) platformv1.AuthServiceClient {
	t.Helper()
	svc := service.New(store.NewMemoryStore(),
		auth.NewTokenIssuer("test-secret-test-secret-test-secret-32"),
		lockout.NewLocker(lockout.NewMemoryStore()), &service.LogPublisher{})
	listener := bufconn.Listen(1024 * 1024)
	server := grpc.NewServer()
	platformv1.RegisterAuthServiceServer(server, NewServer(svc))
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)

	conn, err := grpc.NewClient("passthrough:///bufnet",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return listener.DialContext(ctx)
		}),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return platformv1.NewAuthServiceClient(conn)
}

func TestGRPCRegisterValidateRefreshLogout(t *testing.T) {
	client := newTestClient(t)
	ctx := context.Background()

	registered, err := client.Register(ctx, &platformv1.RegisterRequest{
		Email: "seller@example.com", Password: "password-123",
		FullName: "Seller One", RequestedRole: platformv1.Role_ROLE_SELLER,
	})
	if err != nil {
		t.Fatal(err)
	}
	if registered.GetUser().GetRole() != platformv1.Role_ROLE_SELLER ||
		registered.GetTokens().GetAccessToken() == "" ||
		registered.GetTokens().GetRefreshToken() == "" ||
		registered.GetTokens().GetAccessTokenExpiresAt() == 0 {
		t.Fatalf("register response = %+v", registered)
	}

	validated, err := client.ValidateToken(ctx, &platformv1.ValidateTokenRequest{
		AccessToken: registered.GetTokens().GetAccessToken(),
	})
	if err != nil || !validated.GetValid() ||
		validated.GetUser().GetEmail() != "seller@example.com" ||
		len(validated.GetUser().GetPermissions()) == 0 {
		t.Fatalf("validate = %+v err=%v", validated, err)
	}

	// Refresh rotates: new pair, old refresh token is then reuse.
	refreshed, err := client.Refresh(ctx, &platformv1.RefreshRequest{
		RefreshToken: registered.GetTokens().GetRefreshToken(),
	})
	if err != nil || refreshed.GetRefreshToken() == registered.GetTokens().GetRefreshToken() {
		t.Fatalf("refresh = %+v err=%v", refreshed, err)
	}

	// ChangePassword with matching caller-identity metadata.
	userID := registered.GetUser().GetUserId()
	identityCtx := metadata.AppendToOutgoingContext(ctx,
		"x-user-id", userID, "x-roles", "seller", "x-store-ids", "store-1",
		"x-permissions", "product:create")
	if _, err := client.ChangePassword(identityCtx, &platformv1.ChangePasswordRequest{
		UserId: userID, CurrentPassword: "password-123", NewPassword: "new-password-456",
	}); err != nil {
		t.Fatal(err)
	}
	// All sessions revoked by the password change.
	if _, err := client.Refresh(ctx, &platformv1.RefreshRequest{
		RefreshToken: refreshed.GetRefreshToken(),
	}); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("refresh after change-password err=%v, want Unauthenticated", err)
	}

	// Login with the new password, then logout kills the session.
	loggedIn, err := client.Login(ctx, &platformv1.LoginRequest{
		Email: "seller@example.com", Password: "new-password-456", IpAddress: "203.0.113.9",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Logout(ctx, &platformv1.LogoutRequest{
		RefreshToken: loggedIn.GetTokens().GetRefreshToken(),
	}); err != nil {
		t.Fatal(err)
	}
	afterLogout, err := client.ValidateToken(ctx, &platformv1.ValidateTokenRequest{
		AccessToken: loggedIn.GetTokens().GetAccessToken(),
	})
	if err != nil || afterLogout.GetValid() {
		t.Fatalf("validate after logout = %+v err=%v", afterLogout, err)
	}
}

func TestGRPCRegisterRejectsAdminRoleAndIdentityMismatch(t *testing.T) {
	client := newTestClient(t)
	ctx := context.Background()

	if _, err := client.Register(ctx, &platformv1.RegisterRequest{
		Email: "admin@example.com", Password: "password-123",
		FullName: "Nope", RequestedRole: platformv1.Role_ROLE_ADMIN,
	}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("admin self-register err=%v, want InvalidArgument", err)
	}

	registered, err := client.Register(ctx, &platformv1.RegisterRequest{
		Email: "user@example.com", Password: "password-123", FullName: "User",
	})
	if err != nil {
		t.Fatal(err)
	}
	otherCtx := metadata.AppendToOutgoingContext(ctx, "x-user-id", "someone-else")
	if _, err := client.ChangePassword(otherCtx, &platformv1.ChangePasswordRequest{
		UserId:          registered.GetUser().GetUserId(),
		CurrentPassword: "password-123", NewPassword: "new-password-456",
	}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("identity mismatch err=%v, want PermissionDenied", err)
	}

	// Password-reset request for an unknown email still succeeds.
	if _, err := client.RequestPasswordReset(ctx, &platformv1.RequestPasswordResetRequest{
		Email: "ghost@example.com",
	}); err != nil {
		t.Fatal(err)
	}
	// Reset with a bogus token is Unauthenticated.
	if _, err := client.ResetPassword(ctx, &platformv1.ResetPasswordRequest{
		Token: "bogus", NewPassword: "new-password-456",
	}); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("bogus reset err=%v, want Unauthenticated", err)
	}
	// VerifyEmail with a bogus token is Unauthenticated.
	if _, err := client.VerifyEmail(ctx, &platformv1.VerifyEmailRequest{Token: "bogus"}); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("bogus verify err=%v, want Unauthenticated", err)
	}
}
