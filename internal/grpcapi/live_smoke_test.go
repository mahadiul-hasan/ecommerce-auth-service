package grpcapi

import (
	"context"
	"os"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	platformv1 "github.com/mahadiul-hasan/ecommerce-auth-service/internal/gen/platformv1"
)

// TestLiveGRPCSmoke dials a running auth-service over TCP. It is
// skipped unless AUTH_GRPC_ADDR is set, e.g.:
//
//	AUTH_GRPC_ADDR=localhost:50051 go test ./internal/grpcapi/ -run TestLiveGRPCSmoke -v
func TestLiveGRPCSmoke(t *testing.T) {
	addr := os.Getenv("AUTH_GRPC_ADDR")
	if addr == "" {
		t.Skip("AUTH_GRPC_ADDR not set; skipping live smoke test")
	}
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	client := platformv1.NewAuthServiceClient(conn)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	email := "smoke-" + time.Now().Format("20060102150405") + "@example.com"
	registered, err := client.Register(ctx, &platformv1.RegisterRequest{
		Email: email, Password: "password-123", FullName: "Smoke Test",
	})
	if err != nil {
		t.Fatal(err)
	}
	validated, err := client.ValidateToken(ctx, &platformv1.ValidateTokenRequest{
		AccessToken: registered.GetTokens().GetAccessToken(),
	})
	if err != nil || !validated.GetValid() {
		t.Fatalf("validate = %+v err=%v", validated, err)
	}
}
