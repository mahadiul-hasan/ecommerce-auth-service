// Command server runs auth-service: HTTP API + health endpoints, with
// the gRPC service constructed alongside (see internal/grpcapi for the
// wiring TODO once generated proto stubs land).
package main

import (
	"context"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/mahadiul-hasan/auth-service/internal/auth"
	"github.com/mahadiul-hasan/auth-service/internal/grpcapi"
	"github.com/mahadiul-hasan/auth-service/internal/httpapi"
	"github.com/mahadiul-hasan/auth-service/internal/lockout"
	"github.com/mahadiul-hasan/auth-service/internal/service"
	"github.com/mahadiul-hasan/auth-service/internal/store"
)

func env(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func main() {
	jwtSecret := os.Getenv("JWT_SECRET")
	if len(jwtSecret) < 32 {
		log.Fatal("JWT_SECRET must be set to at least 32 characters (see .env.example)")
	}

	var st store.Store
	if databaseURL := os.Getenv("DATABASE_URL"); databaseURL != "" {
		pg, err := store.NewPostgresStore(databaseURL)
		if err != nil {
			log.Fatalf("connect postgres: %v", err)
		}
		st = pg
		log.Print("using Postgres store")
	} else {
		st = store.NewMemoryStore()
		log.Print("WARNING: DATABASE_URL not set; using in-memory store (dev only)")
	}

	// Lockout counters: in-memory for now; production swaps in the Redis
	// implementation of lockout.CounterStore so replicas share counters.
	locker := lockout.NewLocker(lockout.NewMemoryStore())
	// Events: log publisher for now; production publishes to RabbitMQ.
	publisher := &service.LogPublisher{}

	svc := service.New(st, auth.NewTokenIssuer(jwtSecret), locker, publisher)

	// Construct the gRPC service so its wiring is exercised at startup.
	_ = grpcapi.NewServer(svc, func(ctx context.Context, userID, reason string) error {
		return st.RevokeAllUserSessions(ctx, userID, reason, time.Now())
	})
	log.Printf("gRPC service ready (skeleton; will listen on :%s once proto stubs land)",
		env("GRPC_PORT", "50051"))

	handler := httpapi.New(svc, env("COOKIE_SECURE", "true") == "true", st.Ping)
	server := &http.Server{
		Addr:              ":" + env("HEALTH_PORT", env("HTTP_PORT", "8081")),
		Handler:           handler.Routes(),
		ReadHeaderTimeout: 5 * time.Second,
	}

	go func() {
		log.Printf("auth-service listening on %s", server.Addr)
		if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("http server: %v", err)
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	<-stop
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := server.Shutdown(ctx); err != nil {
		log.Printf("shutdown: %v", err)
	}
	log.Print("auth-service stopped")
}
