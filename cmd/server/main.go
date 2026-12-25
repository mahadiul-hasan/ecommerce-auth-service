// Command server runs auth-service: HTTP API + health endpoints and
// the real gRPC server (platform.v1 AuthService) side by side. When
// RABBITMQ_URL is set, domain events go to RabbitMQ (exchange
// "platform.events"); otherwise they are only logged (dev).
package main

import (
	"context"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"google.golang.org/grpc"

	"github.com/mahadiul-hasan/ecommerce-auth-service/internal/auth"
	"github.com/mahadiul-hasan/ecommerce-auth-service/internal/events"
	platformv1 "github.com/mahadiul-hasan/ecommerce-auth-service/internal/gen/platformv1"
	"github.com/mahadiul-hasan/ecommerce-auth-service/internal/grpcapi"
	"github.com/mahadiul-hasan/ecommerce-auth-service/internal/httpapi"
	"github.com/mahadiul-hasan/ecommerce-auth-service/internal/lockout"
	"github.com/mahadiul-hasan/ecommerce-auth-service/internal/service"
	"github.com/mahadiul-hasan/ecommerce-auth-service/internal/store"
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
	// Events: RabbitMQ when RABBITMQ_URL is set, log-only otherwise.
	// The publisher dials lazily, so a broker that starts after us is
	// picked up on the first event; auth traffic never blocks on it.
	var publisher service.EventPublisher
	var rabbitPublisher *events.RabbitMQPublisher
	if rabbitURL := os.Getenv("RABBITMQ_URL"); rabbitURL != "" {
		rabbitPublisher = events.NewRabbitMQPublisher(rabbitURL)
		publisher = rabbitPublisher
		log.Print("events: publishing to RabbitMQ exchange platform.events")
	} else {
		publisher = &service.LogPublisher{}
		log.Print("WARNING: RABBITMQ_URL not set; events are logged only, not published")
	}

	svc := service.New(st, auth.NewTokenIssuer(jwtSecret), locker, publisher)

	// Real gRPC server on GRPC_PORT (default 50051).
	grpcPort := env("GRPC_PORT", "50051")
	grpcListener, err := net.Listen("tcp", ":"+grpcPort)
	if err != nil {
		log.Fatalf("listen grpc :%s: %v", grpcPort, err)
	}
	grpcServer := grpc.NewServer()
	platformv1.RegisterAuthServiceServer(grpcServer, grpcapi.NewServer(svc))
	go func() {
		log.Printf("auth-service gRPC listening on :%s", grpcPort)
		if err := grpcServer.Serve(grpcListener); err != nil {
			log.Fatalf("grpc server: %v", err)
		}
	}()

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
	grpcServer.GracefulStop()
	if rabbitPublisher != nil {
		rabbitPublisher.Close()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := server.Shutdown(ctx); err != nil {
		log.Printf("shutdown: %v", err)
	}
	log.Print("auth-service stopped")
}
