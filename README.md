# Auth Service

Identity and session service for the microservice e-commerce platform.
Independent Go service: own database, own repo, talks to other services
over gRPC (`ValidateToken`, `RevokeUserSessions` — contract in the master
repo at `contracts/auth.proto`) and domain events (`user.registered`,
`auth.lockout_alert`, `auth.refresh_token_reuse`).

## What it does

- **Register / login / refresh / logout / validate** over HTTP + gRPC skeleton.
- **Passwords**: bcrypt (cost 12). Login runs a bcrypt comparison even for
  unknown emails so timing does not reveal registered addresses.
- **Access token**: JWT (HS256), 15-minute lifetime, carries `sub`, `role`,
  `permissions` (`resource:action` RBAC grants) and `sid` (session ID).
- **Refresh token**: opaque 256-bit token, only its SHA-256 hash is stored.
  Delivered in an `HttpOnly`, `Secure`, `SameSite=Lax` cookie scoped to
  `/auth`. Lifetime: 30 days for customers, 7 days for sensitive roles
  (seller / store staff / admin).
- **Rotation + reuse detection**: every refresh revokes the presented token
  and issues a new pair in the same token family. Presenting an
  already-rotated token is treated as theft: **all** of the user's sessions
  are revoked and `auth.refresh_token_reuse` is published.
- **Gradual lockout**: consecutive failed logins lock progressively —
  1–3 failures no lock, then 30s → 2m → 5m → 15m → 1h → 6h → 24h.
  Counters are tracked independently per **account, IP, and device**;
  at 10+ failures an `auth.lockout_alert` event fires. A successful login
  resets all counters. (Counters are in-memory in this phase; the
  `lockout.CounterStore` interface is the seam for the Redis implementation.)
- **Multi-device limit**: customers 5 concurrent sessions, seller/admin 3;
  the oldest session is evicted when the limit is exceeded.
- **Email verification**: token issued at registration (hash stored, 24h
  expiry); the raw token rides the `user.registered` event so the
  notification service can send the verification email from its
  high-priority queue.
- **RBAC**: roles `customer`, `seller`, `store_staff`, `admin`,
  `super_admin` with `resource:action` permissions (seed matrix in
  `internal/domain`, persisted in `roles`/`permissions`/`role_permissions`).
- **SQL injection**: every query is parameterized (`$1, $2, ...` via pgx).
  No string-built SQL anywhere.

## Layout

```
cmd/server/          entrypoint: HTTP server + gRPC service construction
internal/domain/     User, Role, Permission, Session models + RBAC matrix
internal/auth/       bcrypt, JWT issue/verify, refresh tokens, cookies
internal/lockout/    gradual lockout policy + counter store (memory; Redis next)
internal/store/      Store interface, Postgres (pgx) + in-memory implementations
internal/service/    register/login/refresh/logout/validate business logic
internal/httpapi/    HTTP handlers
internal/grpcapi/    gRPC contract as a Go interface + implementation
                     (generated stubs from master/contracts/auth.proto plug in here)
migrations/          0001_init.sql — users, roles, permissions, sessions,
                     email_verifications, login_attempts
```

## Run locally

```bash
cp .env.example .env   # set JWT_SECRET (32+ chars); DATABASE_URL optional for dev
export $(cat .env | xargs)
go run ./cmd/server
```

Without `DATABASE_URL` the service uses the in-memory store (dev only,
data lost on restart). With Postgres, apply `migrations/0001_init.sql` first.

```bash
curl -X POST localhost:8081/auth/register -d '{"email":"a@example.com","name":"A","password":"password-123"}'
curl -i -X POST localhost:8081/auth/login -d '{"email":"a@example.com","password":"password-123"}'
curl localhost:8081/healthz
```

## Test

```bash
go vet ./...
go test ./...
```

Tests cover the lockout schedule/escalation/reset, per-level independence,
alert threshold, refresh rotation + reuse detection, device-limit eviction,
logout revocation, and JWT issue/verify/tamper/expiry.

## Configuration

See `.env.example`. No secrets in code; `JWT_SECRET` and `DATABASE_URL`
come from the environment.

## Next wiring (Phase 1 follow-ups)

- Generated gRPC stubs from `master/contracts/auth.proto` + real
  `grpc.Server` on `GRPC_PORT`.
- Redis implementation of `lockout.CounterStore` for multi-replica counters.
- RabbitMQ publisher replacing `service.LogPublisher`.
