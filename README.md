# Auth Service

Identity and session service for the microservice e-commerce platform.
Independent Go service: own database, own repo
(`github.com/mahadiul-hasan/ecommerce-auth-service`), talks to other
services over gRPC (all 9 `platform.v1` AuthService RPCs on `:50051`;
vendored contract in `contracts/`, generated code committed in
`internal/gen/platformv1/`) and domain events (`user.registered`,
`user.password_reset_requested`, `auth.lockout_alert`,
`auth.refresh_token_reuse`) published to RabbitMQ exchange
`platform.events` when `RABBITMQ_URL` is set.

## What it does

- **Register / login / refresh / logout / validate / verify-email /
  password reset / change password** over HTTP (subset) + gRPC (all).
  gRPC Register self-registers customer or seller only and returns
  tokens; lockout maps to `ResourceExhausted` + `x-retry-after-seconds`
  trailer. Caller identity metadata: `x-user-id`, `x-permissions`,
  `x-store-ids`, `x-roles` (ChangePassword enforces the match).
  `AuthUser.store_ids` is always empty here — store membership lives
  in store-service; the gateway fills store scope from there.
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
  high-priority queue. (The master event schema does not declare
  `verificationToken` yet — it needs that one field added.)
- **Password reset/change**: reset token hash stored, 1h expiry,
  single-use (`migrations/0002_password_resets.sql`); reset/change
  revoke all sessions. Reset requests never reveal whether an email
  is registered.
- **Events**: envelope `{eventId, eventType, occurredAt, version,
  producer, payload}`, routing key = event type, persistent messages,
  lazy dial + reconnect. No transactional outbox yet: publishing is
  best-effort and an event during a broker outage is logged/dropped.
- **RBAC**: roles `customer`, `seller`, `store_staff`, `admin`,
  `super_admin` with `resource:action` permissions (seed matrix in
  `internal/domain`, persisted in `roles`/`permissions`/`role_permissions`).
- **SQL injection**: every query is parameterized (`$1, $2, ...` via pgx).
  No string-built SQL anywhere.

## Layout

```
cmd/server/          entrypoint: HTTP server + gRPC server + event publisher
contracts/           vendored auth.proto/common.proto + regeneration guide
internal/gen/        generated platform.v1 Go code (committed; no protoc to build)
internal/events/     RabbitMQ publisher (platform.events envelope)
internal/domain/     User, Role, Permission, Session models + RBAC matrix
internal/auth/       bcrypt, JWT issue/verify, refresh tokens, cookies
internal/lockout/    gradual lockout policy + counter store (memory; Redis next)
internal/store/      Store interface, Postgres (pgx) + in-memory implementations
internal/service/    register/login/refresh/logout/validate business logic
internal/httpapi/    HTTP handlers
internal/grpcapi/    real platform.v1 AuthServiceServer implementation
migrations/          0001_init.sql — users, roles, permissions, sessions,
                     email_verifications, login_attempts
                     0002_password_resets.sql — password-reset tokens
```

## Run locally

```bash
cp .env.example .env   # set JWT_SECRET (32+ chars); DATABASE_URL/RABBITMQ_URL optional for dev
export $(cat .env | xargs)
go run ./cmd/server    # HTTP :8081, gRPC :50051
```

Windows PowerShell (after installing Go from https://go.dev/dl):

```powershell
$env:JWT_SECRET = "change-me-at-least-32-characters-long"
go run ./cmd/server
# in another terminal, live gRPC smoke test against the running server:
$env:AUTH_GRPC_ADDR = "localhost:50051"
go test ./internal/grpcapi/ -run TestLiveGRPCSmoke -v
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
logout revocation, JWT issue/verify/tamper/expiry, password reset/change,
the RabbitMQ envelope/routing/reconnect (fake channel, no broker), and the
full gRPC surface through a real generated client (bufconn; plus the
env-gated live-TCP smoke test above). No live RabbitMQ/Postgres is needed.

## Configuration

See `.env.example`. No secrets in code; `JWT_SECRET` and `DATABASE_URL`
come from the environment.

## Next wiring (follow-ups)

- Transactional outbox for events (today: direct best-effort publish).
- Redis implementation of `lockout.CounterStore` for multi-replica counters.
- Master contracts: replace the `example.com` `go_package` placeholder
  and add `verificationToken` to the `user.registered` event schema.
