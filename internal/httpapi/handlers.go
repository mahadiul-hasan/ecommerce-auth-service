// Package httpapi exposes the auth service over HTTP/JSON. The public
// API goes through the gateway + GraphQL; these endpoints serve the
// web/mobile frontends' auth flows and health checks.
package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/mahadiul-hasan/ecommerce-auth-service/internal/auth"
	"github.com/mahadiul-hasan/ecommerce-auth-service/internal/service"
)

type Handler struct {
	svc          *service.AuthService
	cookieSecure bool
	ping         func(ctx context.Context) error
}

func New(svc *service.AuthService, cookieSecure bool, ping func(ctx context.Context) error) *Handler {
	return &Handler{svc: svc, cookieSecure: cookieSecure, ping: ping}
}

// Routes returns the HTTP mux.
//
//	GET  /healthz        liveness
//	GET  /readyz         readiness (checks the store)
//	POST /auth/register  {email, name, password}
//	POST /auth/login     {email, password}        -> sets cookies
//	POST /auth/refresh   (refresh cookie)         -> rotates cookies
//	POST /auth/logout    (refresh cookie)         -> clears cookies
//	POST /auth/verify-email {token}
//	GET  /auth/validate  Authorization: Bearer …  -> claims
func (h *Handler) Routes() http.Handler {
	mux := http.NewServeMux()
	health := func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	}
	mux.HandleFunc("GET /healthz", health)
	mux.HandleFunc("GET /health", health)
	mux.HandleFunc("GET /readyz", h.readyz)
	mux.HandleFunc("POST /auth/register", h.register)
	mux.HandleFunc("POST /auth/login", h.login)
	mux.HandleFunc("POST /auth/refresh", h.refresh)
	mux.HandleFunc("POST /auth/logout", h.logout)
	mux.HandleFunc("POST /auth/verify-email", h.verifyEmail)
	mux.HandleFunc("GET /auth/validate", h.validate)
	return mux
}

func (h *Handler) readyz(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	if err := h.ping(ctx); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "not ready"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ready"})
}

type registerRequest struct {
	Email    string `json:"email"`
	Name     string `json:"name"`
	Password string `json:"password"`
}

func (h *Handler) register(w http.ResponseWriter, r *http.Request) {
	var req registerRequest
	if !decode(w, r, &req) {
		return
	}
	user, err := h.svc.Register(r.Context(), req.Email, req.Name, req.Password)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"id": user.ID, "email": user.Email, "name": user.Name, "role": user.Role,
		"message": "registered; check your email to verify your account",
	})
}

type loginRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

func (h *Handler) login(w http.ResponseWriter, r *http.Request) {
	var req loginRequest
	if !decode(w, r, &req) {
		return
	}
	tokens, err := h.svc.Login(r.Context(), req.Email, req.Password, loginContext(r))
	if err != nil {
		writeServiceError(w, err)
		return
	}
	h.setCookies(w, tokens)
	writeJSON(w, http.StatusOK, tokenResponse(tokens))
}

func (h *Handler) refresh(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie(auth.RefreshCookieName)
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "missing refresh token"})
		return
	}
	tokens, err := h.svc.Refresh(r.Context(), cookie.Value, loginContext(r))
	if err != nil {
		auth.ClearAuthCookies(w, auth.CookieOptions{Secure: h.cookieSecure})
		writeServiceError(w, err)
		return
	}
	h.setCookies(w, tokens)
	writeJSON(w, http.StatusOK, tokenResponse(tokens))
}

func (h *Handler) logout(w http.ResponseWriter, r *http.Request) {
	if cookie, err := r.Cookie(auth.RefreshCookieName); err == nil {
		_ = h.svc.Logout(r.Context(), cookie.Value)
	}
	auth.ClearAuthCookies(w, auth.CookieOptions{Secure: h.cookieSecure})
	writeJSON(w, http.StatusOK, map[string]string{"status": "logged out"})
}

func (h *Handler) verifyEmail(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Token string `json:"token"`
	}
	if !decode(w, r, &req) {
		return
	}
	if err := h.svc.VerifyEmail(r.Context(), req.Token); err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "email verified"})
}

func (h *Handler) validate(w http.ResponseWriter, r *http.Request) {
	token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if token == "" {
		if cookie, err := r.Cookie(auth.AccessCookieName); err == nil {
			token = cookie.Value
		}
	}
	claims, err := h.svc.ValidateToken(r.Context(), token)
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid token"})
		return
	}
	writeJSON(w, http.StatusOK, claims)
}

func (h *Handler) setCookies(w http.ResponseWriter, tokens *service.Tokens) {
	auth.SetAuthCookies(w, tokens.AccessToken, tokens.RefreshToken, tokens.RefreshTTL,
		auth.CookieOptions{Secure: h.cookieSecure})
}

func tokenResponse(tokens *service.Tokens) map[string]any {
	// The refresh token is deliberately NOT in the body: cookie only.
	return map[string]any{
		"access_token": tokens.AccessToken,
		"token_type":   "Bearer",
		"expires_in":   int(auth.AccessTokenTTL.Seconds()),
		"user": map[string]any{
			"id": tokens.User.ID, "email": tokens.User.Email,
			"name": tokens.User.Name, "role": tokens.User.Role,
		},
	}
}

func loginContext(r *http.Request) service.LoginContext {
	ip := r.RemoteAddr
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		ip = host
	}
	// Behind the gateway, X-Forwarded-For carries the real client IP.
	// Only trust it when the gateway is the sole ingress (production).
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		ip = strings.TrimSpace(strings.Split(xff, ",")[0])
	}
	return service.LoginContext{
		IP:        ip,
		DeviceID:  r.Header.Get("X-Device-ID"),
		UserAgent: r.UserAgent(),
	}
}

func decode(w http.ResponseWriter, r *http.Request, dst any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := json.NewDecoder(r.Body).Decode(dst); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return false
	}
	return true
}

func writeServiceError(w http.ResponseWriter, err error) {
	var locked *service.LockedError
	switch {
	case errors.As(err, &locked):
		w.Header().Set("Retry-After", fmt.Sprintf("%d", int(locked.RetryAfter.Seconds())+1))
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": locked.Error()})
	case errors.Is(err, service.ErrInvalidCredentials), errors.Is(err, service.ErrInvalidToken), errors.Is(err, service.ErrTokenReuse):
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": err.Error()})
	case errors.Is(err, service.ErrEmailExists):
		writeJSON(w, http.StatusConflict, map[string]string{"error": "email already registered"})
	case errors.Is(err, service.ErrWeakInput):
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
	default:
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
	}
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}
