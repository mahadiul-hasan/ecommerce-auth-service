package auth

import (
	"net/http"
	"time"
)

const (
	AccessCookieName  = "access_token"
	RefreshCookieName = "refresh_token"
)

// CookieOptions controls cookie flags. Secure must be true in
// production (HTTPS only); disable it only for local http development.
type CookieOptions struct {
	Secure bool
}

// SetAuthCookies writes the access and refresh tokens as HttpOnly
// cookies so JavaScript (and therefore XSS) cannot read them.
// The refresh cookie is scoped to /auth so it is only sent to the
// refresh/logout endpoints, not on every API request.
func SetAuthCookies(w http.ResponseWriter, accessToken, refreshToken string, refreshTTL time.Duration, opts CookieOptions) {
	http.SetCookie(w, &http.Cookie{
		Name:     AccessCookieName,
		Value:    accessToken,
		Path:     "/",
		MaxAge:   int(AccessTokenTTL.Seconds()),
		HttpOnly: true,
		Secure:   opts.Secure,
		SameSite: http.SameSiteLaxMode,
	})
	http.SetCookie(w, &http.Cookie{
		Name:     RefreshCookieName,
		Value:    refreshToken,
		Path:     "/auth",
		MaxAge:   int(refreshTTL.Seconds()),
		HttpOnly: true,
		Secure:   opts.Secure,
		SameSite: http.SameSiteLaxMode,
	})
}

// ClearAuthCookies expires both cookies (logout).
func ClearAuthCookies(w http.ResponseWriter, opts CookieOptions) {
	for _, c := range []struct{ name, path string }{
		{AccessCookieName, "/"},
		{RefreshCookieName, "/auth"},
	} {
		http.SetCookie(w, &http.Cookie{
			Name:     c.name,
			Value:    "",
			Path:     c.path,
			MaxAge:   -1,
			HttpOnly: true,
			Secure:   opts.Secure,
			SameSite: http.SameSiteLaxMode,
		})
	}
}
