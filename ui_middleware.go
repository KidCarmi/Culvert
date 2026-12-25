package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
)

// tlsErrorFilter is an io.Writer that suppresses noisy TLS handshake errors
// from Go's http.Server.ErrorLog. These are expected when clients connect to
// a self-signed admin UI and reject the certificate.
type tlsErrorFilter struct{}

func (f *tlsErrorFilter) Write(p []byte) (int, error) {
	if strings.Contains(string(p), "TLS handshake error") {
		return len(p), nil // silently discard
	}
	// Forward non-TLS errors to the application logger.
	logger.Printf("HTTP: %s", strings.TrimSpace(string(p)))
	return len(p), nil
}

// cspNonce generates a cryptographically random 16-byte base64 nonce for CSP.
func cspNonce() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		// crypto/rand failure means the system entropy source is broken.
		// Fail closed: return an empty nonce so the CSP blocks all scripts
		// rather than allowing a predictable nonce to bypass the policy.
		logger.Printf("ERROR: crypto/rand failed for CSP nonce: %v", err)
		return ""
	}
	return hex.EncodeToString(b)
}

// cspNonceKey is the context key for passing the per-request CSP nonce from
// the index.html handler to securityMiddleware.
type cspNonceKey struct{}

// uiAllowedNets is the optional allowlist for admin panel access.
// Empty = allow from any IP. Populated via -ui-allow-ip flag or /api/ui-allow-ips.
var (
	uiAllowedNetsMu sync.RWMutex
	uiAllowedNets   []*net.IPNet
)

// AddUIAllowedCIDR adds a CIDR to the UI access allowlist.
func AddUIAllowedCIDR(cidr string) error {
	_, n, err := net.ParseCIDR(strings.TrimSpace(cidr))
	if err != nil {
		// Try as bare IP.
		ip := net.ParseIP(strings.TrimSpace(cidr))
		if ip == nil {
			return fmt.Errorf("invalid IP/CIDR: %s", cidr)
		}
		bits := 32
		if ip.To4() == nil {
			bits = 128
		}
		n = &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)}
	}
	uiAllowedNetsMu.Lock()
	uiAllowedNets = append(uiAllowedNets, n)
	uiAllowedNetsMu.Unlock()
	return nil
}

// SetUIAllowedCIDRs replaces the full allowlist. An invalid entry returns an
// error without changing the live list.
func SetUIAllowedCIDRs(cidrs []string) error {
	nets, err := parseUIAllowedCIDRs(cidrs)
	if err != nil {
		return err
	}
	setUIAllowedNets(nets)
	return nil
}

// setUIAllowedNets publishes an already-validated allowlist.
func setUIAllowedNets(nets []*net.IPNet) {
	uiAllowedNetsMu.Lock()
	uiAllowedNets = nets
	uiAllowedNetsMu.Unlock()
}

// parseUIAllowedCIDRs validates an allowlist (CIDRs or bare IPs; blank
// entries skipped) without applying it.
func parseUIAllowedCIDRs(cidrs []string) ([]*net.IPNet, error) {
	nets := make([]*net.IPNet, 0, len(cidrs))
	for _, c := range cidrs {
		c = strings.TrimSpace(c)
		if c == "" {
			continue
		}
		_, n, err := net.ParseCIDR(c)
		if err != nil {
			ip := net.ParseIP(c)
			if ip == nil {
				return nil, fmt.Errorf("invalid IP/CIDR: %s", c)
			}
			bits := 32
			if ip.To4() == nil {
				bits = 128
			}
			n = &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)}
		}
		nets = append(nets, n)
	}
	return nets, nil
}

// uiAllowlistContains reports whether a NON-EMPTY allowlist admits ip. It is
// the one admission predicate shared by uiIPGuardMiddleware and the
// /api/ui-allow-ips self-lockout check, so the two cannot disagree. A nil ip
// (unparsable client address) is never admitted.
func uiAllowlistContains(allowed []*net.IPNet, ip net.IP) bool {
	if ip == nil {
		return false
	}
	for _, cidr := range allowed {
		if cidr.Contains(ip) {
			return true
		}
	}
	return false
}

// ListUIAllowedCIDRs returns the current allowlist as strings.
func ListUIAllowedCIDRs() []string {
	uiAllowedNetsMu.RLock()
	defer uiAllowedNetsMu.RUnlock()
	out := make([]string, len(uiAllowedNets))
	for i, n := range uiAllowedNets {
		out[i] = n.String()
	}
	return out
}

// uiAllowIPsSelfLockout returns the refusal message when a non-empty
// allowlist would not admit the caller, "" when it is safe to apply. The
// caller's address is resolved exactly as uiIPGuardMiddleware resolves it
// (realClientIP, trusted-proxy aware) and tested with the same predicate, so
// behind a trusted reverse proxy the X-Forwarded-For client is what must be
// covered. An empty list (allow all) is always safe. An address that cannot
// be parsed is refused: the guard would refuse that caller too.
func uiAllowIPsSelfLockout(r *http.Request, nets []*net.IPNet) string {
	if len(nets) == 0 {
		return ""
	}
	ip := net.ParseIP(realClientIP(r))
	if ip == nil {
		return "refused: could not determine your client IP address, so this allowlist " +
			"could lock you out of the admin panel; nothing was changed"
	}
	if uiAllowlistContains(nets, ip) {
		return ""
	}
	return fmt.Sprintf("refused: the allowlist does not include your client IP %s, so it would "+
		"lock you out of the admin panel; add %s (or a range covering it) or send an empty "+
		"list to allow all; nothing was changed", ip, ip)
}

// uiIPGuardMiddleware blocks requests from IPs not in uiAllowedNets.
// When the allowlist is empty all IPs are permitted (default behaviour).
func uiIPGuardMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		uiAllowedNetsMu.RLock()
		allowed := uiAllowedNets
		uiAllowedNetsMu.RUnlock()
		if len(allowed) == 0 {
			next.ServeHTTP(w, r)
			return
		}
		// RISK-019: match the allowlist against the real client behind a
		// configured trusted proxy, so the admin-IP allowlist keeps working
		// when the panel is fronted by an L7 proxy (falls back to direct peer).
		if uiAllowlistContains(allowed, net.ParseIP(realClientIP(r))) {
			next.ServeHTTP(w, r)
			return
		}
		http.Error(w, "Forbidden: admin panel access restricted by IP", http.StatusForbidden)
	})
}

// securityMiddleware sets restrictive CORS and security headers.
// CSRF protection is based on same-origin check (Origin == Host), not
// localhost-only, so the UI works from any IP the admin uses.
func securityMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// ── Security headers ─────────────────────────────────────────────────
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-Xss-Protection", "1; mode=block")
		w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
		// CSP: generate a per-request nonce and pass it to handlers via context.
		// The index.html handler reads this to inject into <script> tags.
		nonce := cspNonce()
		r = r.WithContext(context.WithValue(r.Context(), cspNonceKey{}, nonce))
		w.Header().Set("Content-Security-Policy",
			fmt.Sprintf("default-src 'self'; frame-ancestors 'none'; script-src 'self' 'nonce-%s'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'", nonce))

		// ── CORS: allow same-origin requests (reflect the origin back) ───────
		origin := r.Header.Get("Origin")
		if origin != "" && isSameOrigin(r, origin) {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
			w.Header().Set("Access-Control-Max-Age", "86400")
			w.Header().Set("Vary", "Origin")
		}

		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}

		// ── CSRF: reject state-changing requests from a foreign origin ────────
		// Browsers send Origin on cross-site requests; if it's present and
		// doesn't match our Host header it's a cross-site forgery attempt.
		// Requests without Origin (curl, API clients) are allowed through.
		isMutating := r.Method == http.MethodPost || r.Method == http.MethodPut || r.Method == http.MethodDelete
		if origin != "" && !isSameOrigin(r, origin) && isMutating {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}

		// ── Body size limit on mutating requests ─────────────────────────────
		if isMutating {
			r.Body = http.MaxBytesReader(w, r.Body, 1<<20) // 1 MiB
		}

		// ── API rate limit on mutating requests ──────────────────────────────
		if isMutating && strings.HasPrefix(r.URL.Path, "/api/") {
			ip := realClientIP(r) // RISK-019: real client behind a trusted proxy
			if !apiLimiter.Allow(ip) {
				http.Error(w, "Too Many Requests", http.StatusTooManyRequests)
				return
			}
		}

		next.ServeHTTP(w, r)
	})
}

// isSameOrigin returns true when the Origin header matches the request's Host.
// This is the correct CSRF protection for single-origin admin UIs: any IP is
// fine as long as the request comes from the same scheme+host+port as the UI.
// When Culvert sits behind a reverse proxy, X-Forwarded-Host carries the
// original Host header — we accept that as an alternative match target.
func isSameOrigin(r *http.Request, origin string) bool {
	if origin == "" {
		return true // no Origin = direct tool access — not a browser cross-site request
	}
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	originHost := u.Host
	if strings.EqualFold(originHost, r.Host) {
		return true
	}
	// Behind a reverse proxy the original Host is forwarded as X-Forwarded-Host.
	if fwd := r.Header.Get("X-Forwarded-Host"); fwd != "" && strings.EqualFold(originHost, fwd) {
		return true
	}
	return false
}

// isPublicUIAuthPath reports whether path is always public in uiAuthMiddleware:
// setup bootstrap, specific auth endpoints (login/logout/status), IdP
// callbacks, /proxy.pac (Windows clients need it without credentials), and
// the cluster node-bootstrap dispatch (apiBootstrapRouter): its own
// single-use, time-limited enrollment token IS the auth (see bootstrap.go
// and the uiRoutes "gating delegated to handler" note) — the generated
// onboarding `curl` runs from a brand-new host that has no session cookie or
// credentials, so this must stay reachable even after cfg.IsConfigured() is
// true.
// NOTE: /api/auth/users is intentionally NOT in this list — it requires admin role.
//
// SEC-PUBLICPATH-1 (RISK-033): the list used to carry a `/api/auth/totp`
// PREFIX that matched no registered route — dead today and a landmine
// tomorrow. The first `/api/auth/totp/enroll` or `.../disable` handler anyone
// added would have been born UNAUTHENTICATED, and since SEC-BASIC-1 TOTP
// enrollment decides whether an account may use HTTP Basic at all
// (cfg.UserHasTOTP, ui_basic_auth.go), an anonymous caller could have bound
// their own second factor to an admin account or stripped one. The shipped
// second factor is verified inside apiAuthLogin's credential-gated exchange,
// so no pre-session TOTP route is needed. An allowlist entry must name a
// route that exists; pinned by TestPublicAllowlist_EveryEntryMatchesARegisteredRoute.
func isPublicUIAuthPath(path string) bool {
	return strings.HasPrefix(path, "/api/setup") ||
		path == "/api/auth/login" ||
		path == "/api/auth/logout" ||
		path == "/api/auth/status" ||
		strings.HasPrefix(path, "/auth/") ||
		path == "/proxy.pac" ||
		strings.HasPrefix(path, "/pac/") ||
		strings.HasPrefix(path, "/api/cluster/bootstrap/")
}

// uiAuthMiddleware gates /api/ endpoints with session-cookie auth and injects
// the authenticated user's UIRole into the request context for RBAC checks.
// Static assets (/) and bootstrap + auth endpoints are always public.
// HTTP Basic Auth is accepted as a fallback for CLI / API clients.
func uiAuthMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isPublicUIAuthPath(r.URL.Path) {
			next.ServeHTTP(w, r)
			return
		}
		// Setup not yet complete — first-time bootstrap. Gate on IsConfigured (NOT
		// AuthEnabled): open mode (defaultAuthOutcome=Exempt) counts as configured,
		// so it keeps the admin UI gated rather than granting RoleAdmin to all.
		//
		// CHAOS-103: asked through bootstrapWindowOpen, which also consults the
		// DURABLE roster. IsConfigured alone is per-process in-memory state, so a
		// second process on the same /data held this grant open for its whole life
		// after the real gateway had been configured — an unauthenticated admin
		// control plane over the live volume. See setup_bootstrap_window.go.
		if bootstrapWindowOpen() {
			ctx := context.WithValue(r.Context(), uiRoleKey{}, RoleAdmin)
			next.ServeHTTP(w, r.WithContext(ctx))
			return
		}
		// Gate only /api/ endpoints; static assets are always public.
		if !strings.HasPrefix(r.URL.Path, "/api/") {
			next.ServeHTTP(w, r)
			return
		}
		// Check session cookie (browser login via login overlay).
		//
		// SEC-UISESS-1: the admission decision lives in resolveUISession, which
		// /api/auth/status shares — see that function for why a second copy of
		// it was a privilege-escalation surface. A REFUSED cookie answers 401
		// here rather than falling through to Basic: the holder presented an
		// admin session this build will not honour, so clear it and make them
		// re-authenticate. Only an ABSENT (missing or unverifiable) cookie
		// leaves the Basic scheme a turn.
		switch _, role, verdict := resolveUISession(r); verdict {
		case uiSessionValid:
			ctx := context.WithValue(r.Context(), uiRoleKey{}, role)
			next.ServeHTTP(w, r.WithContext(ctx))
			return
		case uiSessionRefused:
			clearUISessionCookie(w, r)
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		// Fallback: HTTP Basic Auth for programmatic / CLI access.
		user, pass, ok := r.BasicAuth()
		if ok {
			// SEC-BASIC-1: verifyUIBasicAuth applies the login path's lockout,
			// TOTP and audit controls. Never call cfg.VerifyUIUser here.
			if role, valid := verifyUIBasicAuth(r, user, pass); valid {
				// Store the authenticated username too (no cookie exists on this path), so admin-action
				// attribution resolves the real actor instead of "unknown" (Codex P2).
				ctx := context.WithValue(r.Context(), uiRoleKey{}, role)
				ctx = context.WithValue(ctx, uiUserKey{}, user)
				next.ServeHTTP(w, r.WithContext(ctx))
				return
			}
		}
		// No valid auth — 401 without WWW-Authenticate: Basic so the browser
		// does NOT show its native credential dialog.
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
	})
}
