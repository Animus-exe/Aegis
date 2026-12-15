package aegis

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"io"
	"mime"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	dashboardCookie          = "aegis_session"
	dashboardSessionLife     = 8 * time.Hour
	dashboardSessionIdle     = 30 * time.Minute
	dashboardMaxSessions     = 128
	dashboardMaxLoginClients = 128
	dashboardLoginWindow     = time.Minute
	dashboardLoginAttempts   = 5
)

type dashboardSession struct {
	csrf    string
	expires time.Time
	active  time.Time
}

type dashboardLoginFailures struct {
	until time.Time
	count int
}

type dashboardAuth struct {
	mu       sync.Mutex
	sessions map[[sha256.Size]byte]dashboardSession
	failures map[string]dashboardLoginFailures
}

type dashboardSessionResponse struct {
	CSRFToken string    `json:"csrfToken"`
	ExpiresAt time.Time `json:"expiresAt"`
}

func (d *dashboard) origin(r *http.Request) string {
	if r.TLS != nil {
		return "https://" + d.host
	}
	return "http://" + d.host
}

func (d *dashboard) validToken(token string) bool {
	// The configured token is generated with 256 bits of entropy. Compare its
	// fixed-size digest rather than a variable-length secret string.
	digest := sha256.Sum256([]byte(token))
	return subtle.ConstantTimeCompare(digest[:], d.g.dashboardDigest[:]) == 1
}

func (d *dashboard) bearer(r *http.Request) bool {
	values := r.Header.Values("Authorization")
	return len(values) == 1 && strings.HasPrefix(values[0], "Bearer ") && len(values[0]) <= 520 && d.validToken(values[0][len("Bearer "):])
}

func sessionKey(r *http.Request) ([sha256.Size]byte, bool) {
	var zero [sha256.Size]byte
	// net/http skips malformed cookie pairs. Count names on the wire as well
	// so a malformed duplicate cannot make an ambiguous header look unique.
	names := 0
	for _, header := range r.Header.Values("Cookie") {
		for _, pair := range strings.Split(header, ";") {
			name, _, _ := strings.Cut(pair, "=")
			if strings.TrimSpace(name) == dashboardCookie {
				names++
			}
		}
	}
	cookies := r.CookiesNamed(dashboardCookie)
	if names != 1 || len(cookies) != 1 || len(cookies[0].Value) != 43 {
		return zero, false
	}
	value, err := base64.RawURLEncoding.DecodeString(cookies[0].Value)
	if err != nil || len(value) != 32 {
		return zero, false
	}
	return sha256.Sum256([]byte(cookies[0].Value)), true
}

func (a *dashboardAuth) prune(now time.Time) {
	for key, session := range a.sessions {
		if !now.Before(session.expires) || !now.Before(session.active.Add(dashboardSessionIdle)) {
			delete(a.sessions, key)
		}
	}
	for client, failure := range a.failures {
		if !now.Before(failure.until) {
			delete(a.failures, client)
		}
	}
}

func (d *dashboard) lookupSession(r *http.Request, touch bool) (dashboardSession, bool) {
	key, ok := sessionKey(r)
	if !ok {
		return dashboardSession{}, false
	}
	now := time.Now()
	d.auth.mu.Lock()
	defer d.auth.mu.Unlock()
	d.auth.prune(now)
	session, ok := d.auth.sessions[key]
	if ok && touch {
		session.active = now
		d.auth.sessions[key] = session
	}
	return session, ok
}

func (d *dashboard) authorize(r *http.Request, mutation bool) int {
	// A present but malformed/invalid bearer header must not silently select a
	// different identity via cookies.
	if _, present := r.Header["Authorization"]; present {
		if d.bearer(r) {
			return 0
		}
		return http.StatusUnauthorized
	}
	session, ok := d.lookupSession(r, false)
	if !ok {
		return http.StatusUnauthorized
	}
	if mutation && !validCSRF(r, session) {
		return http.StatusForbidden
	}
	return 0
}

func validCSRF(r *http.Request, session dashboardSession) bool {
	values := r.Header.Values("X-Aegis-CSRF-Token")
	return len(values) == 1 && subtle.ConstantTimeCompare([]byte(values[0]), []byte(session.csrf)) == 1
}

func clearDashboardCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{Name: dashboardCookie, Value: "", Path: "/", HttpOnly: true, Secure: r.TLS != nil, SameSite: http.SameSiteStrictMode, MaxAge: -1})
}

func writeSession(w http.ResponseWriter, session dashboardSession) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(dashboardSessionResponse{session.csrf, minTime(session.expires, session.active.Add(dashboardSessionIdle)).UTC()})
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

func loginClient(r *http.Request) string {
	// Never trust a forwarded address on this dedicated loopback listener.
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return "unknown"
	}
	return host
}

func (d *dashboard) login(w http.ResponseWriter, r *http.Request) {
	now := time.Now()
	client := loginClient(r)
	d.auth.mu.Lock()
	d.auth.prune(now)
	if d.auth.failures == nil {
		d.auth.failures = make(map[string]dashboardLoginFailures)
	}
	failure, tracked := d.auth.failures[client]
	if failure.count >= dashboardLoginAttempts || !tracked && len(d.auth.failures) >= dashboardMaxLoginClients {
		wait := dashboardLoginWindow
		if tracked {
			wait = failure.until.Sub(now)
		}
		d.auth.mu.Unlock()
		w.Header().Set("Retry-After", strconv.Itoa(max(1, int((wait+time.Second-1)/time.Second))))
		w.WriteHeader(http.StatusTooManyRequests)
		return
	}
	// Reserve an attempt before parsing, so concurrent requests cannot race
	// around the bound. Successful authentication removes this record.
	if !tracked {
		failure.until = now.Add(dashboardLoginWindow)
	}
	failure.count++
	d.auth.failures[client] = failure
	d.auth.mu.Unlock()

	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" || len(r.Header.Values("Content-Type")) != 1 || len(r.Header.Values("Content-Encoding")) != 0 {
		w.WriteHeader(http.StatusUnsupportedMediaType)
		return
	}
	var input struct {
		Token string `json:"token"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1024)
	body, err := io.ReadAll(r.Body)
	if err != nil || !utf8.Valid(body) || !json.Valid(body) {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if _, err := decodeObject(body, &input); err != nil || len(input.Token) > 512 || !d.validToken(input.Token) {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	var secret, csrf [32]byte
	if _, err := rand.Read(secret[:]); err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	if _, err := rand.Read(csrf[:]); err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	value := base64.RawURLEncoding.EncodeToString(secret[:])
	session := dashboardSession{base64.RawURLEncoding.EncodeToString(csrf[:]), now.Add(dashboardSessionLife), now}
	d.auth.mu.Lock()
	delete(d.auth.failures, client)
	if d.auth.sessions == nil {
		d.auth.sessions = make(map[[sha256.Size]byte]dashboardSession)
	}
	// Rotate a previous browser session on successful authentication.
	if old, ok := sessionKey(r); ok {
		delete(d.auth.sessions, old)
	}
	if len(d.auth.sessions) >= dashboardMaxSessions {
		d.auth.mu.Unlock()
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	d.auth.sessions[sha256.Sum256([]byte(value))] = session
	d.auth.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: dashboardCookie, Value: value, Path: "/", HttpOnly: true, Secure: r.TLS != nil, SameSite: http.SameSiteStrictMode, MaxAge: int(dashboardSessionLife / time.Second)})
	writeSession(w, session)
}

func (d *dashboard) session(w http.ResponseWriter, r *http.Request) {
	// This endpoint intentionally authenticates browser sessions only; API
	// clients can continue using bearer credentials for status and checks.
	if _, present := r.Header["Authorization"]; present {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	session, ok := d.lookupSession(r, true)
	if !ok {
		clearDashboardCookie(w, r)
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	writeSession(w, session)
}

func (d *dashboard) logout(w http.ResponseWriter, r *http.Request) {
	if r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if _, present := r.Header["Authorization"]; present {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	session, ok := d.lookupSession(r, false)
	if !ok {
		clearDashboardCookie(w, r)
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if !validCSRF(r, session) {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	key, _ := sessionKey(r)
	d.auth.mu.Lock()
	delete(d.auth.sessions, key)
	d.auth.mu.Unlock()
	clearDashboardCookie(w, r)
	w.WriteHeader(http.StatusNoContent)
}
