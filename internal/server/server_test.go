package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/quic-go/quic-go/http3"

	"github.com/koltyakov/expose/internal/auth"
	"github.com/koltyakov/expose/internal/config"
	"github.com/koltyakov/expose/internal/domain"
	"github.com/koltyakov/expose/internal/serviceapi"
	"github.com/koltyakov/expose/internal/store/sqlite"
	"github.com/koltyakov/expose/internal/tunnelproto"
	"github.com/koltyakov/expose/internal/tunneltransport"
	"github.com/koltyakov/expose/internal/waf"
)

const testAccessCookieSecret = "test-access-cookie-secret"

func TestStableTemporarySubdomain(t *testing.T) {
	a := stableTemporarySubdomain("WORKSTATION-1", "3000")
	b := stableTemporarySubdomain("WORKSTATION-1", "3000")
	if a == "" || b == "" {
		t.Fatal("expected non-empty stable subdomain")
	}
	if a != b {
		t.Fatalf("expected deterministic value, got %s and %s", a, b)
	}
	if len(a) != 6 {
		t.Fatalf("expected short 6-char subdomain, got %q (%d)", a, len(a))
	}

	c := stableTemporarySubdomain("WORKSTATION-1", "3001")
	if c == a {
		t.Fatalf("expected different hash for different port, got same %s", c)
	}
}

func TestStableTemporarySubdomainRequiresInputs(t *testing.T) {
	if got := stableTemporarySubdomain("", "3000"); got != "" {
		t.Fatalf("expected empty hash for empty host, got %q", got)
	}
	if got := stableTemporarySubdomain("host", ""); got != "" {
		t.Fatalf("expected empty hash for empty port, got %q", got)
	}
}

func TestDecodeJSONBodyRejectsUnknownFields(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/_expose/v1/tunnels/register", strings.NewReader(`{"mode":"temporary","unknown":"x"}`))
	w := httptest.NewRecorder()
	var body domain.RegisterRequest

	if err := decodeJSONBody(w, req, maxRegisterBodyBytes, &body); err == nil {
		t.Fatal("expected unknown JSON fields to be rejected")
	}
}

func TestParseAndValidateRegisterRequestDefaults(t *testing.T) {
	t.Parallel()

	srv := &Server{}
	req := httptest.NewRequest(http.MethodPost, "/_expose/v1/tunnels/register", strings.NewReader(`{"mode":"","password":"secret","client_hostname":"host-a","local_port":"3000"}`))
	rr := httptest.NewRecorder()

	prepared, ok := srv.parseAndValidateRegisterRequest(rr, req)
	if !ok {
		t.Fatalf("expected parseAndValidateRegisterRequest to succeed, status=%d", rr.Code)
	}
	if prepared.request.Mode != "temporary" {
		t.Fatalf("expected default mode temporary, got %q", prepared.request.Mode)
	}
	if prepared.request.User != "admin" {
		t.Fatalf("expected default user admin, got %q", prepared.request.User)
	}
	if prepared.accessUser != "admin" {
		t.Fatalf("expected access user admin when password is set, got %q", prepared.accessUser)
	}
	if prepared.accessMode != "form" {
		t.Fatalf("expected default access mode form when password is set, got %q", prepared.accessMode)
	}
	if prepared.passwordHash != "" {
		t.Fatal("password hashing should be deferred until after request validation")
	}
	if prepared.clientMachineID != "host-a" {
		t.Fatalf("expected fallback machine id from host, got %q", prepared.clientMachineID)
	}
}

func TestParseAndValidateRegisterRequestBasicMode(t *testing.T) {
	t.Parallel()

	srv := &Server{}
	req := httptest.NewRequest(http.MethodPost, "/_expose/v1/tunnels/register", strings.NewReader(`{"mode":"temporary","password":"secret","access_mode":"basic"}`))
	rr := httptest.NewRecorder()

	prepared, ok := srv.parseAndValidateRegisterRequest(rr, req)
	if !ok {
		t.Fatalf("expected parseAndValidateRegisterRequest to succeed, status=%d", rr.Code)
	}
	if prepared.accessMode != "basic" {
		t.Fatalf("expected access mode basic, got %q", prepared.accessMode)
	}
}

func TestParseAndValidateRegisterRequestRejectsInvalidSubdomain(t *testing.T) {
	t.Parallel()

	srv := &Server{}
	req := httptest.NewRequest(http.MethodPost, "/_expose/v1/tunnels/register", strings.NewReader(`{"mode":"permanent","subdomain":"incorrect one"}`))
	rr := httptest.NewRecorder()

	if _, ok := srv.parseAndValidateRegisterRequest(rr, req); ok {
		t.Fatal("expected invalid subdomain to be rejected")
	}
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid subdomain, got %d", rr.Code)
	}
}

func TestRegisterURLsNonDefaultPort(t *testing.T) {
	t.Parallel()

	srv := &Server{cfg: config.ServerConfig{BaseDomain: "example.com"}}
	publicURL, wsURL, h3URL := srv.registerURLs("127.0.0.1.sslip.io:10443", "abc.example.com", "token-1")
	if publicURL != "https://abc.example.com:10443" {
		t.Fatalf("expected public url with custom port, got %q", publicURL)
	}
	if wsURL != "wss://127.0.0.1.sslip.io:10443/_expose/v1/tunnels/connect?token=token-1" {
		t.Fatalf("unexpected ws url: %q", wsURL)
	}
	if h3URL != "https://127.0.0.1.sslip.io:10443/_expose/v1/tunnels/connect-h3?token=token-1" {
		t.Fatalf("unexpected h3 url: %q", h3URL)
	}
}

func TestHandleConnectRequiresToken(t *testing.T) {
	t.Parallel()

	req := httptest.NewRequest(http.MethodGet, "https://example.com/_expose/v1/tunnels/connect", nil)
	rr := httptest.NewRecorder()

	(&Server{}).handleConnect(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for missing connect token, got %d", rr.Code)
	}
	if !strings.Contains(rr.Body.String(), "missing token") {
		t.Fatalf("expected missing token error, got %q", rr.Body.String())
	}
}

func TestLoadStaticCertificateLoadsConfiguredPair(t *testing.T) {
	t.Parallel()

	certFile, keyFile := writeTLSKeyPairFiles(t, selfSignedCertForLoopback(t))
	srv := &Server{
		cfg: config.ServerConfig{
			BaseDomain:   "example.com",
			CertCacheDir: t.TempDir(),
			TLSCertFile:  certFile,
			TLSKeyFile:   keyFile,
		},
		log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}

	staticCert, err := srv.loadStaticCertificate("auto")
	if err != nil {
		t.Fatalf("loadStaticCertificate error: %v", err)
	}
	if staticCert == nil {
		t.Fatal("expected static certificate to load")
	}
	if staticCert.certFile != certFile {
		t.Fatalf("expected cert file %q, got %q", certFile, staticCert.certFile)
	}
	if staticCert.keyFile != keyFile {
		t.Fatalf("expected key file %q, got %q", keyFile, staticCert.keyFile)
	}
}

func TestServerRunStartsAndShutsDown(t *testing.T) {
	store, err := sqlite.Open(filepath.Join(t.TempDir(), "run.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()

	srv := New(config.ServerConfig{
		BaseDomain:             "example.com",
		ListenHTTPS:            "127.0.0.1:0",
		ListenHTTP:             "127.0.0.1:0",
		TLSMode:                "dynamic",
		CertCacheDir:           t.TempDir(),
		RequestTimeout:         time.Second,
		ConnectTokenTTL:        time.Minute,
		ClientPingTimeout:      time.Second,
		HeartbeatCheckInterval: 100 * time.Millisecond,
		CleanupInterval:        time.Minute,
		TunnelRetention:        time.Hour,
		RouteCacheTTL:          time.Minute,
		WAFCounterRetention:    time.Hour,
	}, store, slog.New(slog.NewTextHandler(io.Discard, nil)), "dev")

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.Run(ctx)
	}()

	time.Sleep(150 * time.Millisecond)
	cancel()

	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("Server.Run returned error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timeout waiting for Server.Run shutdown")
	}
}

func TestHandleRegisterResumesSameTunnelIDBeforeActiveLimitCheck(t *testing.T) {
	t.Parallel()

	store, err := sqlite.Open(filepath.Join(t.TempDir(), "resume.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()

	ctx := context.Background()
	rawKey := "resume-secret"
	keyHash := auth.HashAPIKey(rawKey, "")
	key, err := store.CreateAPIKeyWithLimit(ctx, "resume", keyHash, 1)
	if err != nil {
		t.Fatal(err)
	}
	domainRec, tunnelRec, err := store.AllocateDomainAndTunnelWithClientMeta(ctx, key.ID, "temporary", "resume-me", "example.com", "machine-1")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetTunnelConnected(ctx, tunnelRec.ID); err != nil {
		t.Fatal(err)
	}

	srv := New(config.ServerConfig{
		BaseDomain:      "example.com",
		ConnectTokenTTL: time.Minute,
	}, store, slog.New(slog.NewTextHandler(io.Discard, nil)), "dev")

	req := httptest.NewRequest(http.MethodPost, "https://example.com/_expose/v1/tunnels/register", strings.NewReader(`{"mode":"temporary","client_machine_id":"machine-1","local_port":"3000"}`))
	req.Header.Set("Authorization", "Bearer "+rawKey)
	req.Header.Set(domain.RegisterResumeTunnelHeader, tunnelRec.ID)
	rr := httptest.NewRecorder()

	srv.handleRegister(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on resume, got %d: %s", rr.Code, rr.Body.String())
	}

	var resp domain.RegisterResponse
	if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil {
		t.Fatal(err)
	}
	if resp.TunnelID != tunnelRec.ID {
		t.Fatalf("expected resumed tunnel id %s, got %s", tunnelRec.ID, resp.TunnelID)
	}
	if resp.PublicURL != "https://"+domainRec.Hostname {
		t.Fatalf("expected public url for %s, got %s", domainRec.Hostname, resp.PublicURL)
	}
}

func TestReuseStableAccessPasswordHashWhenCredentialsUnchanged(t *testing.T) {
	t.Parallel()

	existingHash, err := auth.HashPassword("secret")
	if err != nil {
		t.Fatal(err)
	}
	newHash, err := auth.HashPassword("secret")
	if err != nil {
		t.Fatal(err)
	}
	if newHash == existingHash {
		t.Fatal("expected distinct bcrypt hashes for same password")
	}

	prepared := preparedRegisterRequest{
		request:      domain.RegisterRequest{Password: "secret"},
		accessUser:   "admin",
		accessMode:   "form",
		passwordHash: newHash,
	}
	existing := domain.TunnelRoute{
		Domain: domain.Domain{APIKeyID: "key-1"},
		Tunnel: domain.Tunnel{AccessUser: "admin", AccessMode: "form", AccessPasswordHash: existingHash},
	}

	reuseStableAccessPasswordHash(&prepared, existing, "key-1")

	if prepared.passwordHash != existingHash {
		t.Fatal("expected previous access hash to be reused")
	}
}

func TestReuseStableAccessPasswordHashSkipsWhenPasswordChanged(t *testing.T) {
	t.Parallel()

	existingHash, err := auth.HashPassword("old-secret")
	if err != nil {
		t.Fatal(err)
	}
	newHash, err := auth.HashPassword("new-secret")
	if err != nil {
		t.Fatal(err)
	}

	prepared := preparedRegisterRequest{
		request:      domain.RegisterRequest{Password: "new-secret"},
		accessUser:   "admin",
		accessMode:   "form",
		passwordHash: newHash,
	}
	existing := domain.TunnelRoute{
		Domain: domain.Domain{APIKeyID: "key-1"},
		Tunnel: domain.Tunnel{AccessUser: "admin", AccessMode: "form", AccessPasswordHash: existingHash},
	}

	reuseStableAccessPasswordHash(&prepared, existing, "key-1")

	if prepared.passwordHash != newHash {
		t.Fatal("expected new access hash to remain when password changes")
	}
}

func TestReuseStableAccessPasswordHashSkipsWhenKeyDiffers(t *testing.T) {
	t.Parallel()

	existingHash, err := auth.HashPassword("secret")
	if err != nil {
		t.Fatal(err)
	}
	newHash, err := auth.HashPassword("secret")
	if err != nil {
		t.Fatal(err)
	}

	prepared := preparedRegisterRequest{
		request:      domain.RegisterRequest{Password: "secret"},
		accessUser:   "admin",
		accessMode:   "form",
		passwordHash: newHash,
	}
	existing := domain.TunnelRoute{
		Domain: domain.Domain{APIKeyID: "other-key"},
		Tunnel: domain.Tunnel{AccessUser: "admin", AccessMode: "form", AccessPasswordHash: existingHash},
	}

	reuseStableAccessPasswordHash(&prepared, existing, "key-1")

	if prepared.passwordHash != newHash {
		t.Fatal("expected new access hash to remain when api key differs")
	}
}

func TestReadLimitedBodyReturnsTooLargeError(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader([]byte("123456")))
	w := httptest.NewRecorder()

	_, cleanup, err := readLimitedBody(w, req, 4)
	if err == nil {
		cleanup()
	}
	if !isBodyTooLargeError(err) {
		t.Fatalf("expected request body too large error, got %v", err)
	}
}

func TestNormalizeHost(t *testing.T) {
	if got := normalizeHost("Example.com:443"); got != "example.com" {
		t.Fatalf("expected normalized host, got %q", got)
	}
	if got := normalizeHost("[2001:db8::1]:10443"); got != "2001:db8::1" {
		t.Fatalf("expected ipv6 host normalization, got %q", got)
	}
}

func TestShouldDeleteCertCacheEntry(t *testing.T) {
	hostSet := map[string]struct{}{
		"a.example.com": {},
		"b.example.com": {},
	}
	cases := map[string]bool{
		"a.example.com":         true,
		"a.example.com+rsa":     true,
		"b.example.com+ecdsa":   true,
		"c.example.com":         false,
		"c.example.com+rsa":     false,
		"not-a-cert-cache-file": false,
	}
	for name, want := range cases {
		if got := shouldDeleteCertCacheEntry(name, hostSet); got != want {
			t.Fatalf("shouldDeleteCertCacheEntry(%q): got %v, want %v", name, got, want)
		}
	}
}

func TestRemoveTunnelCertCacheBatch(t *testing.T) {
	cacheDir := t.TempDir()
	toWrite := []string{
		"a.example.com",
		"a.example.com+rsa",
		"b.example.com",
		"c.example.com+ecdsa",
		"unrelated.txt",
	}
	for _, name := range toWrite {
		if err := os.WriteFile(filepath.Join(cacheDir, name), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	removed, failed, err := removeTunnelCertCacheBatch(cacheDir, []string{"a.example.com", "c.example.com", "a.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if removed != 3 {
		t.Fatalf("expected 3 removed files, got %d", removed)
	}
	if failed != 0 {
		t.Fatalf("expected 0 failed removals, got %d", failed)
	}

	if _, err := os.Stat(filepath.Join(cacheDir, "a.example.com")); !os.IsNotExist(err) {
		t.Fatalf("expected a.example.com to be removed, err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(cacheDir, "a.example.com+rsa")); !os.IsNotExist(err) {
		t.Fatalf("expected a.example.com+rsa to be removed, err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(cacheDir, "c.example.com+ecdsa")); !os.IsNotExist(err) {
		t.Fatalf("expected c.example.com+ecdsa to be removed, err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(cacheDir, "b.example.com")); err != nil {
		t.Fatalf("expected b.example.com to remain, err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(cacheDir, "unrelated.txt")); err != nil {
		t.Fatalf("expected unrelated.txt to remain, err=%v", err)
	}
}

func TestPublicAccessCookieRoundTrip(t *testing.T) {
	srv := &Server{cfg: config.ServerConfig{AccessCookieSecret: testAccessCookieSecret}}

	hash, err := auth.HashPassword("session-pass")
	if err != nil {
		t.Fatal(err)
	}

	route := domain.TunnelRoute{
		Domain: domain.Domain{Hostname: "demo.example.com"},
		Tunnel: domain.Tunnel{
			AccessUser:         "admin",
			AccessMode:         "form",
			AccessPasswordHash: hash,
		},
	}
	expectedUser := publicAccessExpectedUser(route)
	now := time.Unix(1_700_000_000, 0)
	cookieValue := srv.publicAccessCookieValue(route, expectedUser, now)
	if cookieValue == "" {
		t.Fatal("expected non-empty public access cookie value")
	}

	req := httptest.NewRequest(http.MethodGet, "https://demo.example.com/", nil)
	req.AddCookie(&http.Cookie{Name: publicAccessCookieName, Value: cookieValue})
	if valid, present := srv.hasValidPublicAccessCookie(req, route, expectedUser, now.Add(time.Hour)); !present || !valid {
		t.Fatal("expected valid public access cookie to pass")
	}

	if valid, present := srv.hasValidPublicAccessCookie(req, route, expectedUser, now.Add(publicAccessCookieTTL+time.Second)); !present || valid {
		t.Fatal("expected expired public access cookie to fail")
	}

	updatedRoute := route
	updatedRoute.Tunnel.AccessPasswordHash = hash + "-rotated"
	if valid, present := srv.hasValidPublicAccessCookie(req, updatedRoute, expectedUser, now.Add(time.Hour)); !present || valid {
		t.Fatal("expected cookie signed for the old password hash to fail after credentials rotate")
	}
}

func TestAuthorizePublicRequestRendersAccessForm(t *testing.T) {
	hash, err := auth.HashPassword("session-pass")
	if err != nil {
		t.Fatal(err)
	}

	srv := &Server{cfg: config.ServerConfig{AccessCookieSecret: testAccessCookieSecret}}
	route := domain.TunnelRoute{
		Domain: domain.Domain{Hostname: "demo.example.com"},
		Tunnel: domain.Tunnel{
			AccessUser:         "admin",
			AccessMode:         "form",
			AccessPasswordHash: hash,
		},
	}
	req := httptest.NewRequest(http.MethodGet, "https://demo.example.com/private/docs?tab=1", nil)
	rr := httptest.NewRecorder()

	if srv.authorizePublicRequest(rr, req, route) {
		t.Fatal("expected unauthenticated request to be blocked")
	}
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rr.Code)
	}
	if got := rr.Header().Get("WWW-Authenticate"); got != "" {
		t.Fatalf("expected no basic auth challenge header, got %q", got)
	}
	if got := rr.Header().Get("Content-Type"); !strings.Contains(got, "text/html") {
		t.Fatalf("expected html response, got %q", got)
	}
	body := rr.Body.String()
	if !strings.Contains(body, "Protected route") {
		t.Fatal("expected protected route heading in access form")
	}
	if !strings.Contains(body, "demo.example.com") {
		t.Fatal("expected hostname in access form")
	}
	if !strings.Contains(body, publicAccessFormPasswordField) {
		t.Fatal("expected password field in access form")
	}
}

func TestAuthorizePublicRequestLoginSubmissionSetsCookie(t *testing.T) {
	t.Parallel()

	hash, err := auth.HashPassword("session-pass")
	if err != nil {
		t.Fatal(err)
	}

	srv := &Server{cfg: config.ServerConfig{AccessCookieSecret: testAccessCookieSecret}}
	route := domain.TunnelRoute{
		Domain: domain.Domain{Hostname: "demo.example.com"},
		Tunnel: domain.Tunnel{
			AccessUser:         "admin",
			AccessMode:         "form",
			AccessPasswordHash: hash,
		},
	}
	form := url.Values{
		publicAccessFormActionField:   {"login"},
		publicAccessFormUserField:     {"admin"},
		publicAccessFormPasswordField: {"session-pass"},
		publicAccessFormNextField:     {"/private/docs?tab=1"},
	}
	req := httptest.NewRequest(http.MethodPost, "https://demo.example.com/private/docs?tab=1", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr := httptest.NewRecorder()

	if srv.authorizePublicRequest(rr, req, route) {
		t.Fatal("expected login form request to be handled by access gate")
	}
	if rr.Code != http.StatusSeeOther {
		t.Fatalf("expected 303, got %d", rr.Code)
	}
	if got := rr.Header().Get("Location"); got != "/private/docs?tab=1" {
		t.Fatalf("expected redirect to original path, got %q", got)
	}

	found := false
	for _, cookie := range rr.Result().Cookies() {
		if cookie.Name != publicAccessCookieName {
			continue
		}
		found = true
		if cookie.Value == "" {
			t.Fatal("expected non-empty access cookie value")
		}
		if !cookie.HttpOnly || !cookie.Secure {
			t.Fatal("expected secure httpOnly access cookie")
		}
		if cookie.SameSite != http.SameSiteLaxMode {
			t.Fatalf("expected SameSite=Lax access cookie, got %v", cookie.SameSite)
		}
	}
	if !found {
		t.Fatal("expected access cookie to be set")
	}
}

func TestPublicWebSocketOriginAllowed(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		host   string
		origin string
		want   bool
	}{
		{name: "missing origin", host: "demo.example.com", want: true},
		{name: "same host https", host: "demo.example.com", origin: "https://demo.example.com", want: true},
		{name: "same host with port", host: "demo.example.com:443", origin: "https://demo.example.com:443", want: true},
		{name: "cross host", host: "demo.example.com", origin: "https://evil.example.com", want: false},
		{name: "bad scheme", host: "demo.example.com", origin: "javascript:alert(1)", want: false},
		{name: "malformed", host: "demo.example.com", origin: "://bad", want: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "https://"+tt.host+"/socket", nil)
			req.Host = tt.host
			if tt.origin != "" {
				req.Header.Set("Origin", tt.origin)
			}
			if got := publicWebSocketOriginAllowed(req); got != tt.want {
				t.Fatalf("publicWebSocketOriginAllowed() = %t, want %t", got, tt.want)
			}
		})
	}
}

func TestHandlePublicWebSocketRejectsCrossOriginForProtectedRoute(t *testing.T) {
	t.Parallel()

	hash, err := auth.HashPassword("session-pass")
	if err != nil {
		t.Fatal(err)
	}

	srv := &Server{cfg: config.ServerConfig{AccessCookieSecret: testAccessCookieSecret}}
	route := domain.TunnelRoute{
		Domain: domain.Domain{Hostname: "demo.example.com"},
		Tunnel: domain.Tunnel{
			ID:                 "tun_1",
			AccessPasswordHash: hash,
		},
	}
	req := httptest.NewRequest(http.MethodGet, "https://demo.example.com/ws", nil)
	req.Host = "demo.example.com"
	req.Header.Set("Origin", "https://evil.example.com")
	rr := httptest.NewRecorder()

	srv.handlePublicWebSocket(rr, req, route, &session{})

	if rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-origin protected websocket, got %d", rr.Code)
	}
	if !strings.Contains(rr.Body.String(), "origin") {
		t.Fatalf("expected origin rejection message, got %q", rr.Body.String())
	}
}

func TestAuthorizePublicRequestAllowsValidCookie(t *testing.T) {
	hash, err := auth.HashPassword("session-pass")
	if err != nil {
		t.Fatal(err)
	}

	srv := &Server{cfg: config.ServerConfig{AccessCookieSecret: testAccessCookieSecret}}
	route := domain.TunnelRoute{
		Domain: domain.Domain{Hostname: "demo.example.com"},
		Tunnel: domain.Tunnel{
			AccessUser:         "admin",
			AccessMode:         "form",
			AccessPasswordHash: hash,
		},
	}
	now := time.Now()
	req := httptest.NewRequest(http.MethodGet, "https://demo.example.com/private", nil)
	req.AddCookie(&http.Cookie{
		Name:  publicAccessCookieName,
		Value: srv.publicAccessCookieValue(route, publicAccessExpectedUser(route), now),
	})
	rr := httptest.NewRecorder()

	if !srv.authorizePublicRequest(rr, req, route) {
		t.Fatal("expected valid cookie to authorize request")
	}
}

func TestAuthorizePublicRequestBasicMode(t *testing.T) {
	hash, err := auth.HashPassword("session-pass")
	if err != nil {
		t.Fatal(err)
	}

	srv := &Server{cfg: config.ServerConfig{AccessCookieSecret: testAccessCookieSecret}}
	route := domain.TunnelRoute{
		Domain: domain.Domain{Hostname: "demo.example.com"},
		Tunnel: domain.Tunnel{
			AccessUser:         "admin",
			AccessMode:         "basic",
			AccessPasswordHash: hash,
		},
	}
	req := httptest.NewRequest(http.MethodGet, "https://demo.example.com/private", nil)
	req.SetBasicAuth("admin", "session-pass")
	rr := httptest.NewRecorder()

	if !srv.authorizePublicRequest(rr, req, route) {
		t.Fatal("expected valid basic auth to authorize request")
	}

	req = httptest.NewRequest(http.MethodGet, "https://demo.example.com/private", nil)
	rr = httptest.NewRecorder()
	if srv.authorizePublicRequest(rr, req, route) {
		t.Fatal("expected missing basic auth to be rejected")
	}
	if got := rr.Header().Get("WWW-Authenticate"); got == "" {
		t.Fatal("expected basic auth challenge header")
	}
}

func TestStripPublicAccessCookie(t *testing.T) {
	headers := http.Header{
		"Cookie": {
			"theme=light; " + publicAccessCookieName + "=secret; session=abc",
			"other=1",
		},
	}

	stripPublicAccessCookie(headers)

	values := headers.Values("Cookie")
	if len(values) != 2 {
		t.Fatalf("expected 2 cookie headers, got %d", len(values))
	}
	if strings.Contains(strings.Join(values, "; "), publicAccessCookieName+"=") {
		t.Fatal("expected public access cookie to be stripped")
	}
	if !strings.Contains(strings.Join(values, "; "), "session=abc") {
		t.Fatal("expected application cookies to be preserved")
	}
}

func TestRegistrationWSAuthority(t *testing.T) {
	tests := []struct {
		name     string
		host     string
		fallback string
		want     string
	}{
		{name: "non default port preserved", host: "127.0.0.1.sslip.io:10443", fallback: "example.com", want: "127.0.0.1.sslip.io:10443"},
		{name: "default port removed", host: "example.com:443", fallback: "example.com", want: "example.com"},
		{name: "bare host", host: "example.com", fallback: "fallback.example.com", want: "example.com"},
		{name: "empty host uses fallback", host: "", fallback: "fallback.example.com", want: "fallback.example.com"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := registrationWSAuthority(tt.host, tt.fallback); got != tt.want {
				t.Fatalf("registrationWSAuthority(%q): got %q, want %q", tt.host, got, tt.want)
			}
		})
	}
}

func TestAuthorityPort(t *testing.T) {
	if got := authorityPort("example.com:10443"); got != "10443" {
		t.Fatalf("expected 10443, got %q", got)
	}
	if got := authorityPort("example.com"); got != "" {
		t.Fatalf("expected empty port, got %q", got)
	}
}

func TestIsLikelyTLSProvisioningReason(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name   string
		reason string
		want   bool
	}{
		{name: "bad certificate", reason: "remote error: tls: bad certificate", want: true},
		{name: "verify certificate", reason: "tls: failed to verify certificate: x509: certificate signed by unknown authority", want: true},
		{name: "standards compliant", reason: "x509: \"example.com\" certificate is not standards compliant", want: true},
		{name: "scanner eof", reason: "EOF", want: false},
		{name: "unsupported version", reason: "tls: client offered only unsupported versions: [302 301]", want: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := isLikelyTLSProvisioningReason(tc.reason); got != tc.want {
				t.Fatalf("got %v, want %v for reason %q", got, tc.want, tc.reason)
			}
		})
	}
}

func TestIsLikelyScannerTLSReason(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name   string
		reason string
		want   bool
	}{
		{name: "eof", reason: "EOF", want: true},
		{name: "missing server name", reason: "acme/autocert: missing server name", want: true},
		{name: "unsupported protocols", reason: "tls: client requested unsupported application protocols ([\"http/0.9\" \"h2c\"])", want: true},
		{name: "unsupported versions", reason: "tls: client offered only unsupported versions: [302 301]", want: true},
		{name: "no shared cipher", reason: "tls: no cipher suite supported by both client and server", want: true},
		{name: "bad certificate", reason: "remote error: tls: bad certificate", want: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := isLikelyScannerTLSReason(tc.reason); got != tc.want {
				t.Fatalf("got %v, want %v for reason %q", got, tc.want, tc.reason)
			}
		})
	}
}

func TestRouteCacheDeleteByTunnelID(t *testing.T) {
	cache := routeCache{
		entries:       make(map[string]routeCacheEntry),
		hostsByTunnel: make(map[string]map[string]struct{}),
	}

	cache.set("a.example.com", domain.TunnelRoute{Tunnel: domain.Tunnel{ID: "t1"}})
	cache.set("b.example.com", domain.TunnelRoute{Tunnel: domain.Tunnel{ID: "t1"}})
	cache.set("c.example.com", domain.TunnelRoute{Tunnel: domain.Tunnel{ID: "t2"}})

	cache.deleteByTunnelID("t1")

	if _, ok := cache.get("a.example.com"); ok {
		t.Fatal("expected a.example.com cache entry to be deleted")
	}
	if _, ok := cache.get("b.example.com"); ok {
		t.Fatal("expected b.example.com cache entry to be deleted")
	}
	if _, ok := cache.get("c.example.com"); !ok {
		t.Fatal("expected c.example.com cache entry to remain")
	}
}

func TestRouteCacheSetReindexesTunnelLookup(t *testing.T) {
	cache := routeCache{
		entries:       make(map[string]routeCacheEntry),
		hostsByTunnel: make(map[string]map[string]struct{}),
	}

	cache.set("same.example.com", domain.TunnelRoute{Tunnel: domain.Tunnel{ID: "old"}})
	cache.set("same.example.com", domain.TunnelRoute{Tunnel: domain.Tunnel{ID: "new"}})

	cache.deleteByTunnelID("old")
	if _, ok := cache.get("same.example.com"); !ok {
		t.Fatal("expected host to remain after deleting old tunnel index")
	}

	cache.deleteByTunnelID("new")
	if _, ok := cache.get("same.example.com"); ok {
		t.Fatal("expected host to be deleted with new tunnel index")
	}
}

func TestRouteCacheGetEvictsExpiredEntry(t *testing.T) {
	cache := routeCache{
		entries: make(map[string]routeCacheEntry),
		hostsByTunnel: map[string]map[string]struct{}{
			"t1": {"expired.example.com": {}},
		},
	}
	cache.entries["expired.example.com"] = routeCacheEntry{
		route:             domain.TunnelRoute{Tunnel: domain.Tunnel{ID: "t1"}},
		expiresAtUnixNano: time.Now().Add(-time.Second).UnixNano(),
	}

	if _, ok := cache.get("expired.example.com"); ok {
		t.Fatal("expected expired entry to miss")
	}

	cache.mu.RLock()
	_, entryExists := cache.entries["expired.example.com"]
	_, indexExists := cache.hostsByTunnel["t1"]
	cache.mu.RUnlock()
	if entryExists {
		t.Fatal("expected expired entry to be evicted")
	}
	if indexExists {
		t.Fatal("expected tunnel index to be evicted for expired entry")
	}
}

func TestSessionWSPendingSend(t *testing.T) {
	stream := newWSStream(1)
	sess := &session{wsPending: map[string]*wsStream{"stream-1": stream}}
	msg := tunnelproto.Message{Kind: tunnelproto.KindWSData}

	if sess.wsPendingSend("stream-1", msg, 0) != tunneltransport.WSEnqueued {
		t.Fatal("expected wsPendingSend to succeed for buffered channel")
	}

	select {
	case got := <-stream.Messages():
		stream.Release(got)
		if got.Kind != tunnelproto.KindWSData {
			t.Fatalf("expected ws data message, got %q", got.Kind)
		}
	default:
		t.Fatal("expected message in ws pending channel")
	}
}

func TestSessionWSPendingSendTimeout(t *testing.T) {
	sess := &session{wsPending: map[string]*wsStream{"stream-1": newWSStream(0)}}

	start := time.Now()
	result := sess.wsPendingSend("stream-1", tunnelproto.Message{Kind: tunnelproto.KindWSData}, 15*time.Millisecond)
	if result != tunneltransport.WSStreamFull {
		t.Fatal("expected wsPendingSend to fail on timeout")
	}
	if elapsed := time.Since(start); elapsed < 10*time.Millisecond {
		t.Fatalf("expected wsPendingSend to wait before timing out, elapsed=%s", elapsed)
	}
}

func TestSessionRequestH3WorkersCoalescesPendingDemand(t *testing.T) {
	t.Parallel()

	writer := &blockingWorkerSignalWriter{
		started: make(chan struct{}),
		release: make(chan struct{}),
	}
	sess := &session{writer: writer}

	done := make(chan struct{})
	go func() {
		defer close(done)
		sess.requestH3Workers(1)
	}()

	select {
	case <-writer.started:
	case <-time.After(time.Second):
		t.Fatal("expected first worker control write to start")
	}

	sess.requestH3Workers(1)
	close(writer.release)

	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("expected worker demand flush to complete")
	}

	msgs := writer.Messages()
	if len(msgs) != 2 {
		t.Fatalf("expected two worker control messages, got %d", len(msgs))
	}
	totalDesired := 0
	for _, msg := range msgs {
		if msg.Kind != tunnelproto.KindWorkerCtrl || msg.WorkerCtrl == nil {
			t.Fatalf("unexpected worker control message: %#v", msg)
		}
		totalDesired += msg.WorkerCtrl.Desired
	}
	if totalDesired != 2 {
		t.Fatalf("expected total desired worker count 2, got %d", totalDesired)
	}
	if got := sess.h3WorkerDemand.Load(); got != 0 {
		t.Fatalf("expected worker demand to drain, got %d", got)
	}
	if sess.h3WorkerSignal.Load() {
		t.Fatal("expected worker signal latch to be cleared")
	}
}

func TestSessionReplacementPreventsStaleEviction(t *testing.T) {
	t.Parallel()

	srv := &Server{
		hub: &hub{sessions: map[string]*session{}},
	}
	first := &session{tunnelID: "tunnel-1"}
	second := &session{tunnelID: "tunnel-1"}

	if prev, ok := srv.replaceSession("tunnel-1", first); prev != nil || !ok {
		t.Fatal("expected no previous session on first attach")
	}
	if prev, ok := srv.replaceSession("tunnel-1", second); prev != first || !ok {
		t.Fatal("expected second attach to return first session as previous")
	}
	if removed := srv.removeSessionIfCurrent(first); removed {
		t.Fatal("expected stale session removal to be ignored")
	}

	srv.hub.mu.RLock()
	current := srv.hub.sessions["tunnel-1"]
	srv.hub.mu.RUnlock()
	if current != second {
		t.Fatal("expected second session to remain active after stale removal")
	}

	if removed := srv.removeSessionIfCurrent(second); !removed {
		t.Fatal("expected active session removal to succeed")
	}

	srv.hub.mu.RLock()
	_, exists := srv.hub.sessions["tunnel-1"]
	srv.hub.mu.RUnlock()
	if exists {
		t.Fatal("expected tunnel session map entry to be removed")
	}
}

type testSessionWriter struct {
	mu     sync.Mutex
	msgs   []tunnelproto.Message
	closed bool
}

func (w *testSessionWriter) WriteJSON(msg tunnelproto.Message) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.msgs = append(w.msgs, msg)
	return nil
}

func (w *testSessionWriter) WriteJSONAsync(msg tunnelproto.Message) error {
	return w.WriteJSON(msg)
}

func (w *testSessionWriter) WriteJSONWait(msg tunnelproto.Message) error {
	return w.WriteJSON(msg)
}

func (w *testSessionWriter) WriteBinaryFrame(byte, string, int, []byte) error {
	return nil
}

func (w *testSessionWriter) Close() {
	w.mu.Lock()
	w.closed = true
	w.mu.Unlock()
}

type blockingWorkerSignalWriter struct {
	mu      sync.Mutex
	msgs    []tunnelproto.Message
	started chan struct{}
	release chan struct{}
	once    sync.Once
}

func (w *blockingWorkerSignalWriter) WriteJSON(msg tunnelproto.Message) error {
	w.mu.Lock()
	w.msgs = append(w.msgs, msg)
	w.mu.Unlock()
	if msg.Kind == tunnelproto.KindWorkerCtrl {
		w.once.Do(func() { close(w.started) })
		<-w.release
	}
	return nil
}

func (w *blockingWorkerSignalWriter) WriteJSONAsync(msg tunnelproto.Message) error {
	return w.WriteJSON(msg)
}

func (w *blockingWorkerSignalWriter) WriteJSONWait(msg tunnelproto.Message) error {
	return w.WriteJSON(msg)
}

func (w *blockingWorkerSignalWriter) WriteBinaryFrame(byte, string, int, []byte) error {
	return nil
}

func (w *blockingWorkerSignalWriter) Close() {}

func (w *blockingWorkerSignalWriter) Messages() []tunnelproto.Message {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]tunnelproto.Message(nil), w.msgs...)
}

type testTransport struct {
	mu         sync.Mutex
	closeCount int
	readLimit  int64
}

func (t *testTransport) ReadMessage(*tunnelproto.Message) error {
	return io.EOF
}

func (t *testTransport) SetReadLimit(v int64) {
	t.mu.Lock()
	t.readLimit = v
	t.mu.Unlock()
}

func (t *testTransport) Close() error {
	t.mu.Lock()
	t.closeCount++
	t.mu.Unlock()
	return nil
}

func TestShutdownSignalsSessionsBeforeForceClose(t *testing.T) {
	t.Parallel()

	writer := &testSessionWriter{}
	transport := &testTransport{}
	srv := &Server{
		log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		hub: &hub{
			sessions: map[string]*session{
				"tun_1": {
					tunnelID:  "tun_1",
					writer:    writer,
					transport: transport,
				},
			},
		},
	}

	srv.signalAllSessions("shutdown")

	writer.mu.Lock()
	if len(writer.msgs) != 1 || writer.msgs[0].Kind != tunnelproto.KindClose {
		t.Fatalf("expected a single close message, got %+v", writer.msgs)
	}
	writer.mu.Unlock()

	transport.mu.Lock()
	if transport.closeCount != 0 {
		t.Fatalf("expected transport to remain open after signal, got %d closes", transport.closeCount)
	}
	transport.mu.Unlock()

	srv.forceCloseAllSessions("shutdown")

	transport.mu.Lock()
	if transport.closeCount != 1 {
		t.Fatalf("expected transport close after force close, got %d", transport.closeCount)
	}
	transport.mu.Unlock()
}

func TestHandleConnectH3StreamRejectsSessionTokenQueryParam(t *testing.T) {
	t.Parallel()

	srv := &Server{}
	sess := &session{
		h3StreamPool: newH3StreamPool(1),
	}
	srv.registerH3SessionToken("h3_query_token", sess)

	req := httptest.NewRequest(http.MethodPost, "/_expose/v1/tunnels/connect-h3/stream?session=h3_query_token", nil)
	rr := httptest.NewRecorder()
	srv.handleConnectH3Stream(rr, req)

	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected unauthorized for query-param session token, got %d", rr.Code)
	}
}

func TestInjectForwardedFor(t *testing.T) {
	headers := map[string][]string{
		"X-Forwarded-For": {"1.2.3.4"},
	}
	injectForwardedFor(headers, "5.6.7.8:1234")
	if got := headers["X-Forwarded-For"]; len(got) != 1 || got[0] != "5.6.7.8" {
		t.Fatalf("expected spoofed X-Forwarded-For to be replaced, got %v", got)
	}
}

func TestInjectForwardedForCanonicalizesHeaderKey(t *testing.T) {
	headers := map[string][]string{
		"x-forwarded-for": {"9.9.9.9"},
	}
	injectForwardedFor(headers, "8.8.8.8")
	if _, ok := headers["x-forwarded-for"]; ok {
		t.Fatal("expected non-canonical X-Forwarded-For key to be removed")
	}
	if got := headers["X-Forwarded-For"]; len(got) != 1 || got[0] != "8.8.8.8" {
		t.Fatalf("expected canonicalized replacement header, got %v", got)
	}
}

func TestInjectForwardedProxyHeadersOverwritesSpoofedValues(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "https://myapp.example.com:10443/ws", nil)
	req.TLS = &tls.ConnectionState{}

	headers := map[string][]string{
		"host":              {"evil.example.com"},
		"X-Forwarded-Proto": {"http"},
		"x-forwarded-host":  {"evil.example.com"},
		"X-Forwarded-Port":  {"123"},
		"X-Forwarded-For":   {"1.2.3.4"},
	}

	injectForwardedProxyHeaders(headers, req)

	if _, ok := headers["host"]; ok {
		t.Fatal("expected non-canonical host header key to be removed")
	}
	if got := headers["Host"]; len(got) != 1 || got[0] != "myapp.example.com:10443" {
		t.Fatalf("expected Host to be set to request host, got %v", got)
	}
	if got := headers["X-Forwarded-Proto"]; len(got) != 1 || got[0] != "https" {
		t.Fatalf("expected X-Forwarded-Proto https, got %v", got)
	}
	if got := headers["X-Forwarded-Host"]; len(got) != 1 || got[0] != "myapp.example.com:10443" {
		t.Fatalf("expected X-Forwarded-Host to match request host, got %v", got)
	}
	if got := headers["X-Forwarded-Port"]; len(got) != 1 || got[0] != "10443" {
		t.Fatalf("expected X-Forwarded-Port 10443, got %v", got)
	}

	if got := headers["X-Forwarded-For"]; len(got) != 1 || got[0] != "1.2.3.4" {
		t.Fatalf("expected incoming X-Forwarded-For chain to be preserved, got %v", got)
	}

	injectForwardedFor(headers, "5.6.7.8:1234")

	if got := headers["X-Forwarded-For"]; len(got) != 1 || got[0] != "5.6.7.8" {
		t.Fatalf("expected incoming chain to be replaced by resolved peer, got %v", got)
	}
}

func TestInjectForwardedForDropsMultipleUntrustedHeaderValues(t *testing.T) {
	headers := map[string][]string{
		"X-Forwarded-For": {"1.2.3.4", "5.6.7.8"},
	}
	injectForwardedFor(headers, "9.10.11.12:443")
	if got := headers["X-Forwarded-For"]; len(got) != 1 || got[0] != "9.10.11.12" {
		t.Fatalf("expected untrusted X-Forwarded-For values to be dropped, got %v", got)
	}
}

type fakeHTTP3ResponseWriter struct {
	*httptest.ResponseRecorder
	streamErr error
}

var _ http3.HTTPStreamer = (*fakeHTTP3ResponseWriter)(nil)

func (w *fakeHTTP3ResponseWriter) HTTPStream() *http3.Stream {
	return nil
}

// FlushError simulates a failure to send the response header before takeover.
func (w *fakeHTTP3ResponseWriter) FlushError() error {
	if w.streamErr != nil {
		return w.streamErr
	}
	w.Flush()
	return nil
}

func TestHandleConnectH3TokenSetupFailureDoesNotMarkTunnelConnected(t *testing.T) {
	store, err := sqlite.Open(filepath.Join(t.TempDir(), "connect-h3.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()

	ctx := context.Background()
	rawKey := "connect-h3-secret"
	keyHash := auth.HashAPIKey(rawKey, "")
	key, err := store.CreateAPIKeyWithLimit(ctx, "connect-h3", keyHash, 1)
	if err != nil {
		t.Fatal(err)
	}
	_, tunnelRec, err := store.AllocateDomainAndTunnelWithClientMeta(ctx, key.ID, "temporary", "connect-h3", "example.com", "machine-1")
	if err != nil {
		t.Fatal(err)
	}
	token, err := store.CreateConnectToken(ctx, tunnelRec.ID, time.Minute)
	if err != nil {
		t.Fatal(err)
	}

	srv := New(config.ServerConfig{
		BaseDomain:      "example.com",
		ConnectTokenTTL: time.Minute,
	}, store, slog.New(slog.NewTextHandler(io.Discard, nil)), "dev")

	originalTokenGenerator := h3SessionTokenGenerator
	h3SessionTokenGenerator = func() (string, error) {
		return "", errors.New("entropy unavailable")
	}
	defer func() {
		h3SessionTokenGenerator = originalTokenGenerator
	}()

	req := httptest.NewRequest(http.MethodPost, "/_expose/v1/tunnels/connect-h3?token="+token, nil)
	req.Header.Set("X-Expose-H3-Mode", "multistream")
	rr := &fakeHTTP3ResponseWriter{ResponseRecorder: httptest.NewRecorder()}

	srv.handleConnectH3(rr, req)

	if rr.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 when h3 session setup fails, got %d", rr.Code)
	}

	route, err := store.FindRouteByTunnelID(ctx, tunnelRec.ID)
	if err != nil {
		t.Fatal(err)
	}
	if route.Tunnel.State == domain.TunnelStateConnected {
		t.Fatal("expected tunnel to remain disconnected after h3 session setup failure")
	}
	if got := srv.activeTunnels.activeCount(key.ID); got != 0 {
		t.Fatalf("expected no active tunnels after h3 session setup failure, got %d", got)
	}
}

func TestHandleConnectH3StreamTakeoverFailure(t *testing.T) {
	t.Parallel()

	srv := &Server{log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	sess := &session{tunnelID: "tun_1", h3StreamPool: newH3StreamPool(1)}
	defer sess.closeH3StreamPool()
	srv.registerH3SessionToken("h3_token", sess)
	req := httptest.NewRequest(http.MethodPost, "/_expose/v1/tunnels/connect-h3/stream", nil)
	req.Header.Set(h3SessionHeader, "h3_token")
	rr := &fakeHTTP3ResponseWriter{
		ResponseRecorder: httptest.NewRecorder(),
		streamErr:        errors.New("stream reset"),
	}

	srv.handleConnectH3Stream(rr, req)

	if got := sess.h3StreamPool.idle(); got != 0 {
		t.Fatalf("expected no workers after takeover failure, got %d", got)
	}
	if got := srv.lookupSessionByH3Token("h3_token"); got != sess {
		t.Fatal("worker takeover failure removed the control session")
	}
}

func TestHandleConnectH3TakeoverFailurePreservesTunnelState(t *testing.T) {
	t.Parallel()

	for _, connected := range []bool{false, true} {
		name := "new tunnel"
		if connected {
			name = "existing session"
		}
		t.Run(name, func(t *testing.T) {
			store, err := sqlite.Open(filepath.Join(t.TempDir(), "connect-h3.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = store.Close() }()
			ctx := t.Context()
			key, err := store.CreateAPIKeyWithLimit(ctx, "connect-h3", auth.HashAPIKey("secret", ""), 1)
			if err != nil {
				t.Fatal(err)
			}
			_, tunnelRec, err := store.AllocateDomainAndTunnelWithClientMeta(ctx, key.ID, "temporary", "connect-h3", "example.com", "machine-1")
			if err != nil {
				t.Fatal(err)
			}
			token, err := store.CreateConnectToken(ctx, tunnelRec.ID, time.Minute)
			if err != nil {
				t.Fatal(err)
			}
			srv := New(config.ServerConfig{BaseDomain: "example.com", ConnectTokenTTL: time.Minute}, store, slog.New(slog.NewTextHandler(io.Discard, nil)), "dev")
			var previous *session
			if connected {
				if err := store.TrySetTunnelConnected(ctx, tunnelRec.ID); err != nil {
					t.Fatal(err)
				}
				if _, err := srv.ensureLiveRouteForTunnel(ctx, tunnelRec.ID); err != nil {
					t.Fatal(err)
				}
				previous = &session{tunnelID: tunnelRec.ID}
				srv.attachPublishedSession(tunnelRec.ID, previous)
				srv.replaceSession(tunnelRec.ID, previous)
				srv.activeTunnels.markConnected(key.ID, tunnelRec.ID)
			}
			req := httptest.NewRequest(http.MethodPost, "/_expose/v1/tunnels/connect-h3?token="+token, nil)
			rr := &fakeHTTP3ResponseWriter{
				ResponseRecorder: httptest.NewRecorder(),
				streamErr:        errors.New("stream reset"),
			}

			srv.handleConnectH3(rr, req)

			route, err := store.FindRouteByTunnelID(ctx, tunnelRec.ID)
			if err != nil {
				t.Fatal(err)
			}
			if got := route.Tunnel.State == domain.TunnelStateConnected; got != connected {
				t.Fatalf("expected connected=%v after takeover failure, got %v", connected, got)
			}
			wantActive := 0
			if connected {
				wantActive = 1
			}
			if got := srv.activeTunnels.activeCount(key.ID); got != wantActive {
				t.Fatalf("expected %d active tunnels after takeover failure, got %d", wantActive, got)
			}
			if got := srv.hub.sessions[tunnelRec.ID]; got != previous {
				t.Fatal("takeover failure changed the existing session")
			}
			if snap, ok := srv.liveRoutes.lookupTunnel(tunnelRec.ID); ok != connected || snap.session != previous {
				t.Fatal("takeover failure did not preserve the expected live route")
			}
		})
	}
}

func TestInjectForwardedProxyHeadersDefaultsHTTPValues(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "http://myapp.example.com/ws", nil)

	headers := map[string][]string{
		"X-Forwarded-Proto": {"https"},
		"X-Forwarded-Host":  {"evil.example.com"},
		"X-Forwarded-Port":  {"443"},
	}

	injectForwardedProxyHeaders(headers, req)

	if got := headers["Host"]; len(got) != 1 || got[0] != "myapp.example.com" {
		t.Fatalf("expected Host myapp.example.com, got %v", got)
	}
	if got := headers["X-Forwarded-Proto"]; len(got) != 1 || got[0] != "http" {
		t.Fatalf("expected X-Forwarded-Proto http, got %v", got)
	}
	if got := headers["X-Forwarded-Host"]; len(got) != 1 || got[0] != "myapp.example.com" {
		t.Fatalf("expected X-Forwarded-Host myapp.example.com, got %v", got)
	}
	if got := headers["X-Forwarded-Port"]; len(got) != 1 || got[0] != "80" {
		t.Fatalf("expected X-Forwarded-Port 80, got %v", got)
	}
}

func TestQueueDomainTouchDeduplicates(t *testing.T) {
	srv := &Server{domainTouches: make(chan string, 4)}

	srv.queueDomainTouch("domain-1")
	srv.queueDomainTouch("domain-1")
	if got := len(srv.domainTouches); got != 1 {
		t.Fatalf("expected deduplicated queue length 1, got %d", got)
	}

	id := <-srv.domainTouches
	srv.releaseDomainTouch(id)

	srv.queueDomainTouch("domain-1")
	if got := len(srv.domainTouches); got != 1 {
		t.Fatalf("expected requeue after release, got %d", got)
	}
}

func TestQueueDomainTouchThrottlesBeforeQueue(t *testing.T) {
	srv := &Server{domainTouches: make(chan string, 4)}
	for range 1000 {
		srv.queueDomainTouch("domain-1")
	}
	if got := len(srv.domainTouches); got != 1 {
		t.Fatalf("1000 requests queued %d touches, want 1", got)
	}
	<-srv.domainTouches // stored by the worker; the reservation stays
	srv.queueDomainTouch("domain-1")
	if got := len(srv.domainTouches); got != 0 {
		t.Fatalf("touch requeued within the interval: %d", got)
	}

	// Once the interval has passed, the next request queues again.
	v, _ := srv.domainTouched.Load("domain-1")
	v.(*atomic.Int64).Add(-int64(domainTouchInterval))
	srv.queueDomainTouch("domain-1")
	if got := len(srv.domainTouches); got != 1 {
		t.Fatalf("touch not requeued after the interval: %d", got)
	}

	// Cleanup forgets reservations older than the interval only.
	srv.queueDomainTouch("domain-2")
	v.(*atomic.Int64).Add(-int64(domainTouchInterval))
	srv.cleanupDomainTouches(time.Now())
	if _, ok := srv.domainTouched.Load("domain-1"); ok {
		t.Fatal("stale reservation kept")
	}
	if _, ok := srv.domainTouched.Load("domain-2"); !ok {
		t.Fatal("recent reservation dropped")
	}
}

func TestQueueDomainTouchReleasesDedupOnOverflow(t *testing.T) {
	srv := &Server{domainTouches: make(chan string, 1)}

	srv.queueDomainTouch("domain-1")
	srv.queueDomainTouch("domain-2") // dropped because queue is full

	if got := len(srv.domainTouches); got != 1 {
		t.Fatalf("expected queue length 1, got %d", got)
	}
	if ok := srv.reserveDomainTouch("domain-2"); !ok {
		t.Fatal("expected dropped domain touch to be released from dedupe tracking")
	}
	srv.releaseDomainTouch("domain-2")
}

func TestRecordWAFBlockQueueOverflowNonBlocking(t *testing.T) {
	t.Parallel()

	srv := &Server{
		log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		routes: routeCache{
			entries:       make(map[string]routeCacheEntry),
			hostsByTunnel: make(map[string]map[string]struct{}),
		},
		wafAuditQueue: make(chan wafAuditEvent, 1),
	}

	evt := waf.BlockEvent{
		Host:       "example.com",
		Rule:       "sql-injection",
		Method:     http.MethodGet,
		RequestURI: "/search?q=1+UNION+SELECT+1",
		RemoteAddr: "192.0.2.1",
		UserAgent:  "sqlmap/1.7",
	}
	srv.routes.set(evt.Host, domain.TunnelRoute{
		Domain: domain.Domain{ID: "d1", Hostname: evt.Host},
		Tunnel: domain.Tunnel{ID: "t1"},
	})

	done := make(chan struct{})
	go func() {
		for range 5000 {
			srv.recordWAFBlock(evt)
		}
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("recordWAFBlock blocked on a full audit queue")
	}

	val, ok := srv.wafBlocks.Load(evt.Host)
	if !ok {
		t.Fatal("expected host counter to exist")
	}
	if got := val.(*wafCounter).total.Load(); got != 5000 {
		t.Fatalf("expected 5000 blocked count, got %d", got)
	}
}

func TestRecordWAFBlockBoundsUnknownHosts(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer
	var lookups atomic.Int64
	store := &stubServerStore{findRouteByHostFn: func(context.Context, string) (domain.TunnelRoute, error) {
		lookups.Add(1)
		return domain.TunnelRoute{}, sql.ErrNoRows
	}}
	srv := &Server{
		log:        slog.New(slog.NewTextHandler(&buf, nil)),
		store:      store,
		liveRoutes: newLiveRouteIndex(),
		routes: routeCache{
			entries:       make(map[string]routeCacheEntry),
			hostsByTunnel: make(map[string]map[string]struct{}),
		},
	}
	srv.routes.set("app.example.com", domain.TunnelRoute{
		Domain: domain.Domain{ID: "d1", Hostname: "app.example.com"},
		Tunnel: domain.Tunnel{ID: "t1"},
	})

	for i := range 1000 {
		srv.recordWAFBlock(waf.BlockEvent{Host: fmt.Sprintf("h%d.example.com", i), Rule: "sensitive-file-probe", Method: http.MethodGet, RequestURI: "/.env"})
	}
	srv.recordWAFBlock(waf.BlockEvent{Host: "app.example.com", Rule: "sensitive-file-probe", Method: http.MethodGet, RequestURI: "/.env"})
	srv.cfg.BaseDomain = "example.com"
	srv.recordWAFBlock(waf.BlockEvent{Host: "example.com", Rule: "sensitive-file-probe", Method: http.MethodGet, RequestURI: "/.env"})

	entries := 0
	srv.wafBlocks.Range(func(any, any) bool { entries++; return true })
	if entries != 2 {
		t.Fatalf("wafBlocks has %d entries, want the routed host and the base domain", entries)
	}
	if got := srv.wafUnknownHostBlocks.Load(); got != 1000 {
		t.Fatalf("unknown host blocks = %d, want 1000", got)
	}
	if got := lookups.Load(); got != 0 {
		t.Fatalf("WAF blocks issued %d store lookups, want 0", got)
	}
	out := buf.String()
	if strings.Contains(out, "h1.example.com") {
		t.Fatalf("unknown-host probe logged at default level: %q", out)
	}
	if !strings.Contains(out, "tunnel_id=t1") || !strings.Contains(out, "domain=app.example.com") {
		t.Fatalf("served host block not attributed to its tunnel: %q", out)
	}
	if !strings.Contains(out, "domain=example.com ") {
		t.Fatalf("base-domain probe not logged at default level: %q", out)
	}
}

func TestRunWAFAuditWorkerStopsOnContextCancel(t *testing.T) {
	t.Parallel()

	srv := &Server{
		log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		routes: routeCache{
			entries:       make(map[string]routeCacheEntry),
			hostsByTunnel: make(map[string]map[string]struct{}),
		},
		wafAuditQueue: make(chan wafAuditEvent, 4),
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		srv.runWAFAuditWorker(ctx)
		close(done)
	}()

	srv.wafAuditQueue <- wafAuditEvent{
		event: waf.BlockEvent{
			Host:       "example.com",
			Rule:       "sql-injection",
			Method:     http.MethodGet,
			RequestURI: "/search?q=1+UNION+SELECT+1",
			RemoteAddr: "192.0.2.1",
			UserAgent:  "sqlmap/1.7",
		},
		totalBlocks: 1,
	}
	cancel()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("waf audit worker did not stop after context cancellation")
	}
}

func TestCleanupStaleWAFCounters(t *testing.T) {
	t.Parallel()

	now := time.Now()
	stale := &wafCounter{}
	stale.total.Store(4)
	stale.lastSeenUnixNano.Store(now.Add(-2 * time.Hour).UnixNano())
	fresh := &wafCounter{}
	fresh.total.Store(7)
	fresh.lastSeenUnixNano.Store(now.UnixNano())

	srv := &Server{cfg: config.ServerConfig{WAFCounterRetention: time.Hour}}
	srv.wafBlocks.Store("stale.example.com", stale)
	srv.wafBlocks.Store("fresh.example.com", fresh)

	srv.cleanupStaleWAFCounters()

	if _, ok := srv.wafBlocks.Load("stale.example.com"); ok {
		t.Fatal("expected stale WAF counter to be removed")
	}
	if _, ok := srv.wafBlocks.Load("fresh.example.com"); !ok {
		t.Fatal("expected fresh WAF counter to remain")
	}
}

func TestAllowPublicRequestRateLimitIsolatesHostAndClient(t *testing.T) {
	t.Parallel()

	srv := &Server{
		publicLimiter: newConfiguredRateLimiter(1, 1, time.Minute),
	}
	routeA := domain.TunnelRoute{Domain: domain.Domain{Hostname: "a.example.com"}}
	routeB := domain.TunnelRoute{Domain: domain.Domain{Hostname: "b.example.com"}}

	req := httptest.NewRequest(http.MethodGet, "https://a.example.com/", nil)
	req.RemoteAddr = "198.51.100.10:1234"
	if !srv.allowPublicRequest(routeA, req) {
		t.Fatal("expected first request for host A / client A to pass")
	}
	if srv.allowPublicRequest(routeA, req) {
		t.Fatal("expected second request for host A / client A to be rate limited")
	}

	reqOtherHost := httptest.NewRequest(http.MethodGet, "https://b.example.com/", nil)
	reqOtherHost.RemoteAddr = "198.51.100.10:1234"
	if !srv.allowPublicRequest(routeB, reqOtherHost) {
		t.Fatal("expected same client on different host to use a separate bucket")
	}

	reqOtherClient := httptest.NewRequest(http.MethodGet, "https://a.example.com/", nil)
	reqOtherClient.RemoteAddr = "198.51.100.11:5678"
	if !srv.allowPublicRequest(routeA, reqOtherClient) {
		t.Fatal("expected different client on same host to use a separate bucket")
	}
}

func TestHandlePublicAppliesPublicRateLimit(t *testing.T) {
	t.Parallel()

	hash, err := auth.HashPassword("session-pass")
	if err != nil {
		t.Fatal(err)
	}

	host := "limited.example.com"
	route := domain.TunnelRoute{
		Domain: domain.Domain{Hostname: host},
		Tunnel: domain.Tunnel{
			ID:                 "tunnel-limited",
			State:              domain.TunnelStateConnected,
			AccessUser:         "admin",
			AccessMode:         "form",
			AccessPasswordHash: hash,
		},
	}
	sess := &session{
		tunnelID: route.Tunnel.ID,
		pending:  make(map[string]*pendingRequest),
	}

	srv := &Server{
		cfg:           config.ServerConfig{AccessCookieSecret: testAccessCookieSecret},
		publicLimiter: newConfiguredRateLimiter(1, 1, time.Minute),
		hub: &hub{
			sessions: map[string]*session{
				route.Tunnel.ID: sess,
			},
		},
		routes: routeCache{
			entries:       make(map[string]routeCacheEntry),
			hostsByTunnel: make(map[string]map[string]struct{}),
		},
	}
	srv.routes.set(host, route)

	req1 := httptest.NewRequest(http.MethodGet, "https://"+host+"/private", nil)
	req1.Host = host
	req1.RemoteAddr = "198.51.100.20:4444"
	rr1 := httptest.NewRecorder()
	srv.handlePublic(rr1, req1)

	if rr1.Code != http.StatusUnauthorized {
		t.Fatalf("expected first request to hit auth gate with 401, got %d", rr1.Code)
	}

	req2 := httptest.NewRequest(http.MethodGet, "https://"+host+"/private", nil)
	req2.Host = host
	req2.RemoteAddr = "198.51.100.20:4444"
	rr2 := httptest.NewRecorder()
	srv.handlePublic(rr2, req2)

	if rr2.Code != http.StatusTooManyRequests {
		t.Fatalf("expected second request to be rate limited with 429, got %d", rr2.Code)
	}
	if got := rr2.Header().Get("Retry-After"); got != "1" {
		t.Fatalf("expected Retry-After 1, got %q", got)
	}
	if got := rr2.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("expected Cache-Control no-store, got %q", got)
	}
	if !strings.Contains(rr2.Body.String(), "rate limit exceeded") {
		t.Fatalf("expected rate limit error body, got %q", rr2.Body.String())
	}
}

func TestHandlePublicReturnsServiceUnavailableWhenTunnelPendingLimitReached(t *testing.T) {
	t.Parallel()

	const host = "bench.example.com"
	route := domain.TunnelRoute{
		Domain: domain.Domain{Hostname: host},
		Tunnel: domain.Tunnel{ID: "t-overloaded", State: domain.TunnelStateConnected},
	}

	sess := &session{
		tunnelID: route.Tunnel.ID,
		pending:  make(map[string]*pendingRequest),
	}
	sess.pendingCount.Store(1)

	srv := &Server{
		cfg: config.ServerConfig{MaxPendingPerTunnel: 1},
		hub: &hub{
			sessions: map[string]*session{
				route.Tunnel.ID: sess,
			},
		},
		routes: routeCache{
			entries:       make(map[string]routeCacheEntry),
			hostsByTunnel: make(map[string]map[string]struct{}),
		},
	}
	srv.routes.set(host, route)

	req := httptest.NewRequest(http.MethodGet, "https://"+host+"/", nil)
	req.Host = host
	rr := httptest.NewRecorder()

	srv.handlePublic(rr, req)

	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503, got %d", rr.Code)
	}
	if !strings.Contains(rr.Body.String(), "tunnel overloaded") {
		t.Fatalf("expected overload response body, got %q", rr.Body.String())
	}
	if got := sess.pendingCount.Load(); got != 1 {
		t.Fatalf("expected pending count to remain capped at 1, got %d", got)
	}
	if len(sess.pending) != 0 {
		t.Fatalf("expected no pending requests to be stored, got %d", len(sess.pending))
	}
}

func TestSendRequestBodySmallPayloadSendsInline(t *testing.T) {
	t.Parallel()

	s := &Server{cfg: config.ServerConfig{MaxBodyBytes: 10 * 1024 * 1024}}

	srvHTTP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := wsUpgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()

		var msg tunnelproto.Message
		if err := tunnelproto.ReadWSMessage(conn, &msg); err != nil {
			return
		}
		if msg.Kind != tunnelproto.KindRequest {
			t.Errorf("expected kind %q, got %q", tunnelproto.KindRequest, msg.Kind)
		}
		if msg.Request.Streamed {
			t.Error("expected inline (non-streamed) request for small body")
		}
		decoded, _ := msg.Request.Payload()
		if string(decoded) != "hello" {
			t.Errorf("expected body %q, got %q", "hello", string(decoded))
		}

		_ = conn.WriteJSON(tunnelproto.Message{Kind: tunnelproto.KindPong})
	}))
	defer srvHTTP.Close()

	wsURL := "ws" + strings.TrimPrefix(srvHTTP.URL, "http")
	conn, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()

	sess := &session{
		tunnelID: "test",
		conn:     conn,
		writer:   tunneltransport.NewWebSocketWritePump(conn, wsWriteTimeout, wsWriteControlQueueSize, wsWriteDataQueueSize),
		pending:  make(map[string]*pendingRequest),
	}
	defer sess.writer.Close()

	body := strings.NewReader("hello")
	req := httptest.NewRequest(http.MethodPost, "/test", body)
	headers := map[string][]string{"Content-Type": {"text/plain"}}

	streamed, err := s.sendRequestBody(sess, "req_1", req, headers)
	if err != nil {
		t.Fatal(err)
	}
	if streamed {
		t.Fatal("expected small body to be sent inline, not streamed")
	}

	var ack tunnelproto.Message
	_ = tunnelproto.ReadWSMessage(conn, &ack)
}

func TestSendRequestBodyLargePayloadStreams(t *testing.T) {
	t.Parallel()

	s := &Server{cfg: config.ServerConfig{MaxBodyBytes: 10 * 1024 * 1024}}

	receivedMsgs := make(chan tunnelproto.Message, 100)
	srvHTTP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := wsUpgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		conn.SetReadLimit(64 * 1024 * 1024)

		for {
			var msg tunnelproto.Message
			if err := tunnelproto.ReadWSMessage(conn, &msg); err != nil {
				return
			}
			receivedMsgs <- msg
			if msg.Kind == tunnelproto.KindReqBodyEnd {
				return
			}
		}
	}))
	defer srvHTTP.Close()

	wsURL := "ws" + strings.TrimPrefix(srvHTTP.URL, "http")
	conn, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	conn.SetReadLimit(64 * 1024 * 1024)
	defer func() { _ = conn.Close() }()

	sess := &session{
		tunnelID: "test",
		conn:     conn,
		writer:   tunneltransport.NewWebSocketWritePump(conn, wsWriteTimeout, wsWriteControlQueueSize, wsWriteDataQueueSize),
		pending:  make(map[string]*pendingRequest),
	}
	defer sess.writer.Close()

	largeBody := make([]byte, streamingThreshold+100)
	for i := range largeBody {
		largeBody[i] = byte(i % 256)
	}
	req := httptest.NewRequest(http.MethodPost, "/upload", bytes.NewReader(largeBody))
	headers := map[string][]string{"Content-Type": {"application/octet-stream"}}

	streamed, err := s.sendRequestBody(sess, "req_2", req, headers)
	if err != nil {
		t.Fatal(err)
	}
	if !streamed {
		t.Fatal("expected large body to be streamed")
	}

	var msgs []tunnelproto.Message
	timeout := time.After(5 * time.Second)
	for {
		select {
		case msg := <-receivedMsgs:
			msgs = append(msgs, msg)
			if msg.Kind == tunnelproto.KindReqBodyEnd {
				goto done
			}
		case <-timeout:
			t.Fatal("timeout waiting for streamed messages")
		}
	}
done:

	if len(msgs) < 3 {
		t.Fatalf("expected at least 3 messages (request + body chunk(s) + end), got %d", len(msgs))
	}
	if msgs[0].Kind != tunnelproto.KindRequest {
		t.Fatalf("expected first message kind %q, got %q", tunnelproto.KindRequest, msgs[0].Kind)
	}
	if !msgs[0].Request.Streamed {
		t.Fatal("expected first message to have Streamed=true")
	}
	if len(msgs[0].Request.Body) != 0 {
		t.Fatal("expected first message to have empty inline body")
	}

	var reassembled []byte
	for _, msg := range msgs[1 : len(msgs)-1] {
		if msg.Kind != tunnelproto.KindReqBody {
			t.Fatalf("expected body chunk message kind %q, got %q", tunnelproto.KindReqBody, msg.Kind)
		}
		if msg.BodyChunk == nil {
			t.Fatal("expected non-nil BodyChunk")
		}
		chunk, _ := msg.BodyChunk.Payload()
		reassembled = append(reassembled, chunk...)
	}

	last := msgs[len(msgs)-1]
	if last.Kind != tunnelproto.KindReqBodyEnd {
		t.Fatalf("expected last message kind %q, got %q", tunnelproto.KindReqBodyEnd, last.Kind)
	}

	if !bytes.Equal(reassembled, largeBody) {
		t.Fatalf("reassembled body length %d != original %d", len(reassembled), len(largeBody))
	}
}

func TestSendRequestBodyStreamLimitExceededReturnsError(t *testing.T) {
	t.Parallel()

	s := &Server{cfg: config.ServerConfig{MaxBodyBytes: 10 * 1024 * 1024}}

	receivedMsgs := make(chan tunnelproto.Message, 128)
	readDone := make(chan struct{})
	srvHTTP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := wsUpgrader.Upgrade(w, r, nil)
		if err != nil {
			close(readDone)
			return
		}
		defer func() { _ = conn.Close() }()
		defer close(readDone)
		conn.SetReadLimit(64 * 1024 * 1024)

		for {
			var msg tunnelproto.Message
			if err := tunnelproto.ReadWSMessage(conn, &msg); err != nil {
				return
			}
			receivedMsgs <- msg
		}
	}))
	defer srvHTTP.Close()

	wsURL := "ws" + strings.TrimPrefix(srvHTTP.URL, "http")
	conn, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()

	sess := &session{
		tunnelID: "test",
		conn:     conn,
		writer:   tunneltransport.NewWebSocketWritePump(conn, wsWriteTimeout, wsWriteControlQueueSize, wsWriteDataQueueSize),
		pending:  make(map[string]*pendingRequest),
	}
	defer sess.writer.Close()

	limit := int64(streamingThreshold + 8*1024)
	body := make([]byte, int(limit)+8*1024)
	for i := range body {
		body[i] = byte(i % 256)
	}
	req := httptest.NewRequest(http.MethodPost, "/upload", bytes.NewReader(body))
	rr := httptest.NewRecorder()
	req.Body = http.MaxBytesReader(rr, req.Body, limit)
	headers := map[string][]string{"Content-Type": {"application/octet-stream"}}

	streamed, err := s.sendRequestBody(sess, "req_limit", req, headers)
	if !streamed {
		t.Fatal("expected streamed=true when body exceeds streaming threshold")
	}
	if !isBodyTooLargeError(err) {
		t.Fatalf("expected body too large error, got %v", err)
	}

	_ = conn.Close()
	select {
	case <-readDone:
	case <-time.After(2 * time.Second):
		t.Fatal("timeout waiting for websocket reader shutdown")
	}

	hasRequest := false
	hasReqBody := false
	hasReqBodyEnd := false
	for {
		select {
		case msg := <-receivedMsgs:
			switch msg.Kind {
			case tunnelproto.KindRequest:
				hasRequest = true
			case tunnelproto.KindReqBody:
				hasReqBody = true
			case tunnelproto.KindReqBodyEnd:
				hasReqBodyEnd = true
			}
		default:
			goto done
		}
	}
done:
	if !hasRequest {
		t.Fatal("expected request envelope to be sent before limit error")
	}
	if !hasReqBody {
		t.Fatal("expected at least one req_body chunk before limit error")
	}
	if hasReqBodyEnd {
		t.Fatal("did not expect req_body_end when request stream aborted by limit")
	}
}

func TestSendRequestBodyEmptyBody(t *testing.T) {
	t.Parallel()

	s := &Server{cfg: config.ServerConfig{MaxBodyBytes: 10 * 1024 * 1024, RequestTimeout: 2500 * time.Millisecond}}

	srvHTTP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := wsUpgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()

		var msg tunnelproto.Message
		if err := tunnelproto.ReadWSMessage(conn, &msg); err != nil {
			return
		}
		if msg.Kind != tunnelproto.KindRequest {
			t.Errorf("expected kind %q, got %q", tunnelproto.KindRequest, msg.Kind)
		}
		if msg.Request.Streamed {
			t.Error("expected inline (non-streamed) for empty body")
		}
		if len(msg.Request.Body) != 0 {
			t.Error("expected empty inline body for empty body")
		}
		if msg.Request.TimeoutMs != 2500 {
			t.Errorf("expected timeout 2500ms, got %d", msg.Request.TimeoutMs)
		}
	}))
	defer srvHTTP.Close()

	wsURL := "ws" + strings.TrimPrefix(srvHTTP.URL, "http")
	conn, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()

	sess := &session{tunnelID: "test", conn: conn, writer: tunneltransport.NewWebSocketWritePump(conn, wsWriteTimeout, wsWriteControlQueueSize, wsWriteDataQueueSize), pending: make(map[string]*pendingRequest)}
	defer sess.writer.Close()
	req := httptest.NewRequest(http.MethodGet, "/test", nil)
	headers := map[string][]string{}

	streamed, err := s.sendRequestBody(sess, "req_3", req, headers)
	if err != nil {
		t.Fatal(err)
	}
	if streamed {
		t.Fatal("expected empty body to be sent inline")
	}
}

func TestAbortPendingRequestSendsCancel(t *testing.T) {
	t.Parallel()

	msgCh := make(chan tunnelproto.Message, 1)
	srvHTTP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			t.Errorf("upgrade failed: %v", err)
			return
		}
		defer func() { _ = conn.Close() }()

		var msg tunnelproto.Message
		if err := tunnelproto.ReadWSMessage(conn, &msg); err != nil {
			t.Errorf("read cancel message: %v", err)
			return
		}
		msgCh <- msg
	}))
	defer srvHTTP.Close()

	wsURL := "ws" + strings.TrimPrefix(srvHTTP.URL, "http")
	conn, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()

	sess := &session{
		tunnelID: "t-1",
		conn:     conn,
		writer:   tunneltransport.NewWebSocketWritePump(conn, wsWriteTimeout, wsWriteControlQueueSize, wsWriteDataQueueSize),
		pending: map[string]*pendingRequest{
			"req_1": newPendingRequest(),
		},
	}
	defer sess.writer.Close()
	sess.pendingCount.Store(1)

	respPending := sess.pending["req_1"]
	s := &Server{}
	s.abortPendingRequest(sess, "req_1")

	select {
	case <-respPending.doneCh:
	case <-time.After(2 * time.Second):
		t.Fatal("pending request was not aborted")
	}

	select {
	case msg := <-msgCh:
		if msg.Kind != tunnelproto.KindReqCancel {
			t.Fatalf("expected kind %q, got %q", tunnelproto.KindReqCancel, msg.Kind)
		}
		if msg.ReqCancel == nil || msg.ReqCancel.ID != "req_1" {
			t.Fatalf("unexpected cancel payload: %#v", msg.ReqCancel)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("did not receive cancel message")
	}

	if got := sess.pendingCount.Load(); got != 0 {
		t.Fatalf("expected pending count 0, got %d", got)
	}
}

func TestWriteStreamedResponseBody(t *testing.T) {
	t.Parallel()

	s := &Server{cfg: config.ServerConfig{RequestTimeout: 5 * time.Second}}
	pending := newPendingRequest()

	chunk1 := []byte("hello ")
	chunk2 := []byte("world")
	for _, chunk := range [][]byte{chunk1, chunk2} {
		if err := pending.sendBody(chunk); err != nil {
			t.Fatal(err)
		}
	}
	pending.finish()

	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/", nil)

	if err := s.writeStreamedResponseBody(w, req, pending, 5*time.Second); err != nil {
		t.Fatalf("expected streamed response to complete, got %v", err)
	}

	if got := w.Body.String(); got != "hello world" {
		t.Fatalf("expected %q, got %q", "hello world", got)
	}
}

func TestWriteStreamedResponseBodyAborted(t *testing.T) {
	t.Parallel()

	s := &Server{cfg: config.ServerConfig{RequestTimeout: 5 * time.Second}}
	pending := newPendingRequest()
	if err := pending.sendBody([]byte("partial")); err != nil {
		t.Fatal(err)
	}
	pending.abort()

	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/", nil)

	if err := s.writeStreamedResponseBody(w, req, pending, 5*time.Second); err == nil {
		t.Fatal("expected aborted stream to be reported as incomplete")
	}
	if got := w.Body.String(); got != "partial" {
		t.Fatalf("expected partial body %q, got %q", "partial", got)
	}
}

func TestWriteStreamedResponseBodyTimeout(t *testing.T) {
	t.Parallel()

	s := &Server{cfg: config.ServerConfig{RequestTimeout: 100 * time.Millisecond}}
	pending := newPendingRequest()
	if err := pending.sendBody([]byte("partial")); err != nil {
		t.Fatal(err)
	}

	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/", nil)

	start := time.Now()
	if limit := limitHit(req, s.writeStreamedResponseBody(w, req, pending, 100*time.Millisecond)); limit == nil || limit.reason != rejectionStreamIdle {
		t.Fatalf("expected the idle limit to end the response, got %v", limit)
	}
	elapsed := time.Since(start)

	if elapsed < 80*time.Millisecond {
		t.Fatalf("expected timeout wait, elapsed=%s", elapsed)
	}
	if got := w.Body.String(); got != "partial" {
		t.Fatalf("expected partial body %q, got %q", "partial", got)
	}
}

func TestSessionPendingLoad(t *testing.T) {
	sess := &session{pending: make(map[string]*pendingRequest)}

	req := newPendingRequest()
	sess.pendingStore("req_1", req)

	got, ok := sess.pendingLoad("req_1")
	if !ok || got != req {
		t.Fatal("expected pendingLoad to find the request")
	}

	got2, ok2 := sess.pendingLoad("req_1")
	if !ok2 || got2 != req {
		t.Fatal("expected request to remain after pendingLoad")
	}

	got3, ok3 := sess.pendingLoadAndDelete("req_1")
	if !ok3 || got3 != req {
		t.Fatal("expected pendingLoadAndDelete to find the request")
	}

	_, ok4 := sess.pendingLoad("req_1")
	if ok4 {
		t.Fatal("expected channel to be gone after pendingLoadAndDelete")
	}
}

// The client only moves the connect token out of the URL when the server
// advertises it can read the Authorization header, so dropping the capability
// would silently put every token back in the request line.
func TestRegisterAdvertisesConnectTokenHeaderCapability(t *testing.T) {
	t.Parallel()

	store, err := sqlite.Open(filepath.Join(t.TempDir(), "caps.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()

	ctx := context.Background()
	rawKey := "caps-secret"
	if _, err := store.CreateAPIKeyWithLimit(ctx, "caps", auth.HashAPIKey(rawKey, ""), 1); err != nil {
		t.Fatal(err)
	}

	srv := New(config.ServerConfig{
		BaseDomain:      "example.com",
		ConnectTokenTTL: time.Minute,
	}, store, slog.New(slog.NewTextHandler(io.Discard, nil)), "dev")

	req := httptest.NewRequest(http.MethodPost, "https://example.com/_expose/v1/tunnels/register", strings.NewReader(`{"mode":"temporary","local_port":"3000"}`))
	req.Header.Set("Authorization", "Bearer "+rawKey)
	rr := httptest.NewRecorder()
	srv.handleRegister(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("register = %d: %s", rr.Code, rr.Body.String())
	}
	var resp domain.RegisterResponse
	if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(resp.Capabilities, domain.CapabilityConnectTokenHeader) {
		t.Fatalf("capabilities %v missing %q", resp.Capabilities, domain.CapabilityConnectTokenHeader)
	}
}

func TestRegisterLimitIncludesPendingConnectTokens(t *testing.T) {
	t.Parallel()

	store, err := sqlite.Open(filepath.Join(t.TempDir(), "pending-limit.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()

	ctx := context.Background()
	rawKey := "pending-limit-secret"
	if _, err := store.CreateAPIKeyWithLimit(ctx, "pending-limit", auth.HashAPIKey(rawKey, ""), 1); err != nil {
		t.Fatal(err)
	}
	srv := New(config.ServerConfig{
		BaseDomain:      "example.com",
		ConnectTokenTTL: time.Minute,
	}, store, slog.New(slog.NewTextHandler(io.Discard, nil)), "dev")

	register := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "https://example.com/_expose/v1/tunnels/register", strings.NewReader(`{"mode":"temporary","local_port":"3000"}`))
		req.Header.Set("Authorization", "Bearer "+rawKey)
		rr := httptest.NewRecorder()
		srv.handleRegister(rr, req)
		return rr
	}
	if rr := register(); rr.Code != http.StatusOK {
		t.Fatalf("first register = %d: %s", rr.Code, rr.Body.String())
	}
	if rr := register(); rr.Code != http.StatusTooManyRequests {
		t.Fatalf("second unconnected register = %d, want %d: %s", rr.Code, http.StatusTooManyRequests, rr.Body.String())
	}
}

func TestConsumeConnectTokenAcceptsAuthorizationHeader(t *testing.T) {
	t.Parallel()

	store, err := sqlite.Open(filepath.Join(t.TempDir(), "connect-token.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()

	ctx := context.Background()
	key, err := store.CreateAPIKeyWithLimit(ctx, "connect-token", auth.HashAPIKey("connect-token-secret", ""), 1)
	if err != nil {
		t.Fatal(err)
	}
	_, tunnelRec, err := store.AllocateDomainAndTunnelWithClientMeta(ctx, key.ID, "temporary", "connect-token", "example.com", "machine-1")
	if err != nil {
		t.Fatal(err)
	}

	srv := New(config.ServerConfig{
		BaseDomain:      "example.com",
		ConnectTokenTTL: time.Minute,
	}, store, slog.New(slog.NewTextHandler(io.Discard, nil)), "dev")

	newToken := func() string {
		token, err := store.CreateConnectToken(ctx, tunnelRec.ID, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		return token
	}

	// Authorization: Bearer takes the token out of the URL.
	req := httptest.NewRequest(http.MethodGet, "/_expose/v1/tunnels/connect", nil)
	req.Header.Set("Authorization", "Bearer "+newToken())
	rr := httptest.NewRecorder()
	tunnelID, ok := srv.consumeConnectToken(rr, req)
	if !ok || tunnelID != tunnelRec.ID {
		t.Fatalf("expected header token to resolve tunnel %s, got %q ok=%v (status %d)", tunnelRec.ID, tunnelID, ok, rr.Code)
	}

	// The legacy query parameter still works for older clients.
	req = httptest.NewRequest(http.MethodGet, "/_expose/v1/tunnels/connect?token="+newToken(), nil)
	rr = httptest.NewRecorder()
	tunnelID, ok = srv.consumeConnectToken(rr, req)
	if !ok || tunnelID != tunnelRec.ID {
		t.Fatalf("expected query token to resolve tunnel %s, got %q ok=%v (status %d)", tunnelRec.ID, tunnelID, ok, rr.Code)
	}

	// The header wins when both are present.
	queryToken := newToken()
	headerToken := newToken()
	req = httptest.NewRequest(http.MethodGet, "/_expose/v1/tunnels/connect?token="+queryToken, nil)
	req.Header.Set("Authorization", "Bearer "+headerToken)
	rr = httptest.NewRecorder()
	if _, ok = srv.consumeConnectToken(rr, req); !ok {
		t.Fatal("expected header token to be accepted when both are present")
	}
	if _, err := store.ConsumeConnectToken(ctx, queryToken); err != nil {
		t.Fatal("expected query token to remain unconsumed when the header wins")
	}

	// Missing token is a 400.
	req = httptest.NewRequest(http.MethodGet, "/_expose/v1/tunnels/connect", nil)
	rr = httptest.NewRecorder()
	if _, ok = srv.consumeConnectToken(rr, req); ok || rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for missing token, got ok=%v status=%d", ok, rr.Code)
	}
}

func TestWriteRegisterAllocateErrorReturnsGenericMessage(t *testing.T) {
	t.Parallel()

	srv := &Server{log: slog.New(slog.NewTextHandler(io.Discard, nil))}

	rr := httptest.NewRecorder()
	srv.writeRegisterAllocateError(rr, "k-1", errors.New("SQLITE_BUSY: database is locked at table api_keys"))
	if rr.Code != http.StatusConflict {
		t.Fatalf("status = %d, want %d", rr.Code, http.StatusConflict)
	}
	body := rr.Body.String()
	if strings.Contains(body, "SQLITE") || strings.Contains(body, "api_keys") {
		t.Fatalf("409 response leaked store details: %q", body)
	}
	if !strings.Contains(body, "failed to allocate tunnel route") {
		t.Fatalf("expected generic conflict message, got %q", body)
	}

	rr = httptest.NewRecorder()
	srv.writeRegisterAllocateError(rr, "k-1", sqlite.ErrHostnameInUse)
	if rr.Code != http.StatusConflict {
		t.Fatalf("hostname conflict status = %d, want %d", rr.Code, http.StatusConflict)
	}
	var resp domain.ErrorResponse
	if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil {
		t.Fatal(err)
	}
	if resp.ErrorCode != errCodeHostnameInUse {
		t.Fatalf("expected error code %q, got %q", errCodeHostnameInUse, resp.ErrorCode)
	}
	if got := rr.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("X-Content-Type-Options = %q, want nosniff", got)
	}
}

func TestLogWAFAuditEventRedactsQueryString(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer
	srv := &Server{
		log:        slog.New(slog.NewTextHandler(&buf, nil)),
		liveRoutes: newLiveRouteIndex(),
	}
	srv.logWAFAuditEvent(context.Background(), wafAuditEvent{
		event: waf.BlockEvent{
			Host:       "demo.example.com",
			Rule:       "xss",
			Method:     http.MethodGet,
			RequestURI: "/search?token=secret-value&q=1",
			RemoteAddr: "192.0.2.1",
		},
		totalBlocks: 1,
		served:      true,
	})

	out := buf.String()
	if strings.Contains(out, "secret-value") || strings.Contains(out, "token=") {
		t.Fatalf("waf audit log leaked query string: %q", out)
	}
	if !strings.Contains(out, "/search") {
		t.Fatalf("expected redacted path in audit log, got %q", out)
	}
}

func writeTLSKeyPairFiles(t testing.TB, cert tls.Certificate) (string, string) {
	t.Helper()

	tmp := t.TempDir()
	certFile := filepath.Join(tmp, "cert.pem")
	keyFile := filepath.Join(tmp, "key.pem")

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]})
	keyDER, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		t.Fatalf("marshal private key: %v", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})

	if err := os.WriteFile(certFile, certPEM, 0o600); err != nil {
		t.Fatalf("write cert file: %v", err)
	}
	if err := os.WriteFile(keyFile, keyPEM, 0o600); err != nil {
		t.Fatalf("write key file: %v", err)
	}
	return certFile, keyFile
}

func TestAcquireH3WorkerRequestsASpareWhenThePoolEmpties(t *testing.T) {
	t.Parallel()

	writer := &testSessionWriter{}
	sess := &session{writer: writer, h3StreamPool: newH3StreamPool(4)}
	for range 2 {
		if !sess.h3StreamPool.enqueue(&http3.Stream{}) {
			t.Fatal("enqueue worker")
		}
	}
	workerRequests := func() int {
		writer.mu.Lock()
		defer writer.mu.Unlock()
		desired := 0
		for _, msg := range writer.msgs {
			if msg.Kind == tunnelproto.KindWorkerCtrl && msg.WorkerCtrl != nil {
				desired += msg.WorkerCtrl.Desired
			}
		}
		return desired
	}

	if _, err := sess.acquireH3Worker(context.Background(), time.Second); err != nil {
		t.Fatal(err)
	}
	if got := workerRequests(); got != 0 {
		t.Fatalf("a worker is still ready, but %d more were requested", got)
	}
	if _, err := sess.acquireH3Worker(context.Background(), time.Second); err != nil {
		t.Fatal(err)
	}
	if got := workerRequests(); got != 1 {
		t.Fatalf("expected one spare worker request once the pool emptied, got %d", got)
	}
}

func TestPublicHTTP3AdvertisementIsOptInAndUsesThePublicPort(t *testing.T) {
	t.Parallel()

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	request := func(handler http.Handler, host string, protoMajor int) string {
		req := httptest.NewRequest(http.MethodGet, serviceapi.Health, nil)
		req.Host = host
		req.ProtoMajor = protoMajor
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)
		return rr.Header().Get("Alt-Svc")
	}

	disabled := New(config.ServerConfig{RequestTimeout: time.Second}, nil, logger, "test").httpHandler()
	if got := request(disabled, "app.example.com", 2); got != "" {
		t.Fatalf("HTTP/3 must not be advertised by default, got %q", got)
	}

	enabled := New(config.ServerConfig{RequestTimeout: time.Second, PublicHTTP3: true}, nil, logger, "test").httpHandler()
	if got := request(enabled, "app.example.com", 2); got != `h3=":443"; ma=86400` {
		t.Fatalf("expected the default HTTPS port, got %q", got)
	}
	if got := request(enabled, "app.example.com:10443", 1); got != `h3=":10443"; ma=86400` {
		t.Fatalf("expected the request's port, got %q", got)
	}
	if got := request(enabled, "app.example.com", 3); got != "" {
		t.Fatalf("HTTP/3 responses need no advertisement, got %q", got)
	}
}

func TestStripUpstreamAltSvc(t *testing.T) {
	t.Parallel()

	headers := map[string][]string{"Alt-Svc": {`h3=":3000"`}, "alt-svc": {`h2=":3000"`}, "Content-Type": {"text/plain"}}
	stripUpstreamAltSvc(headers)
	if len(headers) != 1 || headers["Content-Type"] == nil {
		t.Fatalf("expected only the upstream Alt-Svc headers to be removed, got %v", headers)
	}
}
