package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/koltyakov/expose/internal/auth"
	"github.com/koltyakov/expose/internal/config"
	"github.com/koltyakov/expose/internal/domain"
	"github.com/koltyakov/expose/internal/publish"
	"github.com/koltyakov/expose/internal/store/sqlite"
)

func TestRootSitePublishingRequiresServiceAdmin(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "sites.db")
	st, err := sqlite.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	if _, err := st.CreateAPIKey(ctx, "user", auth.HashAPIKey("user", "")); err != nil {
		t.Fatal(err)
	}
	adminKey, err := st.CreateAPIKey(ctx, "admin", auth.HashAPIKey("admin", ""))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetAPIKeyAdmin(ctx, adminKey.ID, true); err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	srv := New(config.ServerConfig{BaseDomain: "Example.com", DBPath: dbPath}, st, logger, "test")
	srv.authLimiter, srv.regLimiter = nil, nil

	archive := func(body string) []byte {
		t.Helper()
		root := t.TempDir()
		if err := os.WriteFile(filepath.Join(root, "index.html"), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		var buf bytes.Buffer
		if err := publish.Archive(root, &buf); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	}
	do := func(method, target, key string, body []byte) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, target, bytes.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+key)
		w := httptest.NewRecorder()
		srv.handleSites(w, r)
		return w
	}
	decode := func(w *httptest.ResponseRecorder) domain.PublishedSite {
		t.Helper()
		var site domain.PublishedSite
		if err := json.Unmarshal(w.Body.Bytes(), &site); err != nil {
			t.Fatal(err)
		}
		return site
	}
	serve := func(host string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		srv.handlePublic(w, httptest.NewRequest(http.MethodGet, "https://"+host+"/", nil))
		return w
	}

	// An ordinary key cannot claim the base domain, by label or by a
	// subdomain spelling of it.
	if w := do(http.MethodPost, "/_expose/v1/sites?domain=@", "user", archive("nope")); w.Code != http.StatusForbidden {
		t.Fatalf("non-admin root publish: %d %s", w.Code, w.Body.String())
	}
	// A label spelled like the base domain stays a (nested) subdomain.
	if w := do(http.MethodPost, "/_expose/v1/sites?domain=example.com", "user", archive("nested")); w.Code != http.StatusCreated {
		t.Fatalf("nested label publish: %d %s", w.Code, w.Body.String())
	} else if site := decode(w); site.Hostname != "example.com.example.com" {
		t.Fatalf("nested label hostname = %q", site.Hostname)
	}
	if _, err := st.FindPublishedSite(ctx, "example.com"); err == nil {
		t.Fatal("non-admin created the root site")
	}

	source := strings.Repeat("a", 64)
	w := do(http.MethodPost, "/_expose/v1/sites?domain=@&source_id="+source, "admin", archive("home"))
	if w.Code != http.StatusCreated {
		t.Fatalf("admin root publish: %d %s", w.Code, w.Body.String())
	}
	site := decode(w)
	if site.Hostname != "example.com" || site.URL != "https://example.com" {
		t.Fatalf("root site address = %q %q", site.Hostname, site.URL)
	}
	if site.ExpiresAt != nil {
		t.Fatalf("root site defaulted to expiry %v", site.ExpiresAt)
	}
	if got := serve("example.com"); got.Code != http.StatusOK || got.Body.String() != "home" {
		t.Fatalf("serve root: %d %q", got.Code, got.Body.String())
	}

	// Files listing and metadata accept the @ selector.
	if w := do(http.MethodGet, "/_expose/v1/sites/files?domain=@", "admin", nil); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "index.html") {
		t.Fatalf("root files: %d %s", w.Code, w.Body.String())
	}
	if w := do(http.MethodGet, "/_expose/v1/sites/@", "admin", nil); w.Code != http.StatusOK {
		t.Fatalf("root metadata: %d %s", w.Code, w.Body.String())
	}

	// An explicit TTL still applies to the root site.
	w = do(http.MethodPost, "/_expose/v1/sites?domain=@&ttl=1h", "admin", archive("timed"))
	if w.Code != http.StatusOK {
		t.Fatalf("root republish with ttl: %d %s", w.Code, w.Body.String())
	}
	if site := decode(w); site.ExpiresAt == nil || time.Until(*site.ExpiresAt) > time.Hour {
		t.Fatalf("root ttl not applied: %v", site.ExpiresAt)
	}

	// Demoting the key blocks further updates, including folder-selected
	// updates that resolve to the root hostname.
	if err := st.SetAPIKeyAdmin(ctx, adminKey.ID, false); err != nil {
		t.Fatal(err)
	}
	if w := do(http.MethodPost, "/_expose/v1/sites?source_id="+source, "admin", archive("sneaky")); w.Code != http.StatusForbidden {
		t.Fatalf("demoted folder update: %d %s", w.Code, w.Body.String())
	}
	if got := serve("example.com"); got.Body.String() != "timed" {
		t.Fatalf("rejected update replaced root content: %q", got.Body.String())
	}

	// The owner can still unpublish it, releasing the base domain.
	if w := do(http.MethodDelete, "/_expose/v1/sites/@", "admin", nil); w.Code != http.StatusNoContent {
		t.Fatalf("delete root: %d %s", w.Code, w.Body.String())
	}
	if got := serve("example.com"); got.Code == http.StatusOK {
		t.Fatal("root site still served after deletion")
	}
}

func TestZeroSiteTTLRequiresServiceAdmin(t *testing.T) {
	f := newSiteLookupFixture(t, config.ServerConfig{})
	source := strings.Repeat("c", 64)
	query := "source_id=" + source + "&ttl=0"
	reject := func() {
		t.Helper()
		w := incrementalSiteRequest(f.srv, http.MethodPost, "/_expose/v1/sites?"+query, "owner", "", nil)
		if w.Code != http.StatusForbidden {
			t.Fatalf("non-admin zero TTL: %d %s", w.Code, w.Body.String())
		}
	}
	reject()
	if err := f.st.SetAPIKeyAdmin(f.ctx, f.owner.ID, true); err != nil {
		t.Fatal(err)
	}
	generated := f.upload("ttl=0s", "generated")
	if generated.ExpiresAt != nil {
		t.Fatalf("generated subdomain expires at %v", generated.ExpiresAt)
	}
	timed := f.upload("domain=docs&source_id="+source+"&ttl=1h", "timed")
	permanent := f.upload(query, "permanent")
	if permanent.ID != timed.ID || permanent.ExpiresAt != nil {
		t.Fatalf("folder update failed to remove expiry: %+v", permanent)
	}
	if err := f.st.SetAPIKeyAdmin(f.ctx, f.owner.ID, false); err != nil {
		t.Fatal(err)
	}
	reject()
	stored, err := f.st.FindPublishedSite(f.ctx, timed.Hostname)
	if err != nil || stored.ExpiresAt != nil {
		t.Fatalf("stored site after rejected update: %+v, %v", stored, err)
	}
	f.wantBody("rejected update", timed.Hostname, "permanent")
	if updated := f.upload("domain=docs", "default"); updated.ID != timed.ID || updated.ExpiresAt == nil {
		t.Fatalf("omitting ttl did not restore default expiry: %+v", updated)
	}
}

func TestOrdinarySitesKeepDefaultExpiry(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "sites.db")
	st, err := sqlite.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	key, err := st.CreateAPIKey(ctx, "admin", auth.HashAPIKey("admin", ""))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetAPIKeyAdmin(ctx, key.ID, true); err != nil {
		t.Fatal(err)
	}
	srv := New(config.ServerConfig{BaseDomain: "example.com", DBPath: dbPath}, st, slog.New(slog.NewTextHandler(io.Discard, nil)), "test")
	srv.authLimiter, srv.regLimiter = nil, nil
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "index.html"), []byte("docs"), 0600); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := publish.Archive(root, &buf); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, "/_expose/v1/sites?domain=docs", &buf)
	r.Header.Set("Authorization", "Bearer admin")
	w := httptest.NewRecorder()
	srv.handleSites(w, r)
	if w.Code != http.StatusCreated {
		t.Fatalf("publish: %d %s", w.Code, w.Body.String())
	}
	var site domain.PublishedSite
	if err := json.Unmarshal(w.Body.Bytes(), &site); err != nil {
		t.Fatal(err)
	}
	if site.ExpiresAt == nil {
		t.Fatal("subdomain site lost its default expiry")
	}
	if d := time.Until(*site.ExpiresAt); d < 7*24*time.Hour-time.Minute || d > 7*24*time.Hour {
		t.Fatalf("default expiry = %v", d)
	}
}
