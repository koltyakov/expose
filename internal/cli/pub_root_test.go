package cli

import (
	"bytes"
	"strings"
	"testing"

	"github.com/koltyakov/expose/internal/domain"
)

func TestPublishedSiteLabel(t *testing.T) {
	for _, tc := range []struct{ host, server, want string }{
		{"example.com", "https://example.com", "@"},
		{"example.com", "example.com:10443", "@"},
		{"docs.example.com", "https://example.com", "docs"},
		{"docs.api.example.com", "https://Example.com/", "docs.api"},
		{"docs.example.com", "", "docs"},
		{"docs.other.net", "https://example.com", "docs"},
	} {
		if got := publishedSiteLabel(tc.host, tc.server); got != tc.want {
			t.Errorf("publishedSiteLabel(%q, %q) = %q, want %q", tc.host, tc.server, got, tc.want)
		}
	}
}

func TestPublishedRootSiteResult(t *testing.T) {
	var out bytes.Buffer
	if err := writePublishedSiteResult(&out, domain.PublishedSite{Hostname: "example.com", URL: "https://example.com"}, "https://example.com", false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "Published @") || !strings.Contains(out.String(), "No expiry") {
		t.Fatalf("unexpected output:\n%s", out.String())
	}
}

func TestPubRootFlagConflicts(t *testing.T) {
	err := pubCommand(t.Context(), []string{"--root", "--domain=docs", t.TempDir()})
	if err == nil || !strings.Contains(err.Error(), "--root") {
		t.Fatalf("--root with --domain: %v", err)
	}
	err = pubCommand(t.Context(), []string{"list", "--root"})
	if err == nil || !strings.Contains(err.Error(), "--root") {
		t.Fatalf("list --root: %v", err)
	}
}
