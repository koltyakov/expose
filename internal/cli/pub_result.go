package cli

import (
	"fmt"
	"io"
	"net/url"
	"strings"

	"github.com/koltyakov/expose/internal/config"
	"github.com/koltyakov/expose/internal/domain"
	"github.com/koltyakov/expose/internal/termui"
)

func writePublishedSiteResult(out io.Writer, site domain.PublishedSite, server string, color bool) error {
	style := termui.Styler{Color: color}
	subdomain := config.SanitizeTerminalString(publishedSiteLabel(site.Hostname, server))
	expiry := "No expiry"
	if site.ExpiresAt != nil {
		expiry = site.ExpiresAt.Local().Format("2 Jan 2006, 15:04:05 MST")
	}
	var b strings.Builder
	fmt.Fprintf(&b, "\n  %s %s\n\n", style.Style(termui.Bold+termui.Green, "Published"), style.Style(termui.Bold, subdomain))
	fmt.Fprintf(&b, "  %s%s\n", style.Style(termui.Dim, fmt.Sprintf("%-12s", "Public URL")), style.Style(termui.Bold+termui.Cyan, config.SanitizeTerminalString(publishedSiteURL(site))))
	fmt.Fprintf(&b, "  %s%s\n\n", style.Style(termui.Dim, fmt.Sprintf("%-12s", "Expires")), expiry)
	_, err := io.WriteString(out, b.String())
	return err
}

// rootSiteLabel selects the server's base domain as a publication target.
// The server accepts it only from service admin keys.
const rootSiteLabel = "@"

// publishedSiteLabel returns the --domain value that selects hostname on the
// given server: "@" for the base domain itself, the (possibly nested)
// subdomain otherwise. Without a usable server it falls back to the first
// label.
func publishedSiteLabel(hostname, server string) string {
	host := strings.ToLower(strings.TrimSuffix(hostname, "."))
	base := ""
	if server != "" {
		if !strings.Contains(server, "://") {
			server = "https://" + server
		}
		if u, err := url.Parse(server); err == nil {
			base = strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
		}
	}
	if base != "" {
		if host == base {
			return rootSiteLabel
		}
		if label, ok := strings.CutSuffix(host, "."+base); ok && label != "" {
			return label
		}
	}
	label, _, _ := strings.Cut(host, ".")
	return label
}

// publishedSiteURL prefers the server-provided URL, which keeps non-default
// ports; older servers only return the hostname.
func publishedSiteURL(site domain.PublishedSite) string {
	if site.URL != "" {
		return site.URL
	}
	return "https://" + site.Hostname
}
