package cli

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/koltyakov/expose/internal/netutil"
)

const upRedirectDefaultStatus = http.StatusFound

func isUpRedirectStatus(status int) bool {
	switch status {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther,
		http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
		return true
	default:
		return false
	}
}

// normalizeUpRedirect validates a redirect route in place. Returned errors
// start with the offending field name so callers can prefix "tunnels[i].".
func normalizeUpRedirect(t *upTunnelConfig) error {
	if _, err := parseUpRedirectTarget(t.Redirect); err != nil {
		return fmt.Errorf("redirect: %w", err)
	}
	if t.RedirectStatus == 0 {
		t.RedirectStatus = upRedirectDefaultStatus
	}
	if !isUpRedirectStatus(t.RedirectStatus) {
		return fmt.Errorf("status: %d is not a redirect status (use 301, 302, 303, 307, or 308)", t.RedirectStatus)
	}
	if t.StripPrefix {
		return errors.New("strip_prefix: not supported for redirects; the path below path_prefix is already appended to the target (set preserve_path: false to drop it)")
	}
	return nil
}

// parseUpRedirectTarget accepts an absolute http(s) URL or a same-host path
// starting with a single "/". Protocol-relative and backslash forms are
// rejected because browsers may resolve them to another host.
func parseUpRedirectTarget(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, errors.New("target is required")
	}
	if strings.ContainsRune(raw, '\\') {
		return nil, errors.New("must not contain backslashes")
	}
	if strings.HasPrefix(raw, "/") {
		if strings.HasPrefix(raw, "//") {
			return nil, errors.New("protocol-relative URLs are not supported; use https://host/path or /path")
		}
		u, err := url.Parse(raw)
		if err != nil {
			return nil, fmt.Errorf("invalid path: %w", err)
		}
		return u, nil
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid URL: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, errors.New("must be an absolute http(s) URL or a path starting with /")
	}
	if u.Host == "" || u.Opaque != "" {
		return nil, errors.New("absolute URL must include a host")
	}
	if u.User != nil {
		return nil, errors.New("must not include user credentials")
	}
	u.Scheme = scheme
	return u, nil
}

// validateUpRedirectLoops follows same-host redirect targets through the
// subdomain's routing table and rejects chains that revisit a redirect.
// Absolute URLs are not followed: the server base domain is unknown here.
func validateUpRedirectLoops(tunnels []upTunnelConfig) error {
	for start := range tunnels {
		if !tunnels[start].IsRedirect() {
			continue
		}
		visited := map[int]struct{}{start: {}}
		cur := start
		for {
			target, err := parseUpRedirectTarget(tunnels[cur].Redirect)
			if err != nil || target.Host != "" {
				break
			}
			next := matchUpTunnelRoute(tunnels, tunnels[cur].Subdomain, target.Path)
			if next < 0 || !tunnels[next].IsRedirect() {
				break
			}
			if _, seen := visited[next]; seen {
				return fmt.Errorf("tunnels[%d].redirect: %q on %s%s creates a redirect loop through path_prefix %q",
					start, tunnels[start].Redirect, tunnels[start].Subdomain, tunnels[start].PathPrefix, tunnels[next].PathPrefix)
			}
			visited[next] = struct{}{}
			cur = next
		}
	}
	return nil
}

// matchUpTunnelRoute mirrors upLocalRouter's longest-prefix selection.
func matchUpTunnelRoute(tunnels []upTunnelConfig, subdomain, path string) int {
	if path == "" {
		path = "/"
	}
	best := -1
	for i := range tunnels {
		t := tunnels[i]
		if t.Subdomain != subdomain || !upPathPrefixMatches(t.PathPrefix, path) {
			continue
		}
		if best < 0 || len(t.PathPrefix) > len(tunnels[best].PathPrefix) {
			best = i
		}
	}
	return best
}

func upRedirectTargetLabel(status int, target string) string {
	if status == 0 {
		status = upRedirectDefaultStatus
	}
	return fmt.Sprintf("redirect %d %s", status, strings.TrimSpace(target))
}

func serveUpRedirect(w http.ResponseWriter, req *http.Request, route upLocalRoute) {
	w.Header().Set("Location", upRedirectLocation(route.redirect, route.PathPrefix, req.URL, !route.RedirectDropPath))
	w.WriteHeader(route.RedirectStatus)
}

// upRedirectLocation builds the Location value. With preservePath, the
// request path below prefix and the query string are carried over.
func upRedirectLocation(target *url.URL, prefix string, src *url.URL, preservePath bool) string {
	u := *target
	if !preservePath {
		return u.String()
	}
	if rest := upRedirectPathSuffix(prefix, src); rest != "" {
		joined := strings.TrimSuffix(target.EscapedPath(), "/") + rest
		// Collapse leading slashes so a request like /old//evil.example
		// cannot turn a same-host target into a protocol-relative URL.
		joined = "/" + strings.TrimLeft(joined, "/")
		if decoded, err := url.PathUnescape(joined); err == nil {
			u.Path, u.RawPath = decoded, joined
		}
	}
	if src.RawQuery != "" {
		if u.RawQuery != "" {
			u.RawQuery += "&" + src.RawQuery
		} else {
			u.RawQuery = src.RawQuery
		}
		u.ForceQuery = false
	}
	return u.String()
}

// upRedirectPathSuffix returns the escaped request path below prefix, or ""
// when the request targets the prefix itself.
func upRedirectPathSuffix(prefix string, src *url.URL) string {
	path := src.Path
	if path == "" || path == prefix {
		return ""
	}
	if prefix == "" || prefix == "/" {
		return src.EscapedPath()
	}
	p, raw := netutil.ForwardPath(&url.URL{}, src, prefix)
	return (&url.URL{Path: p, RawPath: raw}).EscapedPath()
}
