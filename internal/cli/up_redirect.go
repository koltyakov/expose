package cli

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/koltyakov/expose/internal/netutil"
)

const (
	upRedirectDefaultStatus = http.StatusFound
	// upRedirectMaxHops matches the redirect limit of common browsers. A
	// same-host chain that does not settle within it fails for visitors anyway.
	upRedirectMaxHops = 20
)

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
	if t.RedirectStatus == 0 && !t.statusSet {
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
		// An encoded slash such as /%2Fhost decodes to //host. If the
		// escaped form cannot be kept, it serializes as a protocol-relative
		// URL pointing at another host.
		if strings.HasPrefix(u.Path, "//") || strings.HasPrefix(u.EscapedPath(), "//") {
			return nil, errors.New("path must not start with an encoded slash; browsers could treat it as another host")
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
	// Host can be non-empty with an empty hostname, for example https://:443.
	if u.Hostname() == "" || u.Opaque != "" {
		return nil, errors.New("absolute URL must include a host")
	}
	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return nil, fmt.Errorf("invalid port %q (expected 1-65535)", port)
		}
	}
	if u.User != nil {
		return nil, errors.New("must not include user credentials")
	}
	u.Scheme = scheme
	return u, nil
}

// validateUpRedirectLoops is a best-effort check. For each redirect route it
// follows the request for the route's exact path_prefix through same-host
// redirects, carrying the path the same way serving does. A chain that
// revisits a route with the same path, or exceeds upRedirectMaxHops, is a
// loop.
//
// Not detected:
//   - loops that only occur for deeper paths below a prefix
//   - targets that depend on browser normalization such as /a/../b
//   - absolute URLs back to the same public host (the base domain is unknown here)
func validateUpRedirectLoops(tunnels []upTunnelConfig) error {
	type hop struct {
		route int
		path  string
	}
	for start := range tunnels {
		if !tunnels[start].IsRedirect() {
			continue
		}
		cur := hop{route: start, path: tunnels[start].PathPrefix}
		visited := map[hop]struct{}{cur: {}}
		for hops := 1; ; hops++ {
			route := tunnels[cur.route]
			nextPath, sameHost := upRedirectProbePath(route, cur.path)
			if !sameHost {
				break
			}
			next := matchUpTunnelRoute(tunnels, route.Subdomain, nextPath)
			if next < 0 || !tunnels[next].IsRedirect() {
				break
			}
			cur = hop{route: next, path: nextPath}
			if _, seen := visited[cur]; seen || hops >= upRedirectMaxHops {
				return fmt.Errorf("tunnels[%d].redirect: %q on %s%s creates a redirect loop through path_prefix %q",
					start, tunnels[start].Redirect, tunnels[start].Subdomain, tunnels[start].PathPrefix, tunnels[next].PathPrefix)
			}
			visited[cur] = struct{}{}
		}
	}
	return nil
}

// upRedirectProbePath returns the decoded path a redirect route sends a
// request for path to, and whether that target stays on the same host.
func upRedirectProbePath(route upTunnelConfig, path string) (string, bool) {
	target, err := parseUpRedirectTarget(route.Redirect)
	if err != nil || target.Host != "" {
		return "", false
	}
	preserve := route.PreservePath == nil || *route.PreservePath
	loc, err := url.Parse(upRedirectLocation(target, route.PathPrefix, &url.URL{Path: path}, preserve))
	if err != nil || loc.Host != "" {
		return "", false
	}
	return loc.Path, true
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
		keepUpRedirectOnHost(&u)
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
	keepUpRedirectOnHost(&u)
	return u.String()
}

// keepUpRedirectOnHost makes a same-host Location serialize with exactly one
// leading slash. net/url re-escapes the decoded path when RawPath is invalid,
// so /%2Fhost can come out as //host, which browsers resolve to another
// host. This runs for every Location, including exact-prefix and
// preserve_path: false responses.
func keepUpRedirectOnHost(u *url.URL) {
	if u.Scheme != "" || u.Host != "" {
		return
	}
	escaped := u.EscapedPath()
	if !strings.HasPrefix(escaped, "//") {
		return
	}
	escaped = "/" + strings.TrimLeft(escaped, "/")
	decoded, err := url.PathUnescape(escaped)
	if err != nil {
		u.Path, u.RawPath = "/", ""
		return
	}
	u.Path, u.RawPath = decoded, escaped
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
