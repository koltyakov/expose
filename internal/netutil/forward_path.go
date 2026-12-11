package netutil

import (
	"net/url"
	"strings"
)

// ForwardPath returns the Path and RawPath to send upstream. Match the mount
// on the decoded path, but preserve the original spelling of the suffix.
func ForwardPath(base, src *url.URL, stripPrefix string) (string, string) {
	path, raw := src.Path, src.RawPath
	if path == "" || path == stripPrefix {
		path, raw = "/", ""
	} else if stripPrefix != "" && stripPrefix != "/" && strings.HasPrefix(path, stripPrefix+"/") {
		path = path[len(stripPrefix):]
		if raw != "" {
			raw = stripEscapedPrefix(src.EscapedPath(), len(stripPrefix))
		}
	}

	if base.Path == "" {
		return path, raw
	}
	if base.RawPath == "" && raw == "" {
		// Let net/url escape the whole path. PathEscape treats literal
		// commas and semicolons differently because it escapes one segment.
		return strings.TrimSuffix(base.Path, "/") + path, ""
	}
	basePath, baseRaw := base.Path, base.EscapedPath()
	if strings.HasSuffix(baseRaw, "/") {
		basePath, baseRaw = strings.TrimSuffix(basePath, "/"), strings.TrimSuffix(baseRaw, "/")
	}
	suffix := url.URL{Path: path, RawPath: raw}
	return basePath + path, baseRaw + suffix.EscapedPath()
}

// Each decoded byte consumes one literal byte or one %XX in EscapedPath.
// The separator after the mount must be a literal slash in the request URI.
func stripEscapedPrefix(escaped string, decodedBytes int) string {
	for range decodedBytes {
		if escaped[0] == '%' {
			escaped = escaped[3:]
		} else {
			escaped = escaped[1:]
		}
	}
	if escaped[0] == '%' {
		return "/" + escaped[3:]
	}
	return escaped
}
