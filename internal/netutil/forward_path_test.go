package netutil

import (
	"net/url"
	"testing"
)

func TestForwardPath(t *testing.T) {
	for _, tc := range []struct{ base, uri, strip, want string }{
		{"", "/api", "/api", "/"},
		{"", "/api/users", "/api", "/users"},
		{"", "/api/users", "", "/api/users"},
		{"", "/apiv2/users", "/api", "/apiv2/users"},
		{"", "/api/files/a%2Fb", "/api", "/files/a%2Fb"},
		{"", "/api%20space/users", "/api space", "/users"},
		{"", "/apiv2/files/a%2Fb", "/api", "/apiv2/files/a%2Fb"},
		{"", "/%61pi/files/a%2Fb", "/api", "/files/a%2Fb"},
		{"", "/%61pi%2Ffiles/a%2fb", "/api", "/files/a%2fb"},
		{"", "/caf%C3%A9/%61pi/%252F", "/café/api", "/%252F"},
		{"/prefix/", "/catalog/a,b;v=1", "", "/prefix/catalog/a,b;v=1"},
		{"/pre%2Ffix/", "/catalog/a,b;v=1", "", "/pre%2Ffix/catalog/a,b;v=1"},
		{"/prefix/", "/%61pi/files/a%2Fb", "/api", "/prefix/files/a%2Fb"},
	} {
		base, err := url.Parse(tc.base)
		if err != nil {
			t.Fatal(err)
		}
		src, err := url.ParseRequestURI(tc.uri)
		if err != nil {
			t.Fatal(err)
		}
		var got url.URL
		got.Path, got.RawPath = ForwardPath(base, src, tc.strip)
		if got.RequestURI() != tc.want {
			t.Errorf("base %q, URI %q, strip %q: got %q, want %q", tc.base, tc.uri, tc.strip, got.RequestURI(), tc.want)
		}
	}
}
