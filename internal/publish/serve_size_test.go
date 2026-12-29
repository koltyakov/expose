package publish

import (
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestServeGzipContentLength(t *testing.T) {
	dir := t.TempDir()
	text := strings.Repeat("body { color: red; }\n", 500)
	writeSiteFile(t, dir, "index.html", []byte("index"))
	writeSiteFile(t, dir, "style.css", []byte(text))
	if err := Precompress(dir, "", 1<<20); err != nil {
		t.Fatal(err)
	}
	variant, err := os.Stat(filepath.Join(dir, filepath.FromSlash(precompressedName("style.css"))))
	if err != nil {
		t.Fatal(err)
	}
	gzipSize := strconv.FormatInt(variant.Size(), 10)

	warm := httptest.NewRequest(http.MethodGet, "/style.css", nil)
	warm.Header.Set("Accept-Encoding", "gzip")
	w := httptest.NewRecorder()
	Serve(w, warm, dir)
	etag := w.Header().Get("ETag")

	for _, tc := range []struct {
		name   string
		header http.Header
		status int
		length string
	}{
		{"complete", nil, http.StatusOK, gzipSize},
		{"range", http.Header{"Range": {"bytes=0-9"}}, http.StatusPartialContent, "10"},
		{"not modified", http.Header{"If-None-Match": {etag}}, http.StatusNotModified, ""},
		{"precondition failed", http.Header{"If-Match": {`"other"`}}, http.StatusPreconditionFailed, ""},
	} {
		for _, method := range []string{http.MethodGet, http.MethodHead} {
			t.Run(method+"/"+tc.name, func(t *testing.T) {
				r := httptest.NewRequest(method, "/style.css", nil)
				if tc.header != nil {
					r.Header = tc.header.Clone()
				}
				r.Header.Set("Accept-Encoding", "gzip")
				w := httptest.NewRecorder()
				Serve(w, r, dir)
				if got := w.Header().Get("Content-Length"); w.Code != tc.status || got != tc.length {
					t.Fatalf("HTTP %d with Content-Length %q, want %d with %q", w.Code, got, tc.status, tc.length)
				}
				if method == http.MethodGet && tc.length != "" && strconv.Itoa(w.Body.Len()) != tc.length {
					t.Fatalf("body has %d bytes, declared %s", w.Body.Len(), tc.length)
				}
			})
		}
	}

	// The declared size must also hold on the wire, where a mismatch breaks
	// the transfer.
	for _, http2 := range []bool{false, true} {
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { Serve(w, r, dir) }))
		srv.EnableHTTP2 = http2
		srv.StartTLS()
		t.Cleanup(srv.Close)
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL+"/style.css", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Accept-Encoding", "gzip")
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.ContentLength != variant.Size() || len(resp.TransferEncoding) != 0 {
			t.Errorf("%s: length %d, transfer encoding %v", resp.Proto, resp.ContentLength, resp.TransferEncoding)
		}
		zr, err := gzip.NewReader(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := io.ReadAll(zr); err != nil || string(got) != text {
			t.Errorf("%s: wrong content after decompression: %v", resp.Proto, err)
		}
	}
}

func TestLargeDownloadsSkipGzip(t *testing.T) {
	dir := t.TempDir()
	writeSiteFile(t, dir, "index.html", []byte("index"))
	files := []struct {
		name string
		size int64
		gzip bool
	}{
		{"data.csv", maxGzipDownloadBytes + 1, false},
		{"notes.txt", maxGzipDownloadBytes + 1, false},
		{"data.json", maxGzipDownloadBytes + 1, false},
		{"UPPER.JSON", maxGzipDownloadBytes + 1, false},
		{"limit.json", maxGzipDownloadBytes, true},
		{"app.js", maxGzipDownloadBytes + 1, true},
		{"app.css", maxGzipDownloadBytes + 1, true},
		{"app.wasm", maxGzipDownloadBytes + 1, true},
	}
	for _, file := range files {
		writeSiteFile(t, dir, file.name, nil)
		if err := os.Truncate(filepath.Join(dir, file.name), file.size); err != nil {
			t.Fatal(err)
		}
	}
	if err := Precompress(dir, "", 0); err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		if got := variantExists(dir, file.name); got != file.gzip {
			t.Errorf("%s: variant exists = %v, want %v", file.name, got, file.gzip)
		}
		if !file.gzip {
			// Sites published by an older server still have these variants.
			writeSiteFile(t, dir, precompressedName(file.name), []byte("stale"))
		}
		r := httptest.NewRequest(http.MethodHead, "/"+file.name, nil)
		r.Header.Set("Accept-Encoding", "gzip")
		w := httptest.NewRecorder()
		Serve(w, r, dir)
		encoding, length := w.Header().Get("Content-Encoding"), w.Header().Get("Content-Length")
		if file.gzip {
			if encoding != "gzip" || length == "" {
				t.Errorf("%s: Content-Encoding %q, Content-Length %q", file.name, encoding, length)
			}
		} else if encoding != "" || length != strconv.FormatInt(file.size, 10) {
			t.Errorf("%s: Content-Encoding %q, Content-Length %q, want the uncompressed %d bytes", file.name, encoding, length, file.size)
		}
	}
}

// chunkRecorder records the largest single write of a response.
type chunkRecorder struct {
	header  http.Header
	total   int64
	largest int
}

func (w *chunkRecorder) Header() http.Header { return w.header }
func (w *chunkRecorder) WriteHeader(int)     {}
func (w *chunkRecorder) Write(p []byte) (int, error) {
	w.total += int64(len(p))
	w.largest = max(w.largest, len(p))
	return len(p), nil
}

func TestServeStreamsInChunks(t *testing.T) {
	dir := t.TempDir()
	random := make([]byte, 256<<10)
	_, _ = rand.Read(random)
	writeSiteFile(t, dir, "index.html", []byte("index"))
	writeSiteFile(t, dir, "app.js", []byte(hex.EncodeToString(random))) // compresses to about half
	writeSiteFile(t, dir, "data.json", bytes.Repeat([]byte("1,"), maxGzipDownloadBytes))
	if err := Precompress(dir, "", 0); err != nil {
		t.Fatal(err)
	}
	for name, encoding := range map[string]string{"app.js": "gzip", "data.json": ""} {
		r := httptest.NewRequest(http.MethodGet, "/"+name, nil)
		r.Header.Set("Accept-Encoding", "gzip")
		w := &chunkRecorder{header: make(http.Header)}
		Serve(w, r, dir)
		if got := w.header.Get("Content-Encoding"); got != encoding {
			t.Errorf("%s: Content-Encoding %q, want %q", name, got, encoding)
		}
		if got := w.header.Get("Content-Length"); got != strconv.FormatInt(w.total, 10) {
			t.Errorf("%s: Content-Length %q for %d bytes", name, got, w.total)
		}
		if w.largest > 32<<10 || w.total <= 32<<10 {
			t.Errorf("%s: %d bytes arrived in writes of up to %d bytes", name, w.total, w.largest)
		}
	}
}
