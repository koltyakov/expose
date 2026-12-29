package server

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/koltyakov/expose/internal/domain"
	"github.com/koltyakov/expose/internal/publish"
	"github.com/koltyakov/expose/internal/serviceapi"
)

// Uploads are prepared in a hidden staging directory. Full and incremental
// publications must still come out of it with their gzip copies, while hidden
// files in the upload itself stay rejected.
func TestPublishedSiteServesGzipCopies(t *testing.T) {
	srv, st := newIncrementalTestServer(t)
	logged := captureServerLog(srv)
	const path, host = serviceapi.Sites + "?domain=docs", "docs.example.com"
	text := func(word string) string { return strings.Repeat("const value = '"+word+"';\n", 200) }
	root := t.TempDir()
	site := func() domain.PublishedSite {
		t.Helper()
		site, err := st.FindPublishedSite(t.Context(), host)
		if err != nil {
			t.Fatal(err)
		}
		return site
	}
	assertGzip := func(name, want string) {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, "https://"+host+"/"+name, nil)
		r.Header.Set("Accept-Encoding", "gzip")
		w := httptest.NewRecorder()
		srv.handlePublic(w, r)
		if w.Code != http.StatusOK || w.Header().Get("Content-Encoding") != "gzip" {
			t.Fatalf("%s: HTTP %d with Content-Encoding %q", name, w.Code, w.Header().Get("Content-Encoding"))
		}
		if got, size := w.Header().Get("Content-Length"), strconv.Itoa(w.Body.Len()); got != size {
			t.Fatalf("%s: Content-Length %q, want %s", name, got, size)
		}
		zr, err := gzip.NewReader(w.Body)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := io.ReadAll(zr); err != nil || string(got) != want {
			t.Fatalf("%s: wrong content after decompression: %v", name, err)
		}
	}
	gzipCopy := func(name string) os.FileInfo {
		t.Helper()
		info, err := os.Stat(filepath.Join(srv.publishDir(), site().StorageID(), publish.PrecompressedDir, name+".gz"))
		if err != nil {
			t.Fatal(err)
		}
		return info
	}

	writeIncrementalTestFile(t, root, "index.html", text("index"))
	writeIncrementalTestFile(t, root, "keep.js", text("keep"))
	writeIncrementalTestFile(t, root, "app.js", text("old"))
	var full bytes.Buffer
	if err := publish.Archive(root, &full); err != nil {
		t.Fatal(err)
	}
	if w := incrementalSiteRequest(srv, http.MethodPost, path, "owner", "", full.Bytes()); w.Code != http.StatusCreated {
		t.Fatalf("full upload: %d %s", w.Code, w.Body)
	}
	assertGzip("", text("index"))
	assertGzip("keep.js", text("keep"))
	assertGzip("app.js", text("old"))

	// An incremental update compresses what changed and reuses the rest.
	remote, err := publish.Manifest(root)
	if err != nil {
		t.Fatal(err)
	}
	kept := gzipCopy("keep.js")
	writeIncrementalTestFile(t, root, "app.js", text("new"))
	local, err := publish.Manifest(root)
	if err != nil {
		t.Fatal(err)
	}
	var delta bytes.Buffer
	if err := publish.ArchiveDelta(root, &delta, local, remote, nil); err != nil {
		t.Fatal(err)
	}
	before := site()
	if w := incrementalSiteRequest(srv, http.MethodPost, path+"&incremental=true", "owner", publishedSiteRevision(&before), delta.Bytes()); w.Code != http.StatusOK {
		t.Fatalf("incremental upload: %d %s", w.Code, w.Body)
	}
	assertGzip("app.js", text("new"))
	assertGzip("keep.js", text("keep"))
	if !os.SameFile(kept, gzipCopy("keep.js")) {
		t.Error("the gzip copy of an unchanged file was not reused")
	}
	if strings.Contains(logged.String(), "precompress") {
		t.Errorf("compression failed: %s", logged)
	}

	// Nobody may upload hidden files, least of all ready-made gzip copies.
	for _, name := range []string{".env", "assets/.git/config", publish.PrecompressedDir + "/app.js.gz"} {
		var archive bytes.Buffer
		zw := gzip.NewWriter(&archive)
		tw := tar.NewWriter(zw)
		for _, file := range []string{"index.html", name} {
			if err := tw.WriteHeader(&tar.Header{Name: file, Mode: 0600, Size: 4, Typeflag: tar.TypeReg}); err != nil {
				t.Fatal(err)
			}
			_, _ = io.WriteString(tw, "evil")
		}
		if err := tw.Close(); err != nil {
			t.Fatal(err)
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		w := incrementalSiteRequest(srv, http.MethodPost, path, "owner", "", archive.Bytes())
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "hidden files") {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}
	}
	assertGzip("app.js", text("new"))
}
