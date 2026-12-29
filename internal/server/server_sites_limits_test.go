package server

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/koltyakov/expose/internal/config"
	"github.com/koltyakov/expose/internal/domain"
	"github.com/koltyakov/expose/internal/publish"
	"github.com/koltyakov/expose/internal/serviceapi"
	"github.com/koltyakov/expose/internal/store/sqlite"
)

func TestPublishedSiteWithoutLimits(t *testing.T) {
	srv, st := newIncrementalTestServer(t) // zero disables both limits
	const count, size = config.DefaultPublishMaxFiles, 10<<20 + 1
	// Build the archive directly so only the server touches the filesystem.
	var archive bytes.Buffer
	gz, err := gzip.NewWriterLevel(&archive, gzip.BestSpeed)
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(gz)
	for i := range count {
		name := fmt.Sprintf("file-%05d", i)
		if i == 0 {
			name = "index.html"
		}
		if err := tw.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.WriteHeader(&tar.Header{Name: "large.bin", Typeflag: tar.TypeReg, Size: size}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(make([]byte, size)); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	w := incrementalSiteRequest(srv, "POST", serviceapi.Sites+"?domain=large", "owner", "", archive.Bytes())
	if w.Code != http.StatusCreated {
		t.Fatalf("large upload: %d %s", w.Code, w.Body.String())
	}
	site, err := st.FindPublishedSite(t.Context(), "large.example.com")
	if err != nil {
		t.Fatal(err)
	}
	n, total, err := srv.publishedFileTotals(site)
	if err != nil || n != count+1 || total != size {
		t.Fatalf("large site totals: %d files, %d bytes, %v", n, total, err)
	}
}

func TestPublishedSiteArchiveResourceLimits(t *testing.T) {
	for _, incremental := range []bool{false, true} {
		t.Run(fmt.Sprintf("incremental=%t", incremental), func(t *testing.T) {
			srv, st := newIncrementalTestServer(t)
			before := publishRecoveryTestSite(t, srv, "bounded", "old")
			srv.cfg.PublishMaxBytes, srv.cfg.PublishMaxFiles = 5, 2
			logged := captureServerLog(srv)
			path := serviceapi.Sites + "?domain=bounded"
			if incremental {
				path += "&incremental=true"
			}
			upload := func(asset string, extra bool) *httptest.ResponseRecorder {
				t.Helper()
				root := t.TempDir()
				writeIncrementalTestFile(t, root, "index.html", "old")
				writeIncrementalTestFile(t, root, "assets/file", asset)
				if extra {
					writeIncrementalTestFile(t, root, "empty", "")
				}
				var archive bytes.Buffer
				if incremental {
					files, err := publish.Manifest(root)
					if err != nil {
						t.Fatal(err)
					}
					// The unchanged index must count towards both limits.
					base := srv.cachedManifest(before.StorageID())
					if err := publish.ArchiveDelta(root, &archive, files, base, nil); err != nil {
						t.Fatal(err)
					}
				} else if err := publish.Archive(root, &archive); err != nil {
					t.Fatal(err)
				}
				return incrementalSiteRequest(srv, "POST", path, "owner", publishedSiteRevision(&before), archive.Bytes())
			}
			for _, tc := range []struct {
				asset, reason, message string
				extra                  bool
			}{
				{"123", "publish-size-limit", "publish-max-bytes exceeded (5 bytes)", false},
				{"12", "publish-file-limit", "publish-max-files exceeded (2 entries)", true},
			} {
				w := upload(tc.asset, tc.extra)
				if w.Code != 413 || w.Header().Get(serviceapi.ErrorHeader) != tc.reason || strings.TrimSpace(w.Body.String()) != tc.message {
					t.Fatalf("limit response: %d %v %s", w.Code, w.Header(), w.Body.String())
				}
				assertSiteUploadPreserved(t, srv, st, before)
				assertPublishRejectionRecorded(t, srv, logged, tc.reason, 1)
				if !strings.Contains(logged.String(), "host=bounded.example.com") {
					t.Errorf("the log does not name the site: %s", logged)
				}
			}
			// At both limits, with a compressed Content-Length larger than 5.
			if w := upload("12", false); w.Code != http.StatusOK {
				t.Fatalf("exact limits: %d %s", w.Code, w.Body.String())
			}
		})
	}
}

func assertSiteUploadPreserved(t *testing.T, srv *Server, st *sqlite.Store, before domain.PublishedSite) {
	t.Helper()
	entries, err := os.ReadDir(srv.publishDir())
	if err != nil || len(entries) != 1 || entries[0].Name() != before.StorageID() {
		t.Fatalf("rejected upload left staging files: %v, %v", entries, err)
	}
	stored, err := st.FindPublishedSite(t.Context(), before.Hostname)
	if err != nil || !reflect.DeepEqual(stored, before) {
		t.Fatalf("rejection changed publication metadata: %+v, %v", stored, err)
	}
	if w := recoveryServe(srv, before.Hostname); w.Code != http.StatusOK || w.Body.String() != "old" {
		t.Fatalf("previous publication not routable: %d %q", w.Code, w.Body.String())
	}
	assertNoActiveSiteUploads(t, srv)
}

type fullSiteStore struct {
	*sqlite.Store
	err error
}

func (s *fullSiteStore) ReplacePublishedSite(context.Context, domain.PublishedSite) error {
	return s.err
}

func TestSiteStorageFullPreservesPublication(t *testing.T) {
	srv, st := newIncrementalTestServer(t)
	before := publishRecoveryTestSite(t, srv, "bounded", "old")
	root := t.TempDir()
	writeIncrementalTestFile(t, root, "index.html", "new")
	var archive bytes.Buffer
	if err := publish.Archive(root, &archive); err != nil {
		t.Fatal(err)
	}
	logged := captureServerLog(srv)
	for i, cause := range []error{syscall.ENOSPC, syscall.EDQUOT} {
		// Fail the commit after extraction and rename.
		srv.store = &fullSiteStore{st, &os.PathError{Op: "write", Path: "private-path", Err: cause}}
		w := incrementalSiteRequest(srv, "POST", serviceapi.Sites+"?domain=bounded", "owner", "", archive.Bytes())
		if w.Code != 507 || w.Header().Get(serviceapi.ErrorHeader) != "storage-full" || !strings.Contains(w.Body.String(), "storage full") || strings.Contains(w.Body.String(), "private-path") {
			t.Fatalf("storage error: %d %v %s", w.Code, w.Header(), w.Body.String())
		}
		assertSiteUploadPreserved(t, srv, st, before)
		assertPublishRejectionRecorded(t, srv, logged, "storage-full", i+1)
		// The operator needs the cause that the response leaves out.
		if !strings.Contains(logged.String(), "level=ERROR") || !strings.Contains(logged.String(), cause.Error()) {
			t.Errorf("the log lacks the storage error: %s", logged)
		}
	}
}

func captureServerLog(srv *Server) *bytes.Buffer {
	var logged bytes.Buffer
	srv.log = slog.New(slog.NewTextHandler(&logged, nil))
	return &logged
}

func assertPublishRejectionRecorded(t *testing.T, srv *Server, logged *bytes.Buffer, reason string, count int) {
	t.Helper()
	if got := strings.Count(logged.String(), "reason="+reason); got != count {
		t.Errorf("%s was logged %d times, want %d: %s", reason, got, count, logged)
	}
	if !strings.Contains(logged.String(), "key_id=") {
		t.Errorf("the log does not name the API key: %s", logged)
	}
	w := httptest.NewRecorder()
	srv.MetricsHandler()(w, httptest.NewRequest(http.MethodGet, "/", nil))
	if want := fmt.Sprintf("expose_limit_hits_total{reason=%q} %d\n", reason, count); !strings.Contains(w.Body.String(), want) {
		t.Errorf("metrics lack %q", want)
	}
}

func TestNewWarnsAboutUnlimitedPublishing(t *testing.T) {
	const bytesEnv, filesEnv = "EXPOSE_PUBLISH_MAX_BYTES", "EXPOSE_PUBLISH_MAX_FILES"
	for _, tc := range []struct {
		bytes  int64
		files  int
		warned []string
	}{
		{0, 0, []string{bytesEnv, filesEnv}},
		{config.DefaultPublishMaxBytes, config.DefaultPublishMaxFiles, []string{bytesEnv}},
		{1, 0, []string{filesEnv}},
		{1, 1, nil},
	} {
		var logged bytes.Buffer
		New(config.ServerConfig{PublishMaxBytes: tc.bytes, PublishMaxFiles: tc.files}, nil, slog.New(slog.NewTextHandler(&logged, nil)), "test")
		for _, env := range []string{bytesEnv, filesEnv} {
			want := 0
			if slices.Contains(tc.warned, env) {
				want = 1
			}
			if got := strings.Count(logged.String(), "level=WARN msg=\"published sites have no "); got != len(tc.warned) {
				t.Errorf("limits %d and %d made %d warnings, want %d: %s", tc.bytes, tc.files, got, len(tc.warned), &logged)
			}
			if got := strings.Count(logged.String(), env); got != want {
				t.Errorf("limits %d and %d warned %d times about %s, want %d", tc.bytes, tc.files, got, env, want)
			}
		}
	}
}

func TestSiteUploadRejectsOversizedHeaderBeforeBody(t *testing.T) {
	srv, _ := newIncrementalTestServer(t)
	srv.cfg.PublishMaxBytes = 5
	server := httptest.NewServer(srv.httpHandler())
	defer server.Close()
	var prefix bytes.Buffer
	gz := gzip.NewWriter(&prefix)
	tw := tar.NewWriter(gz)
	if err := tw.WriteHeader(&tar.Header{Name: "index.html", Typeflag: tar.TypeReg, Size: 6}); err != nil {
		t.Fatal(err)
	}
	if err := gz.Flush(); err != nil {
		t.Fatal(err)
	}
	// Leave a small HTTP/1 request unfinished. Even an implicit drain in
	// net/http would block until the client timeout.
	reader, writer := io.Pipe()
	defer func() { _ = writer.Close() }()
	req, err := http.NewRequest("POST", server.URL+serviceapi.Sites, reader)
	if err != nil {
		t.Fatal(err)
	}
	req.ContentLength = int64(prefix.Len() + 100)
	req.Header.Set("Authorization", "Bearer owner")
	go func() { _, _ = writer.Write(prefix.Bytes()) }()
	client := server.Client()
	client.Timeout = 3 * time.Second
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	msg, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != 413 || resp.Header.Get(serviceapi.ErrorHeader) != "publish-size-limit" || !bytes.Contains(msg, []byte("5 bytes")) {
		t.Fatalf("early limit response: %d %v %s, %v", resp.StatusCode, resp.Header, msg, err)
	}
}

func TestSiteCleanupKeepsActiveUpload(t *testing.T) {
	srv, _ := newIncrementalTestServer(t)
	root := t.TempDir()
	writeIncrementalTestFile(t, root, "index.html", "home")
	var archive bytes.Buffer
	if err := publish.Archive(root, &archive); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	body := &gateUploadBody{Reader: &archive, started: make(chan struct{}), proceed: make(chan struct{}), ctx: ctx}
	req := httptest.NewRequest("POST", serviceapi.Sites+"?domain=slow", body)
	req.Header.Set("Authorization", "Bearer owner")
	w := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		defer close(done)
		srv.handleSites(w, req)
	}()
	defer func() {
		cancel()
		<-done
	}()
	select {
	case <-body.started:
	case <-done:
		t.Fatalf("upload rejected: %d %s", w.Code, w.Body.String())
	case <-time.After(5 * time.Second):
		t.Fatal("upload did not start")
	}
	entries, err := os.ReadDir(srv.publishDir())
	if err != nil || len(entries) != 1 {
		t.Fatalf("expected one staging directory: %v, %v", entries, err)
	}
	dir := filepath.Join(srv.publishDir(), entries[0].Name())
	old := time.Now().Add(-25 * time.Hour)
	if err := os.Chtimes(dir, old, old); err != nil {
		t.Fatal(err)
	}
	if err := srv.cleanupPublishedSites(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dir); err != nil {
		t.Fatalf("cleanup removed active upload: %v", err)
	}
	close(body.proceed)
	<-done
	if w.Code != http.StatusCreated || srv.siteDirPinned(dir) {
		t.Fatalf("upload did not complete and unpin: %d %s", w.Code, w.Body.String())
	}
}
