package publish

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/koltyakov/expose/internal/domain"
)

func TestLargeSiteMetadataHasNoFixedSizeCap(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "index.html", "")
	const size = 1 << 30
	if err := os.Truncate(filepath.Join(root, "index.html"), size); err != nil {
		t.Fatal(err)
	}
	files, err := FileSnapshot(root)
	if err != nil || files["index.html"].Size() != size {
		t.Fatalf("large file snapshot: %v, %v", files, err)
	}
	manifest := []domain.PublishedFile{manifestFile("index.html", "")}
	manifest[0].Size = size
	diff, err := DiffFiles(manifest, nil)
	if err != nil || diff.AddedBytes != size {
		t.Fatalf("large file diff: %+v, %v", diff, err)
	}
}

func TestExtractLargeEntryUsesConfiguredLimit(t *testing.T) {
	// Only send a header. With a sufficient configured budget, extraction must
	// attempt to read the content rather than reject the former 500 MiB ceiling.
	const size = 1 << 30
	var archive bytes.Buffer
	gz := gzip.NewWriter(&archive)
	tw := tar.NewWriter(gz)
	if err := tw.WriteHeader(&tar.Header{Name: "index.html", Mode: 0600, Size: size, Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	_ = tw.Close()
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	if err := ExtractWithLimit(bytes.NewReader(archive.Bytes()), t.TempDir(), size); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("expected content read, got %v", err)
	}
	if err := ExtractWithLimit(bytes.NewReader(archive.Bytes()), t.TempDir(), size-1); !errors.Is(err, ErrSiteTooLarge) {
		t.Fatalf("configured limit was not enforced: %v", err)
	}
}

func TestIncrementalManifestPadding(t *testing.T) {
	file := manifestFile("index.html", "x")
	metadata, err := json.Marshal(file)
	if err != nil {
		t.Fatal(err)
	}
	// Padding inside a record and after the array must not grow the JSON
	// decoder's buffer, even with tiny site limits and a very large tar entry.
	padding := strings.Repeat(" \n\t\r", 1<<20)
	body := padding + "[{" + padding + string(metadata[1:]) + "]" + padding
	limits := Limits{MaxFiles: 1, MaxBytes: 1}
	src := &manifestReadSizes{Reader: strings.NewReader(body)}
	if _, err := decodeManifest(src, limits, true); err != nil || src.largest > 64<<10 {
		t.Fatalf("padded manifest: largest read %d, %v", src.largest, err)
	}
	data := manifestLimitArchive(t, int64(len(body)), []byte(body))
	dest := t.TempDir()
	got, err := limits.ExtractArchive(bytes.NewReader(data), dest, true)
	if err != nil || len(got) != 1 || got[0] != file {
		t.Fatalf("manifest with padding: %+v, %v", got, err)
	}
	if entries, err := os.ReadDir(dest); err != nil || len(entries) != 0 {
		t.Fatalf("manifest was written to disk: %v, %v", entries, err)
	}
	data = manifestLimitArchive(t, 1<<40, nil)
	if _, err := limits.ExtractArchive(bytes.NewReader(data), dest, true); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("truncated manifest with a huge declared size: %v", err)
	}
}

type manifestReadSizes struct {
	io.Reader
	largest int
}

func (r *manifestReadSizes) Read(p []byte) (int, error) {
	r.largest = max(r.largest, len(p))
	return r.Reader.Read(p)
}

func TestManifestReaderRejectsJunkAndPreservesStrings(t *testing.T) {
	file := manifestFile(`with  spaces "and quotes"`, "x")
	data, err := json.Marshal([]domain.PublishedFile{file})
	if err != nil {
		t.Fatal(err)
	}
	got, err := ReadFileListing(iotest.OneByteReader(bytes.NewReader(data)))
	if err != nil || len(got) != 1 || got[0] != file {
		t.Fatalf("quoted file: %+v, %v", got, err)
	}
	for _, prefix := range []string{`[{"path":"`, `[{"junk":"`, `[] "`} {
		src := strings.NewReader(prefix + strings.Repeat("x", 2<<20))
		if _, err := ReadFileListing(src); err == nil || src.Len() < 1<<20 {
			t.Fatalf("read through junk after %s: remaining %d, %v", prefix, src.Len(), err)
		}
	}
}

func TestIncrementalManifestRejectsTruncationAndTrailingJSON(t *testing.T) {
	valid, err := json.Marshal([]domain.PublishedFile{manifestFile("index.html", "")})
	if err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string][]byte{
		"truncated-array": []byte(`[{"path":"index.html"`),
		"second-value":    append(bytes.Clone(valid), []byte(` []`)...),
		"trailing-junk":   append(bytes.Clone(valid), []byte(` x`)...),
		"split-number":    bytes.Replace(valid, []byte(`"size":0`), []byte(`"size":1 2`), 1),
	} {
		t.Run(name, func(t *testing.T) {
			data := manifestLimitArchive(t, int64(len(body)), body)
			if _, err := ExtractDeltaWithLimit(bytes.NewReader(data), t.TempDir(), 1); err == nil {
				t.Fatal("accepted invalid manifest")
			}
		})
	}
	data := manifestLimitArchive(t, 1024, nil)
	if _, err := ExtractDeltaWithLimit(bytes.NewReader(data), t.TempDir(), 1); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("truncated manifest body: %v", err)
	}
}

func TestLargeManifestUnlimitedByDefault(t *testing.T) {
	files := make([]domain.PublishedFile, 20_001)
	files[0] = manifestFile("index.html", "")
	prefix := strings.Repeat(strings.Repeat("x", 175)+"/", 2)
	for i := 1; i < len(files); i++ {
		files[i] = manifestFile(fmt.Sprintf("%sfile-%05d.txt", prefix, i), "")
	}
	// Over 8 MiB of real file records, without creating thousands of files.
	got, err := ExtractDeltaWithLimit(bytes.NewReader(hostileDelta(t, files, nil, nil)), t.TempDir(), 0)
	if err != nil || len(got) != len(files) {
		t.Fatalf("unlimited delta: %d entries, %v", len(got), err)
	}
	if diff, err := DiffFiles(files, got); err != nil || diff.Unchanged != len(files) {
		t.Fatalf("large local/remote comparison: %d unchanged, %v", diff.Unchanged, err)
	}
	if err := (Limits{MaxFiles: len(files) - 1}).CompleteDeltaWithBase("", t.TempDir(), got, nil); !errors.Is(err, ErrTooManyEntries) {
		t.Fatalf("delta completion accepted excess target entries: %v", err)
	}
}

func TestExtractArchiveEntryLimit(t *testing.T) {
	const limit = 3
	for _, directories := range []bool{false, true} {
		t.Run(fmt.Sprintf("directories-%t", directories), func(t *testing.T) {
			var archive bytes.Buffer
			gz := gzip.NewWriter(&archive)
			tw := tar.NewWriter(gz)
			if err := tw.WriteHeader(&tar.Header{Name: "index.html", Typeflag: tar.TypeReg}); err != nil {
				t.Fatal(err)
			}
			var last string
			for i := 1; i <= limit; i++ {
				last = fmt.Sprintf("entry-%05d", i)
				header := &tar.Header{Name: last, Typeflag: tar.TypeReg}
				if directories {
					header.Name += "/"
					header.Typeflag = tar.TypeDir
				}
				if err := tw.WriteHeader(header); err != nil {
					t.Fatal(err)
				}
			}
			if err := tw.Close(); err != nil {
				t.Fatal(err)
			}
			if err := gz.Close(); err != nil {
				t.Fatal(err)
			}
			dest := t.TempDir()
			_, err := (Limits{MaxFiles: limit}).ExtractArchive(&archive, dest, false)
			if !errors.Is(err, ErrTooManyEntries) {
				t.Fatalf("zero-byte entries bypassed quota: %v", err)
			}
			entries, err := os.ReadDir(dest)
			if err != nil || len(entries) != limit {
				t.Fatalf("wrong number extracted before rejection: %d, %v", len(entries), err)
			}
			if _, err := os.Stat(filepath.Join(dest, last)); !os.IsNotExist(err) {
				t.Fatalf("over-limit entry created: %v", err)
			}
		})
	}
}

func TestExtractRejectsOverlongTarNames(t *testing.T) {
	for _, format := range []tar.Format{tar.FormatPAX, tar.FormatGNU} {
		t.Run(format.String(), func(t *testing.T) {
			var archive bytes.Buffer
			gz := gzip.NewWriter(&archive)
			tw := tar.NewWriter(gz)
			name := strings.Repeat("x", maxPathBytes()+1)
			if err := tw.WriteHeader(&tar.Header{Name: name, Format: format, Typeflag: tar.TypeReg}); err != nil {
				t.Fatal(err)
			}
			if err := tw.Close(); err != nil {
				t.Fatal(err)
			}
			if err := gz.Close(); err != nil {
				t.Fatal(err)
			}
			if err := Extract(&archive, t.TempDir()); err == nil || err.Error() != "publish path too long" {
				t.Fatalf("unexpected long-name error: %v", err)
			}
		})
	}
}

func TestIncrementalManifestStopsDecodingAtLimit(t *testing.T) {
	first, err := json.Marshal(manifestFile("index.html", "hi"))
	if err != nil {
		t.Fatal(err)
	}
	// Neither check should reach the deliberately malformed second record.
	body := []byte("[" + string(first) + `,{"path":`)
	data := manifestLimitArchive(t, int64(len(body)), body)
	if _, err := (Limits{MaxFiles: 1}).ExtractArchive(bytes.NewReader(data), t.TempDir(), true); !errors.Is(err, ErrTooManyEntries) {
		t.Fatalf("manifest decoder did not stop at entry limit: %v", err)
	}
	if _, err := ExtractDeltaWithLimit(bytes.NewReader(data), t.TempDir(), 1); !errors.Is(err, ErrSiteTooLarge) {
		t.Fatalf("manifest decoder did not stop at byte limit: %v", err)
	}
}

func manifestLimitArchive(t *testing.T, size int64, metadata []byte) []byte {
	t.Helper()
	var archive bytes.Buffer
	gz := gzip.NewWriter(&archive)
	tw := tar.NewWriter(gz)
	if err := tw.WriteHeader(&tar.Header{Name: deltaManifestName, Mode: 0600, Size: size, Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(metadata); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil && metadata != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return archive.Bytes()
}
