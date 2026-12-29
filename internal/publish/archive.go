// Package publish implements the archive format and file policy for hosted sites.
package publish

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/koltyakov/expose/internal/domain"
)

var (
	ErrSiteTooLarge   = errors.New("site exceeds maximum extracted size")
	ErrTooManyEntries = errors.New("site exceeds maximum entry count")
)

// Limits apply to the complete publication, including reused files. Explicit
// directory records in a full archive count as entries. Zero disables a limit.
type Limits struct {
	MaxBytes int64
	MaxFiles int
}

func (l Limits) checkCount(count int) error {
	if l.MaxFiles > 0 && count > l.MaxFiles {
		return fmt.Errorf("%w (%d entries)", ErrTooManyEntries, l.MaxFiles)
	}
	return nil
}

func (l Limits) checkSize(total, size int64) error {
	if size < 0 {
		return fmt.Errorf("invalid file size")
	}
	if l.MaxBytes > 0 && size > l.MaxBytes-total {
		return fmt.Errorf("%w (%d bytes)", ErrSiteTooLarge, l.MaxBytes)
	}
	if size > math.MaxInt64-total {
		return fmt.Errorf("site byte total overflows int64")
	}
	return nil
}

// Reject impossible filesystem paths before retaining names from manifests
// or tar extensions. Windows extended paths can use 32K UTF-16 code units.
func maxPathBytes() int {
	if runtime.GOOS == "windows" {
		return 3 * 32768
	}
	return 4096
}

// ValidatePath rejects unsafe names and private file paths.
func ValidatePath(name string) error {
	if len(name) > maxPathBytes() {
		return fmt.Errorf("publish path too long")
	}
	if !fs.ValidPath(name) || name == "." || strings.ContainsAny(name, "\\:\x00") {
		return fmt.Errorf("unsafe publish path %q", name)
	}
	for _, part := range strings.Split(strings.ToLower(name), "/") {
		if strings.HasPrefix(part, ".") && part != ".well-known" {
			return fmt.Errorf("publishing hidden files is blocked: %s", name)
		}
		switch part {
		case "node_modules", "vendor", "id_rsa", "id_ed25519", "id_ecdsa", "credentials", "credentials.json", "secrets", "secrets.json", "secrets.yml", "secrets.yaml", "service-account.json", "serviceaccount.json", "desktop.ini":
			return fmt.Errorf("publishing dependency or secret paths is blocked: %s", name)
		}
		for _, suffix := range []string{".pem", ".key", ".p12", ".pfx", ".keystore", ".jks", ".db", ".sqlite", ".sqlite3", ".sql", ".bak", ".env"} {
			if strings.HasSuffix(part, suffix) {
				return fmt.Errorf("publishing secret or backup files is blocked: %s", name)
			}
		}
	}
	return nil
}

// Archive writes a gzip-compressed tar archive, omitting blocked paths.
func Archive(dir string, dst io.Writer) error {
	return ArchiveWithWarnings(dir, dst, nil)
}

// ArchiveWithWarnings reports each omitted path through warn, when non-nil.
// Blocked directories are reported once and their contents are skipped.
func ArchiveWithWarnings(dir string, dst io.Writer, warn func(string, error)) error {
	return archive(dir, dst, warn, nil, nil, nil, nil)
}

// ArchiveProgress describes the regular files included in an archive.
type ArchiveProgress struct {
	Files, TotalFiles int
	Bytes, TotalBytes int64
}

// ArchiveWithProgress omits blocked paths silently and reports file and byte progress.
func ArchiveWithProgress(dir string, dst io.Writer, report func(ArchiveProgress)) error {
	return archive(dir, dst, nil, report, nil, nil, nil)
}

// ArchiveDelta writes a target manifest and only new or changed file contents.
// Files absent from the target manifest are removed when the server commits it.
func ArchiveDelta(dir string, dst io.Writer, local, remote []domain.PublishedFile, report func(ArchiveProgress)) error {
	return ArchiveDeltaWithIgnoredEmptyFiles(dir, dst, local, remote, nil, report)
}

// ArchiveDeltaWithIgnoredEmptyFiles allows explicitly omitted editor placeholders.
// An ignored file that gains content before archiving requires a fresh comparison.
func ArchiveDeltaWithIgnoredEmptyFiles(dir string, dst io.Writer, local, remote []domain.PublishedFile, ignored []string, report func(ArchiveProgress)) error {
	diff, err := DiffFiles(local, remote)
	if err != nil {
		return err
	}
	changed := make(map[string]bool, len(diff.Changed))
	for _, file := range diff.Changed {
		changed[file.Path] = true
	}
	ignoredEmpty := make(map[string]bool, len(ignored))
	for _, name := range ignored {
		ignoredEmpty[name] = true
	}
	return archive(dir, dst, nil, report, local, changed, ignoredEmpty)
}

func openArchiveRoot(dir string) (*os.Root, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	if err := ValidatePath(filepath.Base(abs)); err != nil {
		return nil, err
	}
	return os.OpenRoot(dir)
}

func scanArchiveFiles(root *os.Root, warn func(string, error)) ([]string, int64, error) {
	var names []string
	total, err := walkPublicFiles(root, warn, func(name string, _ os.FileInfo) {
		names = append(names, name)
	})
	return names, total, err
}

func walkPublicFiles(root *os.Root, warn func(string, error), visit func(string, os.FileInfo)) (int64, error) {
	var total int64
	err := fs.WalkDir(root.FS(), ".", func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if name == "." {
			return nil
		}
		if err := ValidatePath(name); err != nil {
			if warn != nil {
				warn(name, err)
			}
			if entry.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if info.IsDir() {
			return nil
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("publish only accepts regular files: %s", name)
		}
		if err := (Limits{}).checkSize(total, info.Size()); err != nil {
			return err
		}
		total += info.Size()
		visit(name, info)
		return nil
	})
	if err != nil {
		return 0, err
	}
	index, err := root.Stat("index.html")
	if err != nil || !index.Mode().IsRegular() {
		return 0, fmt.Errorf("publish requires a root index.html")
	}
	return total, nil
}

func archive(dir string, dst io.Writer, warn func(string, error), report func(ArchiveProgress), manifest []domain.PublishedFile, changed, ignoredEmpty map[string]bool) error {
	root, err := openArchiveRoot(dir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	names, total, err := scanArchiveFiles(root, warn)
	if err != nil {
		return err
	}
	expected := make(map[string]domain.PublishedFile, len(manifest))
	if manifest != nil {
		for _, file := range manifest {
			expected[file.Path] = file
		}
		if len(ignoredEmpty) > 0 {
			included := names[:0]
			for _, name := range names {
				if ignoredEmpty[name] {
					info, err := root.Lstat(name)
					if err != nil {
						return err
					}
					if !info.Mode().IsRegular() || info.Size() != 0 {
						return fmt.Errorf("file changed during publish: %s", name)
					}
					continue
				}
				included = append(included, name)
			}
			names = included
		}
		if len(names) != len(manifest) {
			return fmt.Errorf("folder changed during publish; retry")
		}
		selected := make([]string, 0, len(changed))
		total = 0
		for _, name := range names {
			file, exists := expected[name]
			if !exists {
				return fmt.Errorf("folder changed during publish; retry")
			}
			if changed[name] {
				selected = append(selected, name)
				total += file.Size
			}
		}
		names = selected
	}
	progress := ArchiveProgress{TotalFiles: len(names), TotalBytes: total}
	if report != nil {
		report(progress)
	}
	zw := gzip.NewWriter(dst)
	tw := tar.NewWriter(zw)
	if manifest != nil {
		metadata, err := json.Marshal(manifest)
		if err != nil {
			return err
		}
		if err := tw.WriteHeader(&tar.Header{Name: deltaManifestName, Mode: 0600, Size: int64(len(metadata)), Typeflag: tar.TypeReg}); err != nil {
			return err
		}
		if _, err := tw.Write(metadata); err != nil {
			return err
		}
	}
	var contents io.Writer = tw
	if report != nil {
		contents = &archiveProgressWriter{w: tw, progress: &progress, report: report}
	}
	for _, name := range names {
		f, info, err := openRegularFile(root, name)
		if err != nil {
			return err
		}
		if manifest != nil && info.Size() != expected[name].Size {
			_ = f.Close()
			return fmt.Errorf("file changed during publish: %s", name)
		}
		err = tw.WriteHeader(&tar.Header{Name: name, Mode: 0600, Size: info.Size(), ModTime: info.ModTime(), Typeflag: tar.TypeReg})
		h := sha256.New()
		if err == nil {
			writer := contents
			if manifest != nil {
				writer = io.MultiWriter(contents, h)
			}
			_, err = io.CopyN(writer, f, info.Size())
		}
		_ = f.Close()
		if err != nil {
			return err
		}
		if manifest != nil && hex.EncodeToString(h.Sum(nil)) != expected[name].Checksum {
			return fmt.Errorf("file changed during publish: %s", name)
		}
		progress.Files++
		if report != nil {
			report(progress)
		}
	}
	if err := tw.Close(); err != nil {
		return err
	}
	return zw.Close()
}

type archiveProgressWriter struct {
	w        io.Writer
	progress *ArchiveProgress
	report   func(ArchiveProgress)
}

func (w *archiveProgressWriter) Write(p []byte) (int, error) {
	n, err := w.w.Write(p)
	w.progress.Bytes += int64(n)
	w.report(*w.progress)
	return n, err
}

// Extract accepts only regular-file archives. dir must be a new private directory.
func Extract(src io.Reader, dir string) error {
	return ExtractWithLimit(src, dir, 0)
}

// ExtractWithLimit enforces a total extracted byte limit when nonzero.
func ExtractWithLimit(src io.Reader, dir string, maxBytes int64) error {
	_, err := ExtractWithManifest(src, dir, maxBytes)
	return err
}

// ExtractWithManifest is ExtractWithLimit that also returns the manifest of
// the extracted files, hashed while they were written, in Manifest's order.
func ExtractWithManifest(src io.Reader, dir string, maxBytes int64) ([]domain.PublishedFile, error) {
	return Limits{MaxBytes: maxBytes}.ExtractArchive(src, dir, false)
}

// ExtractDeltaWithLimit validates the target manifest and extracts changed files
// into a new private directory. CompleteDelta must run before publishing it.
func ExtractDeltaWithLimit(src io.Reader, dir string, maxBytes int64) ([]domain.PublishedFile, error) {
	return Limits{MaxBytes: maxBytes}.ExtractArchive(src, dir, true)
}

// ExtractArchive checks limits before writing each file. For a delta, it
// checks the complete target manifest before accepting any changed contents.
func (l Limits) ExtractArchive(src io.Reader, dir string, delta bool) ([]domain.PublishedFile, error) {
	if l.MaxBytes < 0 || l.MaxFiles < 0 {
		return nil, fmt.Errorf("publish limits must be non-negative")
	}
	zr, err := gzip.NewReader(src)
	if err != nil {
		return nil, fmt.Errorf("invalid gzip archive: %w", err)
	}
	defer func() { _ = zr.Close() }()
	tr := tar.NewReader(zr)
	var manifest []domain.PublishedFile
	var expected map[string]domain.PublishedFile
	if delta {
		header, err := tr.Next()
		if err != nil {
			return nil, fmt.Errorf("missing incremental manifest: %w", err)
		}
		if header.Name != deltaManifestName || header.Typeflag != tar.TypeReg || header.Size < 0 {
			return nil, fmt.Errorf("invalid incremental manifest header")
		}
		manifest, err = decodeManifest(tr, l, true)
		if err != nil {
			return nil, fmt.Errorf("invalid incremental manifest: %w", err)
		}
		expected = make(map[string]domain.PublishedFile, len(manifest))
		for _, file := range manifest {
			expected[file.Path] = file
		}
	}
	extracted, err := extractTar(tr, dir, l, expected)
	if err != nil {
		return nil, err
	}
	// Consume the gzip trailer to verify its checksum, bounding trailing padding.
	n, err := io.Copy(io.Discard, io.LimitReader(zr, 1<<20))
	if err != nil {
		return nil, err
	}
	if n == 1<<20 {
		return nil, fmt.Errorf("excessive archive padding")
	}
	if !delta {
		info, err := os.Stat(filepath.Join(dir, "index.html"))
		if err != nil || !info.Mode().IsRegular() {
			return nil, fmt.Errorf("publish requires a root index.html")
		}
		manifest = extracted
	}
	SortFiles(manifest)
	return manifest, nil
}

// SortFiles orders files as Manifest lists them: a depth-first walk with
// entries sorted by name, so "a/b" precedes "a-c".
func SortFiles(files []domain.PublishedFile) {
	slices.SortFunc(files, func(a, b domain.PublishedFile) int {
		return comparePaths(a.Path, b.Path)
	})
}

func comparePaths(a, b string) int {
	for {
		aHead, aRest, aMore := strings.Cut(a, "/")
		bHead, bRest, bMore := strings.Cut(b, "/")
		if c := strings.Compare(aHead, bHead); c != 0 {
			return c
		}
		switch {
		case !aMore && !bMore:
			return 0
		case !aMore:
			return -1
		case !bMore:
			return 1
		}
		a, b = aRest, bRest
	}
}

// extractTar writes the archive's files into dir and returns them with the
// checksums computed while writing.
func extractTar(tr *tar.Reader, dir string, limits Limits, expected map[string]domain.PublishedFile) ([]domain.PublishedFile, error) {
	var total int64
	seen := make(map[string]bool)
	var files []domain.PublishedFile
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		if err := limits.checkCount(len(seen) + 1); err != nil {
			return nil, err
		}
		name := h.Name
		if h.Typeflag == tar.TypeDir {
			name = strings.TrimSuffix(name, "/")
		}
		if err := ValidatePath(name); err != nil {
			return nil, err
		}
		// archive/tar bounds individual PAX and GNU extension records. Do
		// not retain a whole PAX record through a short path substring.
		if h.PAXRecords != nil {
			name = strings.Clone(name)
		}
		if seen[name] {
			return nil, fmt.Errorf("duplicate archive path: %s", name)
		}
		seen[name] = true
		if err := limits.checkSize(total, h.Size); err != nil {
			return nil, err
		}
		total += h.Size
		if h.Typeflag != tar.TypeReg && h.Typeflag != tar.TypeDir {
			return nil, fmt.Errorf("archive links and special files are forbidden: %s", name)
		}
		if expected != nil {
			file, exists := expected[name]
			if !exists || h.Typeflag != tar.TypeReg || h.Size != file.Size {
				return nil, fmt.Errorf("archive entry does not match manifest: %s", name)
			}
		}
		if h.Typeflag == tar.TypeDir {
			if err := os.MkdirAll(filepath.Join(dir, filepath.FromSlash(name)), 0700); err != nil {
				return nil, err
			}
			continue
		}
		if err := os.MkdirAll(filepath.Join(dir, filepath.FromSlash(path.Dir(name))), 0700); err != nil {
			return nil, err
		}
		f, err := os.OpenFile(filepath.Join(dir, filepath.FromSlash(name)), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return nil, err
		}
		// Hash while writing: the caller gets the manifest without a second
		// read of every file.
		hash := sha256.New()
		_, copyErr := io.CopyN(io.MultiWriter(f, hash), tr, h.Size)
		closeErr := f.Close()
		if copyErr != nil {
			return nil, copyErr
		}
		if closeErr != nil {
			return nil, closeErr
		}
		checksum := hex.EncodeToString(hash.Sum(nil))
		if expected != nil && checksum != expected[name].Checksum {
			return nil, fmt.Errorf("checksum mismatch: %s", name)
		}
		files = append(files, domain.PublishedFile{Path: name, Checksum: checksum, Size: h.Size})
	}
	return files, nil
}
