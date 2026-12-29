package publish

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/koltyakov/expose/internal/domain"
)

const deltaManifestName = ".expose-manifest.json"

// FileTotals counts public regular files and their uncompressed bytes without
// reading file contents. Published sites have already passed upload limits.
func FileTotals(dir string) (int, int64, error) {
	root, err := openArchiveRoot(dir)
	if err != nil {
		return 0, 0, err
	}
	defer func() { _ = root.Close() }()
	count := 0
	total, err := walkPublicFiles(root, nil, func(string, os.FileInfo) { count++ })
	if err != nil {
		return 0, 0, err
	}
	return count, total, nil
}

// FileSnapshot records public file metadata for lightweight watch-mode polling.
// Content checksums are computed only when a snapshot changes.
func FileSnapshot(dir string) (map[string]os.FileInfo, error) {
	root, err := openArchiveRoot(dir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	files := make(map[string]os.FileInfo)
	_, err = walkPublicFiles(root, nil, func(name string, info os.FileInfo) {
		files[name] = info
	})
	if err != nil {
		return nil, err
	}
	return files, nil
}

// Manifest hashes the same public regular files that Archive includes.
func Manifest(dir string) ([]domain.PublishedFile, error) {
	root, err := openArchiveRoot(dir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	names, _, err := scanArchiveFiles(root, nil)
	if err != nil {
		return nil, err
	}
	files := make([]domain.PublishedFile, 0, len(names))
	for _, name := range names {
		f, info, err := openRegularFile(root, name)
		if err != nil {
			return nil, err
		}
		h := sha256.New()
		n, err := io.Copy(h, f)
		_ = f.Close()
		if err != nil {
			return nil, err
		}
		if n != info.Size() {
			return nil, fmt.Errorf("file changed during publish: %s", name)
		}
		files = append(files, domain.PublishedFile{Path: name, Checksum: hex.EncodeToString(h.Sum(nil)), Size: n})
	}
	if err := validateManifest(files, Limits{}, true); err != nil {
		return nil, err
	}
	return files, nil
}

func openRegularFile(root *os.Root, name string) (*os.File, os.FileInfo, error) {
	before, err := root.Lstat(name)
	if err != nil {
		return nil, nil, err
	}
	if !before.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("publish only accepts regular files: %s", name)
	}
	f, err := root.Open(name)
	if err != nil {
		return nil, nil, err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	if !info.Mode().IsRegular() || !os.SameFile(before, info) {
		_ = f.Close()
		return nil, nil, fmt.Errorf("file changed during publish: %s", name)
	}
	return f, info, nil
}

func validateManifest(files []domain.PublishedFile, limits Limits, requireIndex bool) error {
	if limits.MaxBytes < 0 || limits.MaxFiles < 0 {
		return fmt.Errorf("publish limits must be non-negative")
	}
	if err := limits.checkCount(len(files)); err != nil {
		return err
	}
	v := manifestValidator{limits: limits, seen: make(map[string]bool, len(files))}
	for _, file := range files {
		if err := v.add(file); err != nil {
			return err
		}
	}
	return v.finish(requireIndex)
}

type manifestValidator struct {
	limits Limits
	seen   map[string]bool
	total  int64
}

func (v *manifestValidator) add(file domain.PublishedFile) error {
	if err := v.limits.checkSize(v.total, file.Size); err != nil {
		return err
	}
	if err := ValidatePath(file.Path); err != nil {
		return err
	}
	if v.seen[file.Path] {
		return fmt.Errorf("duplicate manifest path: %s", file.Path)
	}
	if len(file.Checksum) != 2*sha256.Size || strings.Trim(file.Checksum, "0123456789abcdef") != "" {
		return fmt.Errorf("invalid SHA-256 checksum: %s", file.Path)
	}
	v.seen[file.Path] = true
	v.total += file.Size
	return nil
}

func (v *manifestValidator) finish(requireIndex bool) error {
	// A file cannot also be a parent directory of another file.
	for name := range v.seen {
		for i := range name {
			if name[i] == '/' && v.seen[name[:i]] {
				return fmt.Errorf("conflicting manifest path: %s", name)
			}
		}
	}
	if requireIndex && !v.seen["index.html"] {
		return fmt.Errorf("publish requires a root index.html")
	}
	return nil
}

// ReadFileListing decodes a remote listing, which can be empty for a new site.
func ReadFileListing(src io.Reader) ([]domain.PublishedFile, error) {
	return decodeManifest(src, Limits{}, false)
}

func decodeManifest(src io.Reader, limits Limits, requireIndex bool) ([]domain.PublishedFile, error) {
	// json.Decoder buffers a whole value, including whitespace. Fold padding
	// before it reaches the decoder and allow one file record of lookahead:
	// a fully \u-escaped path, checksum, size and JSON syntax. Replenish only
	// bytes actually consumed, since the decoder may read into the next file.
	input := &io.LimitedReader{R: &manifestReader{src: src}, N: int64(6*maxPathBytes() + 1024)}
	decoder := json.NewDecoder(input)
	token, err := decoder.Token()
	if err != nil {
		return nil, err
	}
	if token != json.Delim('[') {
		return nil, fmt.Errorf("manifest must be a file array")
	}
	v := manifestValidator{limits: limits, seen: make(map[string]bool)}
	var files []domain.PublishedFile
	start := decoder.InputOffset()
	for decoder.More() {
		if err := limits.checkCount(len(files) + 1); err != nil {
			return nil, err
		}
		var file domain.PublishedFile
		if err := decoder.Decode(&file); err != nil {
			if input.N == 0 {
				return nil, fmt.Errorf("invalid or overlong manifest file record")
			}
			return nil, err
		}
		input.N += decoder.InputOffset() - start
		start = decoder.InputOffset()
		if err := v.add(file); err != nil {
			return nil, err
		}
		files = append(files, file)
	}
	if _, err := decoder.Token(); err != nil {
		return nil, err
	}
	// Reject trailing junk without decoding a second, potentially huge value.
	if _, err := decoder.Token(); err != io.EOF || input.N == 0 {
		if err != nil && err != io.EOF {
			return nil, err
		}
		return nil, fmt.Errorf("unexpected data after manifest")
	}
	if err := v.finish(requireIndex); err != nil {
		return nil, err
	}
	return files, nil
}

// manifestReader collapses runs of JSON whitespace outside strings to one
// byte. Keeping the separator avoids turning malformed "1 2" into "12".
type manifestReader struct {
	src                    io.Reader
	quoted, escaped, space bool
}

func (r *manifestReader) Read(p []byte) (int, error) {
	for {
		n, err := r.src.Read(p)
		used := 0
		for _, b := range p[:n] {
			if r.quoted {
				if r.escaped {
					r.escaped = false
				} else if b == '\\' {
					r.escaped = true
				} else if b == '"' {
					r.quoted = false
				}
			} else if b == ' ' || b == '\n' || b == '\r' || b == '\t' {
				if r.space {
					continue
				}
				r.space = true
			} else {
				r.quoted = b == '"'
				r.space = false
			}
			p[used] = b
			used++
		}
		if used > 0 || err != nil || n == 0 {
			return used, err
		}
	}
}

type FileDiff struct {
	Changed                                                []domain.PublishedFile
	Added, Updated, Deleted, Unchanged                     int
	AddedBytes, UpdatedBytes, DeletedBytes, UnchangedBytes int64
}

// DiffFiles compares content, not timestamps. Missing local paths are deletions.
func DiffFiles(local, remote []domain.PublishedFile) (FileDiff, error) {
	var diff FileDiff
	if err := validateManifest(local, Limits{}, true); err != nil {
		return diff, err
	}
	if err := validateManifest(remote, Limits{}, false); err != nil {
		return diff, err
	}
	previous := make(map[string]domain.PublishedFile, len(remote))
	for _, file := range remote {
		previous[file.Path] = file
	}
	for _, file := range local {
		old, exists := previous[file.Path]
		delete(previous, file.Path)
		if exists && old.Checksum == file.Checksum && old.Size == file.Size {
			diff.Unchanged++
			diff.UnchangedBytes += file.Size
			continue
		}
		diff.Changed = append(diff.Changed, file)
		if exists {
			diff.Updated++
			diff.UpdatedBytes += file.Size
		} else {
			diff.Added++
			diff.AddedBytes += file.Size
		}
	}
	diff.Deleted = len(previous)
	for _, file := range previous {
		diff.DeletedBytes += file.Size
	}
	return diff, nil
}
