// Package archive provides bounded, root-confined extraction for .zip and .tar
// streams using only the Go standard library (D5). Callers retain compression
// codecs, permission policy, checksum verification, and transactional staging.
package archive

import (
	"archive/tar"
	"archive/zip"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
)

const (
	// DefaultMaxEntries caps total scanned archive entries (including
	// directories, metadata headers, skipped entries, and links) when
	// Options.MaxEntries <= 0.
	DefaultMaxEntries = 10000
	// DefaultMaxFiles caps extracted regular/link entries when Options.MaxFiles <= 0.
	DefaultMaxFiles = 10000
	// DefaultMaxFileBytes caps a single extracted file when Options.MaxFileBytes <= 0.
	DefaultMaxFileBytes int64 = 2 << 30
	// DefaultMaxTotalBytes caps cumulative extracted bytes when Options.MaxTotalBytes <= 0.
	DefaultMaxTotalBytes int64 = 8 << 30
	// DefaultMaxDecodedBytes caps total decoded stream bytes read from a tar
	// stream (including headers, skipped entries, and trailing padding) when
	// Options.MaxDecodedBytes <= 0.
	DefaultMaxDecodedBytes int64 = 8 << 30
)

// Options configures resource budgets and safe extraction behavior.
// Zero-value fields use safe defaults (symlinks and hardlinks disabled,
// default entry, decoded-byte, file-size, and total-byte budgets enforced).
type Options struct {
	MaxEntries       int
	MaxFiles         int
	MaxFileBytes     int64
	MaxTotalBytes    int64
	MaxDecodedBytes  int64
	AllowSymlinks    bool
	AllowHardlinks   bool
	PreserveExecBits bool
	// FileMode overrides the mode of created regular files when non-zero.
	FileMode os.FileMode
	// Filter optionally selects and remaps regular file entries after path
	// safety and symlink checks pass. Returning keep=false skips the entry.
	Filter func(cleanName string, info os.FileInfo) (destRel string, keep bool, err error)
	// OnFile, when non-nil, computes the streaming SHA-256 of each extracted
	// regular file (including Windows symlink copy fallbacks) and invokes the
	// callback after the file is closed.
	OnFile func(relPath, absPath string, size int64, sha256Hex string) error
}

func (o Options) normalized() Options {
	if o.MaxEntries <= 0 {
		if o.MaxFiles > 0 && o.Filter == nil {
			o.MaxEntries = o.MaxFiles
		} else {
			o.MaxEntries = DefaultMaxEntries
		}
	}
	if o.MaxFiles <= 0 {
		o.MaxFiles = DefaultMaxFiles
	}
	if o.MaxFileBytes <= 0 {
		o.MaxFileBytes = DefaultMaxFileBytes
	}
	if o.MaxTotalBytes <= 0 {
		o.MaxTotalBytes = DefaultMaxTotalBytes
	}
	if o.MaxDecodedBytes <= 0 {
		o.MaxDecodedBytes = max(DefaultMaxDecodedBytes, o.MaxTotalBytes)
	}
	return o
}

// ExtractZip extracts a .zip archive into destDir confined by an os.Root
// directory handle, enforcing central-directory pre-checks, traversal checks,
// Windows reserved-name checks, symlink rejection, and entry/byte budgets.
func ExtractZip(archivePath, destDir string, opts Options) error {
	opts = opts.normalized()
	af, err := os.Open(archivePath)
	if err != nil {
		return fmt.Errorf("open zip archive: %w", err)
	}
	defer af.Close()
	astat, err := af.Stat()
	if err != nil {
		return fmt.Errorf("stat zip archive: %w", err)
	}
	if err := checkZipCentralDirBudget(af, astat.Size(), opts.MaxEntries); err != nil {
		return err
	}
	zr, err := zip.NewReader(af, astat.Size())
	if err != nil {
		return fmt.Errorf("open zip archive: %w", err)
	}

	if len(zr.File) > opts.MaxEntries {
		return fmt.Errorf("zip archive exceeds maximum entry count (%d)", opts.MaxEntries)
	}
	if err := os.MkdirAll(destDir, 0o755); err != nil {
		return err
	}
	root, err := os.OpenRoot(destDir)
	if err != nil {
		return fmt.Errorf("open extraction root: %w", err)
	}
	defer root.Close()
	cleanDest := filepath.Clean(destDir)

	var (
		fileCount    int
		totalWritten int64
	)
	for _, f := range zr.File {
		if f.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("symlink entry is not allowed in zip: %s", f.Name)
		}
		cleanRel, isRoot, err := sanitizeRelPath(f.Name, "zip")
		if err != nil {
			return err
		}
		info := f.FileInfo()
		if info.IsDir() {
			if isRoot || opts.Filter != nil {
				continue
			}
			if err := mkdirAllNoSymlink(root, cleanRel, f.Name); err != nil {
				return err
			}
			continue
		}
		if isRoot {
			return fmt.Errorf("illegal zip file path: %s", f.Name)
		}
		outRel := cleanRel
		if opts.Filter != nil {
			mapped, keep, ferr := opts.Filter(cleanRel, info)
			if ferr != nil {
				return ferr
			}
			if !keep {
				continue
			}
			if mapped != "" {
				var mappedRoot bool
				outRel, mappedRoot, err = sanitizeRelPath(mapped, "zip")
				if err != nil || mappedRoot {
					return fmt.Errorf("illegal mapped zip path: %s", mapped)
				}
			}
		}

		fileCount++
		if fileCount > opts.MaxFiles {
			return fmt.Errorf("zip archive exceeds maximum file count (%d)", opts.MaxFiles)
		}
		if dir := path.Dir(outRel); dir != "." {
			if err := mkdirAllNoSymlink(root, dir, f.Name); err != nil {
				return err
			}
		}

		rc, err := f.Open()
		if err != nil {
			return err
		}
		mode := opts.FileMode
		if mode == 0 {
			mode = 0o644
		}
		remaining := opts.MaxTotalBytes - totalWritten
		n, sumHex, werr := writeBoundedFile(root, outRel, rc, mode, opts.MaxFileBytes, remaining, opts.OnFile != nil)
		_ = rc.Close()
		if werr != nil {
			return fmt.Errorf("extract %s: %w", f.Name, werr)
		}
		totalWritten += n
		if opts.PreserveExecBits {
			if fm := f.Mode(); fm&0o111 != 0 {
				safeMode := (fm.Perm() & 0o755) | 0o600
				if err := root.Chmod(filepath.FromSlash(outRel), safeMode); err != nil {
					return fmt.Errorf("restore permissions for %s: %w", f.Name, err)
				}
			}
		}
		if opts.OnFile != nil {
			absPath := filepath.Join(cleanDest, filepath.FromSlash(outRel))
			if err := opts.OnFile(outRel, absPath, n, sumHex); err != nil {
				return err
			}
		}
	}
	return nil
}

type decodeBudgetReader struct {
	r         io.Reader
	remaining int64
	exceeded  bool
}

func (d *decodeBudgetReader) Read(p []byte) (int, error) {
	if d.remaining <= 0 {
		var probe [1]byte
		n, err := d.r.Read(probe[:])
		if n > 0 {
			d.exceeded = true
			return 0, errors.New("tar stream exceeds maximum decoded byte budget")
		}
		if err == nil {
			return 0, io.EOF
		}
		return 0, err
	}
	if int64(len(p)) > d.remaining {
		p = p[:d.remaining]
	}
	n, err := d.r.Read(p)
	d.remaining -= int64(n)
	return n, err
}

type trackedSymlink struct {
	rel       string
	rawTarget string
	info      os.FileInfo
}

func cleanupTrackedSymlinks(root *os.Root, symlinks []*trackedSymlink) []error {
	var cleanupErrs []error
	for _, ts := range symlinks {
		native := filepath.FromSlash(ts.rel)
		st, err := root.Lstat(native)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			cleanupErrs = append(cleanupErrs, fmt.Errorf("cleanup stat symlink %s: %w", ts.rel, err))
			continue
		}
		// Never delete a path if its filesystem identity no longer matches
		// the symlink created by this extraction (e.g. case-insensitive overwrite).
		if ts.info != nil && !os.SameFile(ts.info, st) {
			continue
		}
		if rmErr := root.Remove(native); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
			cleanupErrs = append(cleanupErrs, fmt.Errorf("cleanup remove symlink %s: %w", ts.rel, rmErr))
		}
	}
	return cleanupErrs
}

func unregisterTrackedSymlink(symlinks []*trackedSymlink, rel string, removedInfo os.FileInfo) []*trackedSymlink {
	kept := symlinks[:0]
	for _, ts := range symlinks {
		if ts.rel == rel || (removedInfo != nil && ts.info != nil && os.SameFile(ts.info, removedInfo)) {
			continue
		}
		kept = append(kept, ts)
	}
	return kept
}

type trackedFileIndex struct {
	byPath  map[string]os.FileInfo
	byLower map[string][]string
}

func newTrackedFileIndex() *trackedFileIndex {
	return &trackedFileIndex{
		byPath:  map[string]os.FileInfo{},
		byLower: map[string][]string{},
	}
}

func (idx *trackedFileIndex) record(rel string, info os.FileInfo) {
	if _, existed := idx.byPath[rel]; !existed {
		low := strings.ToLower(rel)
		idx.byLower[low] = append(idx.byLower[low], rel)
	}
	idx.byPath[rel] = info
}

// unregister removes rel in O(1) and, only when removedInfo is non-nil, checks
// same-case-fold siblings to remove aliases that actually vanished on a
// case-insensitive volume without ever unregistering distinct case-sensitive
// files or sibling hardlinks.
func (idx *trackedFileIndex) unregister(root *os.Root, rel string, removedInfo os.FileInfo) {
	low := strings.ToLower(rel)
	delete(idx.byPath, rel)
	bucket := idx.byLower[low]
	if len(bucket) == 0 {
		return
	}
	kept := bucket[:0]
	for _, k := range bucket {
		if k == rel {
			continue
		}
		if removedInfo != nil {
			if prevInfo, ok := idx.byPath[k]; ok && os.SameFile(prevInfo, removedInfo) {
				if _, err := root.Lstat(filepath.FromSlash(k)); errors.Is(err, os.ErrNotExist) {
					delete(idx.byPath, k)
					continue
				}
			}
		}
		kept = append(kept, k)
	}
	if len(kept) == 0 {
		delete(idx.byLower, low)
	} else {
		idx.byLower[low] = kept
	}
}

// ExtractTar extracts an uncompressed tar stream (callers wrap gzip/zstd/etc.
// codecs externally) into destDir confined by an os.Root directory handle.
func ExtractTar(r io.Reader, destDir string, opts Options) (retErr error) {
	if r == nil {
		return errors.New("tar reader is nil")
	}
	opts = opts.normalized()
	if err := os.MkdirAll(destDir, 0o755); err != nil {
		return err
	}
	root, err := os.OpenRoot(destDir)
	if err != nil {
		return fmt.Errorf("open extraction root: %w", err)
	}
	defer root.Close()
	cleanDest := filepath.Clean(destDir)

	budget := &decodeBudgetReader{r: r, remaining: opts.MaxDecodedBytes}
	hdrCounter := newTarPhysicalHeaderCounter(budget, opts.MaxEntries)
	tr := tar.NewReader(hdrCounter)

	// Track regular files written by this extraction invocation (and their
	// os.FileInfo identity) so hardlinks and Windows symlink copy fallbacks
	// cannot reference pre-existing files outside this archive.
	extractedFiles := newTrackedFileIndex()
	var symlinks []*trackedSymlink
	symlinksVerified := false

	defer func() {
		if symlinksVerified {
			return
		}
		if cleanupErrs := cleanupTrackedSymlinks(root, symlinks); len(cleanupErrs) > 0 {
			retErr = errors.Join(append([]error{retErr}, cleanupErrs...)...)
		}
	}()

	var (
		fileCount         int
		totalWritten      int64
		totalSymlinkSteps int
	)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			if hdrCounter.exceeded {
				return fmt.Errorf("tar archive exceeds maximum entry count (%d)", opts.MaxEntries)
			}
			if budget.exceeded {
				return errors.New("tar archive exceeds maximum decoded byte budget")
			}
			return fmt.Errorf("read tar entry: %w", err)
		}

		switch hdr.Typeflag {
		case tar.TypeXHeader, tar.TypeXGlobalHeader, tar.TypeGNULongName, tar.TypeGNULongLink:
			continue
		}

		cleanRel, isRoot, err := sanitizeRelPath(hdr.Name, "tar")
		if err != nil {
			return err
		}

		switch hdr.Typeflag {
		case tar.TypeDir:
			if isRoot || opts.Filter != nil {
				continue
			}
			if err := mkdirAllNoSymlink(root, cleanRel, hdr.Name); err != nil {
				return err
			}
		case tar.TypeReg, tar.TypeRegA:
			if isRoot {
				return fmt.Errorf("illegal tar file path: %s", hdr.Name)
			}
			outRel := cleanRel
			if opts.Filter != nil {
				mapped, keep, ferr := opts.Filter(cleanRel, hdr.FileInfo())
				if ferr != nil {
					return ferr
				}
				if !keep {
					continue
				}
				if mapped != "" {
					var mappedRoot bool
					outRel, mappedRoot, err = sanitizeRelPath(mapped, "tar")
					if err != nil || mappedRoot {
						return fmt.Errorf("illegal mapped tar path: %s", mapped)
					}
				}
			}
			fileCount++
			if fileCount > opts.MaxFiles {
				return fmt.Errorf("tar archive exceeds maximum file count (%d)", opts.MaxFiles)
			}
			if dir := path.Dir(outRel); dir != "." {
				if err := mkdirAllNoSymlink(root, dir, hdr.Name); err != nil {
					return err
				}
			}
			removedInfo, err := removeExistingTarget(root, outRel)
			if err != nil {
				return fmt.Errorf("replace %s: %w", hdr.Name, err)
			}
			symlinks = unregisterTrackedSymlink(symlinks, outRel, removedInfo)
			extractedFiles.unregister(root, outRel, removedInfo)

			mode := opts.FileMode
			if mode == 0 {
				mode = (os.FileMode(hdr.Mode) & 0o777) | 0o600
			}
			remaining := opts.MaxTotalBytes - totalWritten
			n, sumHex, werr := writeBoundedFile(root, outRel, tr, mode, opts.MaxFileBytes, remaining, opts.OnFile != nil)
			if werr != nil {
				return fmt.Errorf("extract %s: %w", hdr.Name, werr)
			}
			totalWritten += n
			if st, serr := root.Lstat(filepath.FromSlash(outRel)); serr == nil && st.Mode().IsRegular() {
				extractedFiles.record(outRel, st)
			}
			if opts.OnFile != nil {
				absPath := filepath.Join(cleanDest, filepath.FromSlash(outRel))
				if err := opts.OnFile(outRel, absPath, n, sumHex); err != nil {
					return err
				}
			}
		case tar.TypeLink:
			if !opts.AllowHardlinks {
				return fmt.Errorf("hardlink entry is not allowed in tar: %s", hdr.Name)
			}
			if isRoot {
				return fmt.Errorf("illegal tar hardlink path: %s", hdr.Name)
			}
			fileCount++
			if fileCount > opts.MaxFiles {
				return fmt.Errorf("tar archive exceeds maximum file count (%d)", opts.MaxFiles)
			}
			linkRel, linkIsRoot, err := sanitizeRelPath(hdr.Linkname, "tar")
			if err != nil || linkIsRoot {
				return fmt.Errorf("illegal tar hardlink target %q for %s", hdr.Linkname, hdr.Name)
			}
			recorded, err := verifyExtractedRegularFile(root, linkRel, extractedFiles.byPath)
			if err != nil {
				return fmt.Errorf("illegal tar hardlink target %q for %s: %w", hdr.Linkname, hdr.Name, err)
			}
			if dir := path.Dir(cleanRel); dir != "." {
				if err := mkdirAllNoSymlink(root, dir, hdr.Name); err != nil {
					return err
				}
			}
			removedInfo, err := removeExistingTarget(root, cleanRel)
			if err != nil {
				return fmt.Errorf("replace hardlink %s: %w", hdr.Name, err)
			}
			symlinks = unregisterTrackedSymlink(symlinks, cleanRel, removedInfo)
			extractedFiles.unregister(root, cleanRel, removedInfo)
			if err := root.Link(filepath.FromSlash(linkRel), filepath.FromSlash(cleanRel)); err != nil {
				return fmt.Errorf("create hardlink %s -> %s: %w", hdr.Name, hdr.Linkname, err)
			}
			st, serr := root.Lstat(filepath.FromSlash(cleanRel))
			if serr != nil || !st.Mode().IsRegular() || !os.SameFile(recorded, st) {
				_ = root.Remove(filepath.FromSlash(cleanRel))
				return fmt.Errorf("illegal tar hardlink target %q for %s: target changed during extraction", hdr.Linkname, hdr.Name)
			}
			extractedFiles.record(cleanRel, st)
		case tar.TypeSymlink:
			if !opts.AllowSymlinks {
				return fmt.Errorf("symlink entry is not allowed in tar: %s", hdr.Name)
			}
			if isRoot {
				return fmt.Errorf("illegal tar symlink path: %s", hdr.Name)
			}
			fileCount++
			if fileCount > opts.MaxFiles {
				return fmt.Errorf("tar archive exceeds maximum file count (%d)", opts.MaxFiles)
			}
			if dir := path.Dir(cleanRel); dir != "." {
				if err := mkdirAllNoSymlink(root, dir, hdr.Name); err != nil {
					return err
				}
			}
			normLink, resolvedRel, err := validateRelativeSymlink(root, cleanRel, hdr.Linkname, &totalSymlinkSteps)
			if err != nil {
				return fmt.Errorf("illegal tar symlink target %q for %s: %w", hdr.Linkname, hdr.Name, err)
			}
			removedInfo, err := removeExistingTarget(root, cleanRel)
			if err != nil {
				return fmt.Errorf("replace symlink %s: %w", hdr.Name, err)
			}
			symlinks = unregisterTrackedSymlink(symlinks, cleanRel, removedInfo)
			extractedFiles.unregister(root, cleanRel, removedInfo)
			if err := root.Symlink(filepath.FromSlash(normLink), filepath.FromSlash(cleanRel)); err != nil {
				// Windows without Developer Mode or admin rights denies os.Symlink;
				// fall back to bounded root-confined copying only when the final
				// target resolves inside root to a regular file extracted by this archive.
				if runtime.GOOS == "windows" {
					remaining := opts.MaxTotalBytes - totalWritten
					n, sumHex, copyErr := copyExtractedRegularFromRoot(root, resolvedRel, cleanRel, extractedFiles.byPath, opts.MaxFileBytes, remaining, opts.OnFile != nil)
					if copyErr == nil {
						totalWritten += n
						if st, serr := root.Lstat(filepath.FromSlash(cleanRel)); serr == nil && st.Mode().IsRegular() {
							extractedFiles.record(cleanRel, st)
						}
						if opts.OnFile != nil {
							absPath := filepath.Join(cleanDest, filepath.FromSlash(cleanRel))
							if err := opts.OnFile(cleanRel, absPath, n, sumHex); err != nil {
								return err
							}
						}
						continue
					}
				}
				return fmt.Errorf("create symlink %s -> %s: %w", hdr.Name, hdr.Linkname, err)
			}
			linkInfo, lerr := root.Lstat(filepath.FromSlash(cleanRel))
			if lerr != nil {
				return fmt.Errorf("stat created symlink %s: %w", hdr.Name, lerr)
			}
			if linkInfo.Mode()&os.ModeSymlink == 0 {
				return fmt.Errorf("created symlink %s was replaced before verification", hdr.Name)
			}
			symlinks = append(symlinks, &trackedSymlink{rel: cleanRel, rawTarget: normLink, info: linkInfo})
		default:
			return fmt.Errorf("unsupported tar entry type %q for %s", hdr.Typeflag, hdr.Name)
		}
	}

	// Single linear post-extraction pass over all surviving symlinks catches
	// self-loops and forward-referencing chains without O(N^2) re-checking.
	// Any failure before symlinksVerified = true triggers the deferred cleanup
	// removing all unverified symlinks created by this call.
	for _, ts := range symlinks {
		if _, _, rerr := validateRelativeSymlink(root, ts.rel, ts.rawTarget, &totalSymlinkSteps); rerr != nil {
			return fmt.Errorf("illegal tar symlink chain (%s -> %s): %w", ts.rel, ts.rawTarget, rerr)
		}
	}

	// Drain any trailing bytes after tar EOF markers through the same decoded
	// byte budget so compressed streams cannot hide unbounded payloads past EOF.
	if _, err := io.Copy(io.Discard, budget); err != nil {
		if budget.exceeded {
			return errors.New("tar archive exceeds maximum decoded byte budget")
		}
		return fmt.Errorf("read trailing tar stream: %w", err)
	}
	symlinksVerified = true
	return nil
}
