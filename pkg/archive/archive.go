// Package archive provides bounded, root-confined extraction for .zip and .tar
// streams using only the Go standard library (D5). Callers retain compression
// codecs, permission policy, checksum verification, and transactional staging.
package archive

import (
	"archive/tar"
	"archive/zip"
	"crypto/sha256"
	"encoding/hex"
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
// directory handle, enforcing traversal checks, Windows reserved-name checks,
// symlink rejection, and entry/byte budgets.
func ExtractZip(archivePath, destDir string, opts Options) error {
	opts = opts.normalized()
	zr, err := zip.OpenReader(archivePath)
	if err != nil {
		return fmt.Errorf("open zip archive: %w", err)
	}
	defer zr.Close()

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

// ExtractTar extracts an uncompressed tar stream (callers wrap gzip/zstd/etc.
// codecs externally) into destDir confined by an os.Root directory handle.
func ExtractTar(r io.Reader, destDir string, opts Options) error {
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
	tr := tar.NewReader(budget)

	// Track regular files written by this extraction invocation (and their
	// os.FileInfo identity) so hardlinks and Windows symlink copy fallbacks
	// cannot reference pre-existing files outside this archive.
	extractedFiles := map[string]os.FileInfo{}
	symlinks := map[string]string{}

	var (
		entryCount   int
		fileCount    int
		totalWritten int64
	)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			if budget.exceeded {
				return errors.New("tar archive exceeds maximum decoded byte budget")
			}
			return fmt.Errorf("read tar entry: %w", err)
		}

		// Count every header returned by tar.Reader (including PAX/GNU headers
		// and directories) against MaxEntries.
		entryCount++
		if entryCount > opts.MaxEntries {
			return fmt.Errorf("tar archive exceeds maximum entry count (%d)", opts.MaxEntries)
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
			delete(symlinks, outRel)
			if st, serr := root.Lstat(filepath.FromSlash(outRel)); serr == nil && st.Mode().IsRegular() {
				extractedFiles[outRel] = st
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
			if err := verifyExtractedRegularFile(root, linkRel, extractedFiles); err != nil {
				return fmt.Errorf("illegal tar hardlink target %q for %s: %w", hdr.Linkname, hdr.Name, err)
			}
			if dir := path.Dir(cleanRel); dir != "." {
				if err := mkdirAllNoSymlink(root, dir, hdr.Name); err != nil {
					return err
				}
			}
			_ = root.Remove(filepath.FromSlash(cleanRel))
			delete(symlinks, cleanRel)
			delete(extractedFiles, cleanRel)
			if err := root.Link(filepath.FromSlash(linkRel), filepath.FromSlash(cleanRel)); err != nil {
				return fmt.Errorf("create hardlink %s -> %s: %w", hdr.Name, hdr.Linkname, err)
			}
			if st, serr := root.Lstat(filepath.FromSlash(cleanRel)); serr == nil && st.Mode().IsRegular() {
				extractedFiles[cleanRel] = st
			}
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
			normLink, resolvedRel, err := validateRelativeSymlink(root, cleanRel, hdr.Linkname)
			if err != nil {
				return fmt.Errorf("illegal tar symlink target %q for %s: %w", hdr.Linkname, hdr.Name, err)
			}
			_ = root.Remove(filepath.FromSlash(cleanRel))
			delete(symlinks, cleanRel)
			delete(extractedFiles, cleanRel)
			if err := root.Symlink(filepath.FromSlash(normLink), filepath.FromSlash(cleanRel)); err != nil {
				// Windows without Developer Mode or admin rights denies os.Symlink;
				// fall back to bounded root-confined copying only when the final
				// target resolves inside root to a regular file extracted by this archive.
				if runtime.GOOS == "windows" {
					remaining := opts.MaxTotalBytes - totalWritten
					n, sumHex, copyErr := copyExtractedRegularFromRoot(root, resolvedRel, cleanRel, extractedFiles, opts.MaxFileBytes, remaining, opts.OnFile != nil)
					if copyErr == nil {
						totalWritten += n
						if st, serr := root.Lstat(filepath.FromSlash(cleanRel)); serr == nil && st.Mode().IsRegular() {
							extractedFiles[cleanRel] = st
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
			symlinks[cleanRel] = normLink
			// Re-verify all previously created symlinks so a newly extracted
			// symlink cannot turn an earlier forward-referencing symlink into
			// an out-of-root escape.
			for prevRel, prevTarget := range symlinks {
				if _, _, rerr := validateRelativeSymlink(root, prevRel, prevTarget); rerr != nil {
					_ = root.Remove(filepath.FromSlash(cleanRel))
					delete(symlinks, cleanRel)
					return fmt.Errorf("illegal tar symlink chain via %s (%s -> %s): %w", hdr.Name, prevRel, prevTarget, rerr)
				}
			}
		default:
			return fmt.Errorf("unsupported tar entry type %q for %s", hdr.Typeflag, hdr.Name)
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
	return nil
}

// sanitizeRelPath validates an archive member name and returns its normalized
// slash-separated relative path (without leading/trailing slashes). Rejects
// absolute paths, drive/ADS colons, NUL bytes, traversal, trailing spaces/dots,
// and Windows reserved device names on all platforms.
func sanitizeRelPath(rawName, kind string) (cleanRel string, isRoot bool, err error) {
	if strings.ContainsRune(rawName, '\x00') {
		return "", false, fmt.Errorf("illegal %s path: %s", kind, rawName)
	}
	norm := strings.ReplaceAll(rawName, "\\", "/")
	if norm == "" || strings.HasPrefix(norm, "/") || filepath.IsAbs(rawName) || filepath.VolumeName(rawName) != "" || filepath.VolumeName(norm) != "" || strings.Contains(norm, ":") {
		return "", false, fmt.Errorf("illegal %s path: %s", kind, rawName)
	}
	clean := path.Clean(norm)
	if clean == "." {
		return ".", true, nil
	}
	if clean == ".." || strings.HasPrefix(clean, "../") || strings.Contains(clean, "/../") {
		return "", false, fmt.Errorf("illegal %s path: %s", kind, rawName)
	}
	for _, seg := range strings.Split(clean, "/") {
		if err := validatePathSegment(seg); err != nil {
			return "", false, fmt.Errorf("illegal %s path (%v): %s", kind, err, rawName)
		}
	}
	return clean, false, nil
}

func validatePathSegment(seg string) error {
	if seg == "" || seg == "." || seg == ".." {
		return errors.New("empty or dot segment")
	}
	if strings.HasSuffix(seg, " ") || strings.HasSuffix(seg, ".") {
		return errors.New("trailing space or dot")
	}
	base := seg
	if dot := strings.IndexByte(base, '.'); dot >= 0 {
		base = base[:dot]
	}
	// Windows ignores trailing spaces before an extension when matching device names.
	base = strings.TrimRight(base, " ")
	upper := strings.ToUpper(base)
	switch upper {
	case "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$",
		"COM0", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
		"COM¹", "COM²", "COM³",
		"LPT0", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
		"LPT¹", "LPT²", "LPT³":
		return fmt.Errorf("reserved device name %q", seg)
	}
	return nil
}

// mkdirAllNoSymlink creates each component of dirRel inside root, rejecting any
// pre-existing symlink or non-directory component before creating child dirs.
func mkdirAllNoSymlink(root *os.Root, dirRel, entryName string) error {
	if dirRel == "" || dirRel == "." {
		return nil
	}
	parts := strings.Split(dirRel, "/")
	cur := ""
	for _, part := range parts {
		if cur == "" {
			cur = part
		} else {
			cur += "/" + part
		}
		native := filepath.FromSlash(cur)
		info, err := root.Lstat(native)
		if err == nil {
			if info.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("illegal archive path (symlink parent): %s", entryName)
			}
			if !info.IsDir() {
				return fmt.Errorf("illegal archive path (non-directory parent): %s", entryName)
			}
			continue
		}
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err := root.Mkdir(native, 0o755); err != nil {
			if info2, err2 := root.Lstat(native); err2 == nil && info2.IsDir() && info2.Mode()&os.ModeSymlink == 0 {
				continue
			}
			return err
		}
	}
	return nil
}

func verifyExtractedRegularFile(root *os.Root, rel string, extracted map[string]os.FileInfo) error {
	recorded, ok := extracted[rel]
	if !ok {
		return errors.New("target was not extracted by this archive")
	}
	parts := strings.Split(rel, "/")
	cur := ""
	for _, part := range parts {
		if cur == "" {
			cur = part
		} else {
			cur += "/" + part
		}
		info, err := root.Lstat(filepath.FromSlash(cur))
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return errors.New("symlink component in target path")
		}
	}
	info, err := root.Lstat(filepath.FromSlash(rel))
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || !os.SameFile(recorded, info) {
		return errors.New("target is not the regular file extracted by this archive")
	}
	return nil
}

const maxSymlinkResolveDepth = 16

// validateRelativeSymlink verifies rawTarget in real filesystem segment order
// (without collapsing `..` before resolving preceding symlinks), enforcing root
// containment at every `..` step and across multi-hop symlink chains.
func validateRelativeSymlink(root *os.Root, linkRel, rawTarget string) (normLink, resolvedRel string, err error) {
	if strings.ContainsRune(rawTarget, '\x00') {
		return "", "", errors.New("NUL byte in symlink target")
	}
	norm := strings.ReplaceAll(rawTarget, "\\", "/")
	if norm == "" || strings.HasPrefix(norm, "/") || filepath.IsAbs(rawTarget) || filepath.VolumeName(rawTarget) != "" || filepath.VolumeName(norm) != "" || strings.Contains(norm, ":") {
		return "", "", errors.New("absolute or volume-qualified symlink target")
	}
	var startDir []string
	if parent := path.Dir(linkRel); parent != "." && parent != "" {
		startDir = strings.Split(parent, "/")
	}
	finalParts, err := resolveSymlinkSegments(root, startDir, strings.Split(norm, "/"), 0)
	if err != nil {
		return "", "", err
	}
	if len(finalParts) == 0 {
		return "", "", errors.New("symlink target resolves to extraction root")
	}
	return norm, strings.Join(finalParts, "/"), nil
}

func resolveSymlinkSegments(root *os.Root, base []string, segs []string, depth int) ([]string, error) {
	if depth > maxSymlinkResolveDepth {
		return nil, errors.New("symlink resolution loop")
	}
	cur := append([]string(nil), base...)
	for _, seg := range segs {
		switch seg {
		case "", ".":
			continue
		case "..":
			if len(cur) == 0 {
				return nil, errors.New("symlink target escapes root")
			}
			cur = cur[:len(cur)-1]
			continue
		}
		if err := validatePathSegment(seg); err != nil {
			return nil, err
		}
		cur = append(cur, seg)
		rel := strings.Join(cur, "/")
		info, err := root.Lstat(filepath.FromSlash(rel))
		if errors.Is(err, os.ErrNotExist) {
			// Segment does not exist on disk yet; keep cur and continue checking
			// subsequent segments (including any `..` steps) in order.
			continue
		}
		if err != nil {
			return nil, err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			linkDest, err := root.Readlink(filepath.FromSlash(rel))
			if err != nil {
				return nil, err
			}
			if strings.ContainsRune(linkDest, '\x00') {
				return nil, errors.New("NUL byte in symlink chain")
			}
			linkNorm := strings.ReplaceAll(linkDest, "\\", "/")
			if linkNorm == "" || strings.HasPrefix(linkNorm, "/") || filepath.IsAbs(linkDest) || filepath.VolumeName(linkDest) != "" || filepath.VolumeName(linkNorm) != "" || strings.Contains(linkNorm, ":") {
				return nil, errors.New("symlink chain escapes root")
			}
			parent := cur[:len(cur)-1]
			expanded, err := resolveSymlinkSegments(root, parent, strings.Split(linkNorm, "/"), depth+1)
			if err != nil {
				return nil, err
			}
			cur = expanded
		}
	}
	return cur, nil
}

func writeBoundedFile(root *os.Root, rel string, r io.Reader, mode os.FileMode, maxFileBytes, remainingTotal int64, computeHash bool) (int64, string, error) {
	if remainingTotal < 0 {
		return 0, "", errors.New("archive exceeds maximum total extracted size")
	}
	limit := maxFileBytes
	cappedByTotal := false
	if remainingTotal < limit {
		limit = remainingTotal
		cappedByTotal = true
	}
	native := filepath.FromSlash(rel)
	if info, err := root.Lstat(native); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || info.IsDir() {
			if err := root.Remove(native); err != nil {
				return 0, "", err
			}
		} else {
			_ = root.Remove(native)
		}
	}
	out, err := root.OpenFile(native, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return 0, "", err
	}
	var (
		dst io.Writer = out
		h             = sha256.New()
	)
	if computeHash {
		dst = io.MultiWriter(out, h)
	}
	n, copyErr := io.Copy(dst, io.LimitReader(r, limit+1))
	closeErr := out.Close()
	if copyErr != nil {
		_ = root.Remove(native)
		return 0, "", copyErr
	}
	if closeErr != nil {
		_ = root.Remove(native)
		return 0, "", closeErr
	}
	if n > limit {
		_ = root.Remove(native)
		if cappedByTotal {
			return 0, "", errors.New("archive exceeds maximum total extracted size")
		}
		return 0, "", fmt.Errorf("entry exceeds max file size (%d bytes)", maxFileBytes)
	}
	if computeHash {
		return n, hex.EncodeToString(h.Sum(nil)), nil
	}
	return n, "", nil
}

func copyExtractedRegularFromRoot(root *os.Root, srcRel, dstRel string, extracted map[string]os.FileInfo, maxFileBytes, remainingTotal int64, computeHash bool) (int64, string, error) {
	if err := verifyExtractedRegularFile(root, srcRel, extracted); err != nil {
		return 0, "", err
	}
	in, err := root.Open(filepath.FromSlash(srcRel))
	if err != nil {
		return 0, "", err
	}
	defer in.Close()
	info, err := in.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return 0, "", errors.New("not a regular file")
	}
	return writeBoundedFile(root, dstRel, in, (info.Mode()&0o777)|0o600, maxFileBytes, remainingTotal, computeHash)
}
