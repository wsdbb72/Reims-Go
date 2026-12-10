// Package archive provides bounded, traversal-safe extraction for .zip and
// .tar.zst archives without coupling to application permissions, checksum
// policies, or transactional staging.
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

	"github.com/klauspost/compress/zstd"
)

const (
	// DefaultMaxFiles caps extracted entries when Options.MaxFiles <= 0.
	DefaultMaxFiles = 10000
	// DefaultMaxFileBytes caps a single extracted file when Options.MaxFileBytes <= 0.
	DefaultMaxFileBytes int64 = 2 << 30
	// DefaultMaxTotalBytes caps cumulative extracted bytes when Options.MaxTotalBytes <= 0.
	DefaultMaxTotalBytes int64 = 8 << 30
)

// Options configures resource budgets and safe extraction behavior.
// Zero-value fields use safe defaults (symlinks and hardlinks disabled,
// default file/size limits enforced).
type Options struct {
	MaxFiles         int
	MaxFileBytes     int64
	MaxTotalBytes    int64
	AllowSymlinks    bool
	AllowHardlinks   bool
	PreserveExecBits bool
	// FileMode overrides the mode of created regular files when non-zero.
	FileMode os.FileMode
	// Filter optionally selects and remaps regular file entries after path
	// safety and symlink checks pass. Returning keep=false skips the entry.
	Filter func(cleanName string, info os.FileInfo) (destRel string, keep bool, err error)
	// OnFile, when non-nil, computes the streaming SHA-256 of each extracted
	// regular file and invokes the callback after the file is closed.
	OnFile func(relPath, absPath string, size int64, sha256Hex string) error
}

func (o Options) normalized() Options {
	if o.MaxFiles <= 0 {
		o.MaxFiles = DefaultMaxFiles
	}
	if o.MaxFileBytes <= 0 {
		o.MaxFileBytes = DefaultMaxFileBytes
	}
	if o.MaxTotalBytes <= 0 {
		o.MaxTotalBytes = DefaultMaxTotalBytes
	}
	return o
}

// ExtractZip extracts a .zip archive into destDir enforcing traversal checks,
// symlink policies, and resource budgets.
func ExtractZip(archivePath, destDir string, opts Options) error {
	opts = opts.normalized()
	zr, err := zip.OpenReader(archivePath)
	if err != nil {
		return fmt.Errorf("open zip archive: %w", err)
	}
	defer zr.Close()

	if opts.Filter == nil && len(zr.File) > opts.MaxFiles {
		return fmt.Errorf("zip archive exceeds maximum file count (%d)", opts.MaxFiles)
	}
	if err := os.MkdirAll(destDir, 0o755); err != nil {
		return err
	}
	cleanDest := filepath.Clean(destDir)
	realDest, err := filepath.EvalSymlinks(cleanDest)
	if err != nil {
		realDest = cleanDest
	}

	var (
		fileCount    int
		totalWritten int64
	)
	for _, f := range zr.File {
		if f.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("symlink entry is not allowed in zip: %s", f.Name)
		}
		target, cleanRel, isRoot, err := safeExtractPath(cleanDest, f.Name, "zip")
		if err != nil {
			return err
		}
		info := f.FileInfo()
		if info.IsDir() {
			if isRoot || opts.Filter != nil {
				continue
			}
			if err := os.MkdirAll(target, 0o755); err != nil {
				return err
			}
			if err := ensureWithinDest(realDest, target, f.Name); err != nil {
				return err
			}
			continue
		}
		if isRoot {
			return fmt.Errorf("illegal archive file path: %s", f.Name)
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
				target, outRel, mappedRoot, err = safeExtractPath(cleanDest, mapped, "zip")
				if err != nil || mappedRoot {
					return fmt.Errorf("illegal mapped archive path: %s", mapped)
				}
			}
		}

		fileCount++
		if fileCount > opts.MaxFiles {
			return fmt.Errorf("zip archive exceeds maximum file count (%d)", opts.MaxFiles)
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		if err := ensureWithinDest(realDest, filepath.Dir(target), f.Name); err != nil {
			return err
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
		n, sumHex, werr := writeBoundedFile(target, rc, mode, opts.MaxFileBytes, remaining, opts.OnFile != nil)
		_ = rc.Close()
		if werr != nil {
			return fmt.Errorf("extract %s: %w", f.Name, werr)
		}
		totalWritten += n
		if opts.PreserveExecBits {
			if fm := f.Mode(); fm&0o111 != 0 {
				safeMode := (fm.Perm() & 0o755) | 0o600
				if err := os.Chmod(target, safeMode); err != nil {
					return fmt.Errorf("restore permissions for %s: %w", f.Name, err)
				}
			}
		}
		if opts.OnFile != nil {
			if err := opts.OnFile(outRel, target, n, sumHex); err != nil {
				return err
			}
		}
	}
	return nil
}

// ExtractTarZst decompresses and extracts a .tar.zst archive in pure Go while
// enforcing path safety, link boundaries, and resource budgets.
func ExtractTarZst(archivePath, destDir string, opts Options) error {
	opts = opts.normalized()
	f, err := os.Open(archivePath)
	if err != nil {
		return fmt.Errorf("open archive: %w", err)
	}
	defer f.Close()

	zr, err := zstd.NewReader(f)
	if err != nil {
		return fmt.Errorf("init zstd reader: %w", err)
	}
	defer zr.Close()

	if err := os.MkdirAll(destDir, 0o755); err != nil {
		return err
	}
	cleanDest := filepath.Clean(destDir)
	realDest, err := filepath.EvalSymlinks(cleanDest)
	if err != nil {
		realDest = cleanDest
	}

	var (
		fileCount    int
		totalWritten int64
	)
	tr := tar.NewReader(zr)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("read tar.zst entry: %w", err)
		}
		switch hdr.Typeflag {
		case tar.TypeXHeader, tar.TypeXGlobalHeader, tar.TypeGNULongName, tar.TypeGNULongLink:
			continue
		}

		target, cleanRel, isRoot, err := safeExtractPath(cleanDest, hdr.Name, "tar")
		if err != nil {
			return err
		}

		switch hdr.Typeflag {
		case tar.TypeDir:
			if isRoot || opts.Filter != nil {
				continue
			}
			if err := ensureWithinDest(realDest, filepath.Dir(target), hdr.Name); err != nil {
				return err
			}
			if err := os.MkdirAll(target, 0o755); err != nil {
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
					target, outRel, mappedRoot, err = safeExtractPath(cleanDest, mapped, "tar")
					if err != nil || mappedRoot {
						return fmt.Errorf("illegal mapped tar path: %s", mapped)
					}
				}
			}
			fileCount++
			if fileCount > opts.MaxFiles {
				return fmt.Errorf("tar.zst archive exceeds maximum file count (%d)", opts.MaxFiles)
			}
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			if err := ensureWithinDest(realDest, filepath.Dir(target), hdr.Name); err != nil {
				return err
			}
			mode := opts.FileMode
			if mode == 0 {
				mode = (os.FileMode(hdr.Mode) & 0o777) | 0o600
			}
			remaining := opts.MaxTotalBytes - totalWritten
			n, sumHex, werr := writeBoundedFile(target, tr, mode, opts.MaxFileBytes, remaining, opts.OnFile != nil)
			if werr != nil {
				return fmt.Errorf("extract %s: %w", hdr.Name, werr)
			}
			totalWritten += n
			if opts.OnFile != nil {
				if err := opts.OnFile(outRel, target, n, sumHex); err != nil {
					return err
				}
			}
		case tar.TypeLink:
			if !opts.AllowHardlinks {
				return fmt.Errorf("hardlink entry is not allowed in tar.zst: %s", hdr.Name)
			}
			if isRoot {
				return fmt.Errorf("illegal tar hardlink path: %s", hdr.Name)
			}
			fileCount++
			if fileCount > opts.MaxFiles {
				return fmt.Errorf("tar.zst archive exceeds maximum file count (%d)", opts.MaxFiles)
			}
			linkTarget, _, linkIsRoot, err := safeExtractPath(cleanDest, hdr.Linkname, "tar")
			if err != nil || linkIsRoot {
				return fmt.Errorf("illegal tar hardlink target %q for %s", hdr.Linkname, hdr.Name)
			}
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			if err := ensureWithinDest(realDest, filepath.Dir(target), hdr.Name); err != nil {
				return err
			}
			if err := ensureWithinDest(realDest, filepath.Dir(linkTarget), hdr.Linkname); err != nil {
				return err
			}
			_ = os.Remove(target)
			if err := os.Link(linkTarget, target); err != nil {
				return fmt.Errorf("create hardlink %s -> %s: %w", hdr.Name, hdr.Linkname, err)
			}
		case tar.TypeSymlink:
			if !opts.AllowSymlinks {
				return fmt.Errorf("symlink entry is not allowed in tar.zst: %s", hdr.Name)
			}
			if isRoot {
				return fmt.Errorf("illegal tar symlink path: %s", hdr.Name)
			}
			fileCount++
			if fileCount > opts.MaxFiles {
				return fmt.Errorf("tar.zst archive exceeds maximum file count (%d)", opts.MaxFiles)
			}
			normLink := strings.ReplaceAll(hdr.Linkname, "\\", "/")
			if normLink == "" || strings.HasPrefix(normLink, "/") || filepath.IsAbs(hdr.Linkname) || filepath.VolumeName(hdr.Linkname) != "" || filepath.VolumeName(normLink) != "" || strings.Contains(normLink, ":") {
				return fmt.Errorf("illegal tar symlink target %q for %s", hdr.Linkname, hdr.Name)
			}
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			realParent, err := evalWithinDest(realDest, filepath.Dir(target), hdr.Name)
			if err != nil {
				return err
			}
			resolved := filepath.Clean(filepath.Join(realParent, filepath.FromSlash(normLink)))
			if !isWithinDir(realDest, resolved) {
				return fmt.Errorf("illegal tar symlink target %q for %s", hdr.Linkname, hdr.Name)
			}
			_ = os.Remove(target)
			if err := os.Symlink(filepath.FromSlash(normLink), target); err != nil {
				// Windows without Developer Mode or admin rights denies os.Symlink;
				// fall back to copying if the target is an already-extracted regular file.
				if runtime.GOOS == "windows" {
					remaining := opts.MaxTotalBytes - totalWritten
					if n, copyErr := copyFileIfRegular(resolved, target, opts.MaxFileBytes, remaining); copyErr == nil {
						totalWritten += n
						continue
					}
				}
				return fmt.Errorf("create symlink %s -> %s: %w", hdr.Name, hdr.Linkname, err)
			}
		default:
			return fmt.Errorf("unsupported tar entry type %q for %s", hdr.Typeflag, hdr.Name)
		}
	}
	return nil
}

func safeExtractPath(cleanDest, rawName, kind string) (target, cleanRel string, isRoot bool, err error) {
	if strings.ContainsRune(rawName, '\x00') {
		return "", "", false, fmt.Errorf("illegal %s path: %s", kind, rawName)
	}
	norm := strings.ReplaceAll(rawName, "\\", "/")
	if norm == "" || strings.HasPrefix(norm, "/") || filepath.IsAbs(rawName) || filepath.VolumeName(rawName) != "" || filepath.VolumeName(norm) != "" || strings.Contains(norm, ":") {
		return "", "", false, fmt.Errorf("illegal %s path: %s", kind, rawName)
	}
	clean := path.Clean(norm)
	if clean == "." {
		return cleanDest, ".", true, nil
	}
	if clean == ".." || strings.HasPrefix(clean, "../") || strings.Contains(clean, "/../") {
		return "", "", false, fmt.Errorf("illegal %s path: %s", kind, rawName)
	}
	target = filepath.Join(cleanDest, filepath.FromSlash(clean))
	if !isWithinDir(cleanDest, filepath.Clean(target)) {
		return "", "", false, fmt.Errorf("illegal %s path: %s", kind, rawName)
	}
	return target, clean, false, nil
}

func isWithinDir(baseDir, candidate string) bool {
	base := filepath.Clean(baseDir)
	cand := filepath.Clean(candidate)
	if cand == base {
		return true
	}
	return strings.HasPrefix(cand, base+string(os.PathSeparator))
}

func evalWithinDest(realDest, dir, entryName string) (string, error) {
	realDir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return "", err
	}
	if !isWithinDir(realDest, realDir) {
		return "", fmt.Errorf("illegal archive path (symlink escape): %s", entryName)
	}
	return realDir, nil
}

func ensureWithinDest(realDest, dir, entryName string) error {
	_, err := evalWithinDest(realDest, dir, entryName)
	return err
}

func writeBoundedFile(target string, r io.Reader, mode os.FileMode, maxFileBytes, remainingTotal int64, computeHash bool) (int64, string, error) {
	if remainingTotal < 0 {
		return 0, "", errors.New("archive exceeds maximum total extracted size")
	}
	limit := maxFileBytes
	cappedByTotal := false
	if remainingTotal < limit {
		limit = remainingTotal
		cappedByTotal = true
	}
	_ = os.Remove(target)
	out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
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
		_ = os.Remove(target)
		return 0, "", copyErr
	}
	if closeErr != nil {
		_ = os.Remove(target)
		return 0, "", closeErr
	}
	if n > limit {
		_ = os.Remove(target)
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

func copyFileIfRegular(src, dst string, maxFileBytes, remainingTotal int64) (int64, error) {
	info, err := os.Stat(src)
	if err != nil || !info.Mode().IsRegular() {
		return 0, errors.New("not a regular file")
	}
	in, err := os.Open(src)
	if err != nil {
		return 0, err
	}
	defer in.Close()
	n, _, err := writeBoundedFile(dst, in, (info.Mode()&0o777)|0o600, maxFileBytes, remainingTotal, false)
	return n, err
}
