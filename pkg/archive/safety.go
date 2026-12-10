package archive

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
)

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
			if info.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
				return fmt.Errorf("illegal archive path (symlink or reparse parent): %s", entryName)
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
			if info2, err2 := root.Lstat(native); err2 == nil && info2.IsDir() && info2.Mode()&(os.ModeSymlink|os.ModeIrregular) == 0 {
				continue
			}
			return err
		}
	}
	return nil
}

func verifyExtractedRegularFile(root *os.Root, rel string, extracted map[string]os.FileInfo) (os.FileInfo, error) {
	recorded, ok := extracted[rel]
	if !ok {
		return nil, errors.New("target was not extracted by this archive")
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
			return nil, err
		}
		if info.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
			return nil, errors.New("symlink or reparse component in target path")
		}
	}
	info, err := root.Lstat(filepath.FromSlash(rel))
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || !os.SameFile(recorded, info) {
		return nil, errors.New("target is not the regular file extracted by this archive")
	}
	return recorded, nil
}

const (
	maxSymlinkResolveDepth         = 16
	maxSymlinkExpansionsPerResolve = 32
	maxSymlinkSegmentsPerResolve   = 256
	maxArchiveSymlinkExpansions    = 4096
)

type symlinkBudget struct {
	perExpansions   int
	perSegments     int
	totalExpansions *int
}

// validateRelativeSymlink verifies rawTarget in real filesystem segment order
// (without collapsing `..` before resolving preceding symlinks), enforcing root
// containment at every `..` step and bounded expansion across symlink chains.
func validateRelativeSymlink(root *os.Root, linkRel, rawTarget string, totalExpansions *int) (normLink, resolvedRel string, err error) {
	if strings.ContainsRune(rawTarget, '\x00') {
		return "", "", errors.New("NUL byte in symlink target")
	}
	if strings.Contains(rawTarget, "\\") {
		return "", "", errors.New("backslash in symlink target")
	}
	if rawTarget == "" || strings.HasPrefix(rawTarget, "/") || filepath.IsAbs(rawTarget) || filepath.VolumeName(rawTarget) != "" || strings.Contains(rawTarget, ":") {
		return "", "", errors.New("absolute or volume-qualified symlink target")
	}
	var startDir []string
	if parent := path.Dir(linkRel); parent != "." && parent != "" {
		startDir = strings.Split(parent, "/")
	}
	budget := &symlinkBudget{totalExpansions: totalExpansions}
	finalParts, err := resolveSymlinkSegments(root, startDir, strings.Split(rawTarget, "/"), 0, budget)
	if err != nil {
		return "", "", err
	}
	if len(finalParts) == 0 {
		return "", "", errors.New("symlink target resolves to extraction root")
	}
	return rawTarget, strings.Join(finalParts, "/"), nil
}

func resolveSymlinkSegments(root *os.Root, base []string, segs []string, depth int, budget *symlinkBudget) ([]string, error) {
	if depth > maxSymlinkResolveDepth {
		return nil, errors.New("symlink resolution loop")
	}
	cur := append([]string(nil), base...)
	for _, seg := range segs {
		budget.perSegments++
		if budget.perSegments > maxSymlinkSegmentsPerResolve {
			return nil, errors.New("symlink resolution step limit exceeded")
		}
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
			budget.perExpansions++
			if budget.perExpansions > maxSymlinkExpansionsPerResolve {
				return nil, errors.New("symlink expansion limit exceeded")
			}
			if budget.totalExpansions != nil {
				*budget.totalExpansions++
				if *budget.totalExpansions > maxArchiveSymlinkExpansions {
					return nil, errors.New("archive symlink expansion budget exceeded")
				}
			}
			linkDest, err := root.Readlink(filepath.FromSlash(rel))
			if err != nil {
				return nil, err
			}
			if strings.ContainsRune(linkDest, '\x00') {
				return nil, errors.New("NUL byte in symlink chain")
			}
			linkNorm := linkDest
			if runtime.GOOS == "windows" {
				linkNorm = strings.ReplaceAll(linkDest, "\\", "/")
			} else if strings.Contains(linkDest, "\\") {
				return nil, errors.New("backslash in symlink chain")
			}
			if linkNorm == "" || strings.HasPrefix(linkNorm, "/") || filepath.IsAbs(linkDest) || filepath.VolumeName(linkDest) != "" || filepath.VolumeName(linkNorm) != "" || strings.Contains(linkNorm, ":") {
				return nil, errors.New("symlink chain escapes root")
			}
			parent := cur[:len(cur)-1]
			expanded, err := resolveSymlinkSegments(root, parent, strings.Split(linkNorm, "/"), depth+1, budget)
			if err != nil {
				return nil, err
			}
			cur = expanded
		} else if info.Mode()&os.ModeIrregular != 0 || (info.Mode()&os.ModeType != 0 && !info.IsDir()) {
			// Reject Windows directory junctions / mount points (reported as ModeIrregular)
			// and any special device/FIFO/socket file along a symlink target path.
			return nil, errors.New("unsupported reparse point or irregular file in symlink target")
		}
	}
	return cur, nil
}

// removeExistingTarget removes any existing entry at rel inside root and
// returns its pre-removal os.FileInfo so callers can unregister tracked
// identities even on case-insensitive filesystems. Removal errors are
// propagated instead of silently ignored.
func removeExistingTarget(root *os.Root, rel string) (os.FileInfo, error) {
	native := filepath.FromSlash(rel)
	info, err := root.Lstat(native)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if err := root.Remove(native); err != nil {
		return nil, err
	}
	return info, nil
}

// VerifyContainedSymlinks walks dir (without following symlinks) and verifies
// that no directory junction / irregular reparse point exists and that every
// symlink resolves strictly within dir. Callers moving an inner subdirectory
// out of a wider extraction staging root must call this on the moved directory
// before publishing it.
func VerifyContainedSymlinks(dir string) error {
	// Clean trailing separators so POSIX Lstat inspects the directory entry
	// itself rather than following a trailing-slash symlink.
	cleanDir := filepath.Clean(dir)
	rootInfo, err := os.Lstat(cleanDir)
	if err != nil {
		return fmt.Errorf("stat verification root: %w", err)
	}
	if rootInfo.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 || !rootInfo.IsDir() {
		return fmt.Errorf("verification root %s is a symlink, reparse point, or non-directory", dir)
	}
	root, err := os.OpenRoot(cleanDir)
	if err != nil {
		return fmt.Errorf("open verification root: %w", err)
	}
	defer root.Close()
	openedInfo, err := root.Stat(".")
	if err != nil {
		return fmt.Errorf("stat opened verification root: %w", err)
	}
	if !os.SameFile(rootInfo, openedInfo) {
		return fmt.Errorf("verification root %s changed while opening", dir)
	}
	// Walk the opened root handle directly (root.FS()) so directory traversal
	// never re-opens dir by path.
	var totalExpansions int
	return fs.WalkDir(root.FS(), ".", func(rel string, _ fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if rel == "." {
			return nil
		}
		relNative := filepath.FromSlash(rel)
		info, err := root.Lstat(relNative)
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeIrregular != 0 {
			return fmt.Errorf("unsupported reparse point %s", rel)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			target, err := root.Readlink(relNative)
			if err != nil {
				return err
			}
			normTarget := target
			if runtime.GOOS == "windows" {
				normTarget = strings.ReplaceAll(target, "\\", "/")
			}
			if _, _, err := validateRelativeSymlink(root, rel, normTarget, &totalExpansions); err != nil {
				return fmt.Errorf("symlink %s -> %s escapes root: %w", rel, target, err)
			}
		}
		return nil
	})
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
	if _, err := removeExistingTarget(root, rel); err != nil {
		return 0, "", err
	}
	out, err := root.OpenFile(native, os.O_CREATE|os.O_WRONLY|os.O_EXCL, mode)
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
	recorded, err := verifyExtractedRegularFile(root, srcRel, extracted)
	if err != nil {
		return 0, "", err
	}
	in, err := root.Open(filepath.FromSlash(srcRel))
	if err != nil {
		return 0, "", err
	}
	defer in.Close()
	info, err := in.Stat()
	if err != nil || !info.Mode().IsRegular() || !os.SameFile(recorded, info) {
		return 0, "", errors.New("target is not the regular file extracted by this archive")
	}
	return writeBoundedFile(root, dstRel, in, (info.Mode()&0o777)|0o600, maxFileBytes, remainingTotal, computeHash)
}
