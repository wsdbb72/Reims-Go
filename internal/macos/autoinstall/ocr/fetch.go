package ocr

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/Nwflower/reims-go/pkg/archive"
	"github.com/Nwflower/reims-go/pkg/atomicfile"
)

func isSafeAssetFilename(name string) bool {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" || trimmed == "." || trimmed == ".." {
		return false
	}
	if strings.ContainsAny(trimmed, `/\`) || filepath.Base(trimmed) != trimmed {
		return false
	}
	return true
}

// AssetSpec describes one pinned Apache-2.0 RapidOCR ONNX file or bundle with
// ordered HTTPS mirrors (China-first fallback to GitHub) and a fixed SHA-256.
type AssetSpec struct {
	Name    string   `json:"name"`
	SHA256  string   `json:"sha256"`
	Size    int64    `json:"size,omitempty"`
	Mirrors []string `json:"mirrors"`
}

// DownloadOptions controls fast mirror failover and custom mirror approval.
type DownloadOptions struct {
	URL               string
	SHA256            string
	Dest              string
	Size              int64
	Label             string
	ConnectTimeoutMS  int
	StallTimeoutMS    int
	AllowCustomMirror bool
}

// HostDownloader abstracts `host/download.start` so failover logic is unit-tested
// without external network access.
type HostDownloader interface {
	DownloadAndWait(ctx context.Context, opts DownloadOptions) (string, error)
}

// DefaultRapidOCRAssets returns the ordered Apache-2.0 upstream PP-OCRv4 mobile
// + RapidOcrOnnx release specs. Custom mirrors or an offline zip bundle override
// or bypass these URLs while enforcing the same SHA-256 verification discipline.
func DefaultRapidOCRAssets() []AssetSpec {
	return []AssetSpec{
		{
			Name: "ch_PP-OCRv4_det_infer.onnx",
			Mirrors: []string{
				"https://modelscope.cn/models/RapidAI/RapidOCR/resolve/master/onnx/PP-OCRv4/det/ch_PP-OCRv4_det_infer.onnx",
				"https://hf-mirror.com/SWHL/RapidOCR/resolve/main/PP-OCRv4/ch_PP-OCRv4_det_infer.onnx",
				"https://github.com/RapidAI/RapidOCR/releases/download/v1.1.0/ch_PP-OCRv4_det_infer.onnx",
			},
		},
		{
			Name: "ch_ppocr_mobile_v2.0_cls_infer.onnx",
			Mirrors: []string{
				"https://modelscope.cn/models/RapidAI/RapidOCR/resolve/master/onnx/PP-OCRv4/cls/ch_ppocr_mobile_v2.0_cls_infer.onnx",
				"https://hf-mirror.com/SWHL/RapidOCR/resolve/main/PP-OCRv4/ch_ppocr_mobile_v2.0_cls_infer.onnx",
				"https://github.com/RapidAI/RapidOCR/releases/download/v1.1.0/ch_ppocr_mobile_v2.0_cls_infer.onnx",
			},
		},
		{
			Name: "ch_PP-OCRv4_rec_infer.onnx",
			Mirrors: []string{
				"https://modelscope.cn/models/RapidAI/RapidOCR/resolve/master/onnx/PP-OCRv4/rec/ch_PP-OCRv4_rec_infer.onnx",
				"https://hf-mirror.com/SWHL/RapidOCR/resolve/main/PP-OCRv4/ch_PP-OCRv4_rec_infer.onnx",
				"https://github.com/RapidAI/RapidOCR/releases/download/v1.1.0/ch_PP-OCRv4_rec_infer.onnx",
			},
		},
		{
			Name: "ppocr_keys_v1.txt",
			Mirrors: []string{
				"https://modelscope.cn/models/RapidAI/RapidOCR/resolve/master/paddle/PP-OCRv4/rec/ch_PP-OCRv4_rec_infer/ppocr_keys_v1.txt",
				"https://hf-mirror.com/SWHL/RapidOCR/resolve/main/PP-OCRv4/ppocr_keys_v1.txt",
				"https://github.com/RapidAI/RapidOcrOnnx/raw/main/models/ppocr_keys_v1.txt",
			},
		},
	}
}

// HasPinnedDefaultRapidOCRAssets reports whether DefaultRapidOCRAssets contains
// a complete runnable RapidOCR bundle (including RapidOcrOnnx.dll) with pinned
// SHA-256 digests so one-click online download can succeed safely.
func HasPinnedDefaultRapidOCRAssets() bool {
	assets := DefaultRapidOCRAssets()
	if len(assets) == 0 {
		return false
	}
	hasDLL := false
	for _, spec := range assets {
		if strings.TrimSpace(spec.Name) == "" || strings.TrimSpace(spec.SHA256) == "" || len(spec.Mirrors) == 0 {
			return false
		}
		if spec.Name == "RapidOcrOnnx.dll" {
			hasDLL = true
		}
	}
	return hasDLL
}

// FetchAssetWithFallback downloads spec into destDir/spec.Name trying mirrors in
// order with fast failover timeouts (5s connect, 15s idle read). If customMirror
// is set, it is tried first with AllowCustomMirror=true (host requires user confirmation).
// Every candidate is verified against spec.SHA256 before moving into place.
func FetchAssetWithFallback(ctx context.Context, dl HostDownloader, destDir string, spec AssetSpec, customMirror string) (string, error) {
	if dl == nil {
		return "", errors.New("host downloader is unavailable")
	}
	spec.Name = strings.TrimSpace(spec.Name)
	if !isSafeAssetFilename(spec.Name) {
		return "", fmt.Errorf("invalid asset name %q", spec.Name)
	}
	if strings.TrimSpace(destDir) == "" {
		return "", errors.New("destination directory is required")
	}
	wantHash := strings.ToLower(strings.TrimSpace(spec.SHA256))
	if wantHash == "" {
		return "", fmt.Errorf("asset %s is missing a pinned SHA-256 digest", spec.Name)
	}

	type candidate struct {
		url    string
		custom bool
	}
	var candidates []candidate
	if prefix := strings.TrimSpace(customMirror); prefix != "" {
		u, err := url.Parse(prefix)
		if err != nil || (u.Scheme != "https" && !isLoopback(u.Hostname())) || u.Host == "" {
			return "", fmt.Errorf("invalid custom HTTPS mirror %q", customMirror)
		}
		candidates = append(candidates, candidate{
			url:    strings.TrimRight(prefix, "/") + "/" + spec.Name,
			custom: true,
		})
	}
	for _, m := range spec.Mirrors {
		if trimmed := strings.TrimSpace(m); trimmed != "" {
			candidates = append(candidates, candidate{url: trimmed, custom: false})
		}
	}
	if len(candidates) == 0 {
		return "", fmt.Errorf("no download mirrors configured for %s", spec.Name)
	}

	if err := os.MkdirAll(destDir, 0o755); err != nil {
		return "", err
	}
	finalDest := filepath.Join(destDir, spec.Name)
	var fastHit bool
	var fastErr error
	func() {
		unlockDir := lockRapidOCRDir(destDir)
		defer unlockDir()
		if ok, _ := VerifyFileSHA256(finalDest, wantHash); ok {
			fastHit = true
			fastErr = recordRapidOCRManifestEntryLocked(destDir, spec.Name, wantHash)
		}
	}()
	if fastHit {
		if fastErr != nil {
			return "", fastErr
		}
		return finalDest, nil
	}

	var (
		errs        []string
		cleanupErrs []error
	)
	for _, cand := range candidates {
		if err := ctx.Err(); err != nil {
			if len(cleanupErrs) > 0 {
				return "", errors.Join(append([]error{err}, cleanupErrs...)...)
			}
			return "", err
		}
		// Isolate each attempt in its own same-volume temp directory so timeouts,
		// cancellations, or hash mismatches never accumulate orphaned .part/.aria2 files.
		attemptDir, err := os.MkdirTemp(destDir, "."+spec.Name+".attempt-*")
		if err != nil {
			if len(cleanupErrs) > 0 {
				return "", errors.Join(append([]error{err}, cleanupErrs...)...)
			}
			return "", err
		}
		partDest := filepath.Join(attemptDir, spec.Name)
		gotPath, err := dl.DownloadAndWait(ctx, DownloadOptions{
			URL:               cand.url,
			SHA256:            wantHash,
			Dest:              partDest,
			Size:              spec.Size,
			Label:             "RapidOCR: " + spec.Name,
			ConnectTimeoutMS:  5000,
			StallTimeoutMS:    15000,
			AllowCustomMirror: cand.custom,
		})
		if err != nil {
			if rmErr := removeAttemptDirWithRetry(attemptDir); rmErr != nil {
				cleanupErrs = append(cleanupErrs, fmt.Errorf("cleanup %s: %w", attemptDir, rmErr))
				errs = append(errs, fmt.Sprintf("%s: %v (cleanup failed: %v)", cand.url, err, rmErr))
			} else {
				errs = append(errs, fmt.Sprintf("%s: %v", cand.url, err))
			}
			continue
		}
		if gotPath == "" {
			gotPath = partDest
		}
		ok, actual := VerifyFileSHA256(gotPath, wantHash)
		if !ok {
			if gotPath != partDest {
				if rmErr := os.Remove(gotPath); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
					cleanupErrs = append(cleanupErrs, fmt.Errorf("cleanup %s: %w", gotPath, rmErr))
				}
			}
			if rmErr := removeAttemptDirWithRetry(attemptDir); rmErr != nil {
				cleanupErrs = append(cleanupErrs, fmt.Errorf("cleanup %s: %w", attemptDir, rmErr))
				errs = append(errs, fmt.Sprintf("%s: sha256 mismatch (got %s, want %s; cleanup failed: %v)", cand.url, actual, wantHash, rmErr))
			} else {
				errs = append(errs, fmt.Sprintf("%s: sha256 mismatch (got %s, want %s)", cand.url, actual, wantHash))
			}
			continue
		}
		pubErr := publishRapidOCRAsset(destDir, spec.Name, gotPath, wantHash)
		if rmErr := removeAttemptDirWithRetry(attemptDir); rmErr != nil {
			cleanupErrs = append(cleanupErrs, fmt.Errorf("cleanup %s: %w", attemptDir, rmErr))
		}
		if pubErr != nil {
			if gotPath != partDest {
				if rmErr := os.Remove(gotPath); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
					cleanupErrs = append(cleanupErrs, fmt.Errorf("cleanup %s: %w", gotPath, rmErr))
				}
			}
			if len(cleanupErrs) > 0 {
				return "", errors.Join(append([]error{pubErr}, cleanupErrs...)...)
			}
			return "", pubErr
		}
		if len(cleanupErrs) > 0 {
			return "", fmt.Errorf("published %s but failed to remove temporary attempt files: %w", spec.Name, errors.Join(cleanupErrs...))
		}
		return finalDest, nil
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		if len(cleanupErrs) > 0 {
			return "", errors.Join(append([]error{ctxErr}, cleanupErrs...)...)
		}
		return "", ctxErr
	}
	baseErr := fmt.Errorf("all RapidOCR mirrors failed for %s: %s", spec.Name, strings.Join(errs, "; "))
	if len(cleanupErrs) > 0 {
		return "", errors.Join(append([]error{baseErr}, cleanupErrs...)...)
	}
	return "", baseErr
}

// attemptCleanupRetries and attemptCleanupBaseDelay are package-internal knobs
// for tests exercising retry exhaustion without waiting seconds.
var (
	attemptCleanupRetries   = 12
	attemptCleanupBaseDelay = 15 * time.Millisecond
)

// removeAttemptDirWithRetry removes a per-attempt staging directory, retrying
// briefly to tolerate Windows async-cancel races where the host download
// goroutine finishes closing its .part file handle a few milliseconds after cancel.
func removeAttemptDirWithRetry(dir string) error {
	var lastErr error
	delay := attemptCleanupBaseDelay
	maxDelay := delay * 10
	for attempt := 0; attempt < attemptCleanupRetries; attempt++ {
		lastErr = os.RemoveAll(dir)
		if lastErr == nil {
			return nil
		}
		if _, statErr := os.Stat(dir); errors.Is(statErr, os.ErrNotExist) {
			return nil
		}
		time.Sleep(delay)
		if delay < maxDelay {
			delay += attemptCleanupBaseDelay
		}
	}
	return lastErr
}

func publishRapidOCRAsset(destDir, name, stagedPath, sha256Hex string) error {
	unlockDir := lockRapidOCRDir(destDir)
	defer unlockDir()

	finalDest := filepath.Join(destDir, name)
	var backupPath string
	if st, err := os.Lstat(finalDest); err == nil {
		if st.IsDir() {
			return fmt.Errorf("cannot replace existing directory %s with OCR asset", finalDest)
		}
		bf, berr := os.CreateTemp(destDir, "."+name+".*.bak")
		if berr != nil {
			return berr
		}
		backupPath = bf.Name()
		_ = bf.Close()
		if rmErr := os.Remove(backupPath); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
			return fmt.Errorf("clear backup placeholder %s: %w", backupPath, rmErr)
		}
		if err := os.Rename(finalDest, backupPath); err != nil {
			return err
		}
	}
	if err := os.Rename(stagedPath, finalDest); err != nil {
		if backupPath != "" {
			if rbErr := os.Rename(backupPath, finalDest); rbErr != nil {
				return errors.Join(err, fmt.Errorf("rollback %s (backup preserved at %s): %w", name, backupPath, rbErr))
			}
		}
		return err
	}
	if err := recordRapidOCRManifestEntryLocked(destDir, name, sha256Hex); err != nil {
		rmErr := os.Remove(finalDest)
		if backupPath != "" {
			if rbErr := os.Rename(backupPath, finalDest); rbErr != nil {
				return errors.Join(err, rmErr, fmt.Errorf("rollback %s (backup preserved at %s): %w", name, backupPath, rbErr))
			}
		}
		if rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
			return errors.Join(err, rmErr)
		}
		return err
	}
	if backupPath != "" {
		if rmErr := os.Remove(backupPath); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
			return fmt.Errorf("published %s but failed to remove backup %s: %w", name, backupPath, rmErr)
		}
	}
	return nil
}

// ImportOfflineBundle verifies a locally downloaded RapidOCR .zip archive against
// expectedSHA256 (required), extracts the required DLL/ONNX model files safely
// with zip-slip protection, and atomically places them into <dataDir>/ocr/.
func ImportOfflineBundle(zipPath, dataDir, expectedSHA256 string) (string, error) {
	dataDir = strings.TrimSpace(dataDir)
	if dataDir == "" {
		return "", errors.New("plugin data directory is required for offline OCR bundle import")
	}
	want := strings.ToLower(strings.TrimSpace(expectedSHA256))
	if want == "" {
		return "", errors.New("expected SHA-256 digest is required for offline OCR bundle import")
	}
	ok, actual := VerifyFileSHA256(zipPath, want)
	if !ok {
		return "", fmt.Errorf("offline bundle SHA-256 mismatch: got %s, want %s", actual, want)
	}

	ocrDir := filepath.Join(dataDir, "ocr")
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		return "", err
	}
	stageDir, err := os.MkdirTemp(dataDir, ".ocr-staging-*")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(stageDir)

	allowedFiles := map[string]bool{
		"RapidOcrOnnx.dll":                    true,
		"onnxruntime.dll":                     true,
		"ch_PP-OCRv4_det_infer.onnx":          true,
		"ch_ppocr_mobile_v2.0_cls_infer.onnx": true,
		"ch_PP-OCRv4_rec_infer.onnx":          true,
		"ppocr_keys_v1.txt":                   true,
		"LICENSE":                             true,
		"NOTICE":                              true,
	}

	const maxUncompressed = 128 << 20
	seen := make(map[string]string, len(allowedFiles))
	extractedHashes := make(map[string]string, len(allowedFiles))
	if err := archive.ExtractZip(zipPath, stageDir, archive.Options{
		MaxFiles:      len(allowedFiles),
		MaxFileBytes:  maxUncompressed,
		MaxTotalBytes: maxUncompressed,
		FileMode:      0o644,
		Filter: func(cleanName string, _ os.FileInfo) (string, bool, error) {
			base := path.Base(cleanName)
			if !allowedFiles[base] {
				return "", false, nil
			}
			if prev, dup := seen[base]; dup {
				return "", false, fmt.Errorf("offline bundle contains duplicate entry for %s (%s and %s)", base, prev, cleanName)
			}
			seen[base] = cleanName
			return base, true, nil
		},
		OnFile: func(relPath, _ string, _ int64, sha256Hex string) error {
			extractedHashes[relPath] = strings.ToLower(sha256Hex)
			return nil
		},
	}); err != nil {
		return "", err
	}

	for _, req := range []string{"RapidOcrOnnx.dll", "ch_PP-OCRv4_det_infer.onnx", "ch_PP-OCRv4_rec_infer.onnx", "ppocr_keys_v1.txt"} {
		if st, err := os.Stat(filepath.Join(stageDir, req)); err != nil || st.Size() == 0 {
			return "", fmt.Errorf("offline bundle missing required file %s", req)
		}
	}
	if dllImportsLibrary(filepath.Join(stageDir, "RapidOcrOnnx.dll"), "onnxruntime.dll") {
		if st, err := os.Stat(filepath.Join(stageDir, "onnxruntime.dll")); err != nil || st.Size() == 0 {
			return "", errors.New("offline bundle missing required dependency onnxruntime.dll for RapidOcrOnnx.dll")
		}
	}

	if err := os.MkdirAll(ocrDir, 0o755); err != nil {
		return "", err
	}
	unlockDir := lockRapidOCRDir(ocrDir)
	defer unlockDir()
	entries, err := os.ReadDir(stageDir)
	if err != nil {
		return "", err
	}
	backupDir, err := os.MkdirTemp(dataDir, ".ocr-backup-*")
	if err != nil {
		return "", err
	}
	preserveBackup := false
	defer func() {
		if !preserveBackup {
			_ = os.RemoveAll(backupDir)
		}
	}()

	var (
		installed []string
		backedUp  []string
	)
	rollback := func(primaryErr error) error {
		var rbErrs []error
		for _, name := range installed {
			if rmErr := os.Remove(filepath.Join(ocrDir, name)); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
				rbErrs = append(rbErrs, fmt.Errorf("remove staged %s: %w", name, rmErr))
			}
		}
		for _, name := range backedUp {
			if mvErr := os.Rename(filepath.Join(backupDir, name), filepath.Join(ocrDir, name)); mvErr != nil {
				preserveBackup = true
				rbErrs = append(rbErrs, fmt.Errorf("restore %s (backup preserved at %s): %w", name, backupDir, mvErr))
			}
		}
		if len(rbErrs) > 0 {
			return errors.Join(append([]error{primaryErr}, rbErrs...)...)
		}
		return primaryErr
	}
	backupIfExists := func(name string) error {
		dst := filepath.Join(ocrDir, name)
		st, err := os.Lstat(dst)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
		if st.IsDir() {
			return fmt.Errorf("cannot replace existing directory %s with OCR asset", dst)
		}
		if err := os.Rename(dst, filepath.Join(backupDir, name)); err != nil {
			return err
		}
		backedUp = append(backedUp, name)
		return nil
	}
	for _, e := range entries {
		name := e.Name()
		if err := backupIfExists(name); err != nil {
			return "", rollback(err)
		}
		if err := os.Rename(filepath.Join(stageDir, name), filepath.Join(ocrDir, name)); err != nil {
			return "", rollback(err)
		}
		installed = append(installed, name)
	}
	// Back up and remove any stale previously imported optional files not
	// present in this replacement bundle so manifest verification stays
	// consistent across re-imports and can roll back cleanly on failure.
	for name := range allowedFiles {
		if _, kept := extractedHashes[name]; !kept {
			if err := backupIfExists(name); err != nil {
				return "", rollback(err)
			}
		}
	}
	if err := writeRapidOCRManifest(ocrDir, extractedHashes); err != nil {
		return "", rollback(err)
	}
	return ocrDir, nil
}

const rapidOCRManifestFilename = "manifest.json"

type rapidOCRManifest struct {
	Files map[string]string `json:"files"`
}

func loadRapidOCRManifest(dir string) (rapidOCRManifest, error) {
	raw, err := os.ReadFile(filepath.Join(dir, rapidOCRManifestFilename))
	if err != nil {
		return rapidOCRManifest{}, err
	}
	var m rapidOCRManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return rapidOCRManifest{}, err
	}
	if len(m.Files) == 0 {
		return rapidOCRManifest{}, errors.New("empty RapidOCR integrity manifest")
	}
	return m, nil
}

type ocrDirLockEntry struct {
	mu   sync.Mutex
	refs int
}

var (
	ocrDirLocksMu sync.Mutex
	ocrDirLocks   = map[string]*ocrDirLockEntry{}
)

// lockRapidOCRDir serializes manifest read-modify-write and offline bundle
// commits per normalized OCR directory, reclaiming entries once idle.
func lockRapidOCRDir(dir string) func() {
	key := strings.ToLower(filepath.Clean(dir))
	ocrDirLocksMu.Lock()
	entry := ocrDirLocks[key]
	if entry == nil {
		entry = &ocrDirLockEntry{}
		ocrDirLocks[key] = entry
	}
	entry.refs++
	ocrDirLocksMu.Unlock()

	entry.mu.Lock()
	return func() {
		entry.mu.Unlock()
		ocrDirLocksMu.Lock()
		entry.refs--
		if entry.refs == 0 && ocrDirLocks[key] == entry {
			delete(ocrDirLocks, key)
		}
		ocrDirLocksMu.Unlock()
	}
}

func writeRapidOCRManifest(dir string, files map[string]string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	normalized := make(map[string]string, len(files))
	for k, v := range files {
		if isSafeAssetFilename(k) && strings.TrimSpace(v) != "" {
			normalized[k] = strings.ToLower(strings.TrimSpace(v))
		}
	}
	return atomicfile.WriteJSON(filepath.Join(dir, rapidOCRManifestFilename), rapidOCRManifest{Files: normalized}, 0o644)
}

func recordRapidOCRManifestEntryLocked(dir, name, sha256Hex string) error {
	if !isSafeAssetFilename(name) || strings.TrimSpace(sha256Hex) == "" {
		return nil
	}
	m, err := loadRapidOCRManifest(dir)
	if err != nil || m.Files == nil {
		m.Files = map[string]string{}
	}
	m.Files[name] = strings.ToLower(strings.TrimSpace(sha256Hex))
	return writeRapidOCRManifest(dir, m.Files)
}

// verifyRapidOCRManifest verifies that every required RapidOCR file (and any
// present optional DLL/model file) matches the SHA-256 recorded at import or
// verified download time before loading RapidOcrOnnx.dll into the host process.
func verifyRapidOCRManifest(dir string, requiredFiles, optionalFiles []string) error {
	m, err := loadRapidOCRManifest(dir)
	if err != nil {
		return fmt.Errorf("RapidOCR integrity manifest missing or invalid (re-import bundle): %w", err)
	}
	checkFile := func(name string) error {
		want := strings.ToLower(strings.TrimSpace(m.Files[name]))
		if want == "" {
			return fmt.Errorf("RapidOCR file %s is not attested in %s (re-import bundle)", name, rapidOCRManifestFilename)
		}
		if ok, actual := VerifyFileSHA256(filepath.Join(dir, name), want); !ok {
			return fmt.Errorf("RapidOCR file %s failed SHA-256 verification before load (got %s, want %s)", name, actual, want)
		}
		return nil
	}
	for _, name := range requiredFiles {
		if err := checkFile(name); err != nil {
			return err
		}
	}
	for _, name := range optionalFiles {
		if st, err := os.Stat(filepath.Join(dir, name)); err == nil && !st.IsDir() {
			if err := checkFile(name); err != nil {
				return err
			}
		}
	}
	return nil
}

// VerifyFileSHA256 computes the SHA-256 of path and compares it with wantHex.
func VerifyFileSHA256(path, wantHex string) (bool, string) {
	f, err := os.Open(path)
	if err != nil {
		return false, ""
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return false, ""
	}
	actual := strings.ToLower(hex.EncodeToString(h.Sum(nil)))
	return actual == strings.ToLower(strings.TrimSpace(wantHex)), actual
}

func isLoopback(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	return h == "localhost" || h == "127.0.0.1" || h == "::1"
}
