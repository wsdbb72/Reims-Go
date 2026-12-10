package ocr

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestPublishRapidOCRAssetSerializesConcurrentWrites(t *testing.T) {
	dir := t.TempDir()
	const workers = 12
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			name := fmt.Sprintf("model-%02d.onnx", i)
			hash := fmt.Sprintf("%064x", i+1)
			tmp, err := os.CreateTemp(dir, ".stage-*")
			if err != nil {
				errs <- err
				return
			}
			_, _ = tmp.WriteString(name)
			_ = tmp.Close()
			if err := publishRapidOCRAsset(dir, name, tmp.Name(), hash); err != nil {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("publishRapidOCRAsset failed: %v", err)
	}
	m, err := loadRapidOCRManifest(dir)
	if err != nil {
		t.Fatalf("loadRapidOCRManifest: %v", err)
	}
	if len(m.Files) != workers {
		t.Fatalf("manifest has %d entries, want %d (lost update?): %+v", len(m.Files), workers, m.Files)
	}
	for i := 0; i < workers; i++ {
		name := fmt.Sprintf("model-%02d.onnx", i)
		want := fmt.Sprintf("%064x", i+1)
		if got := m.Files[name]; got != want {
			t.Errorf("manifest[%s] = %q, want %q", name, got, want)
		}
		if raw, err := os.ReadFile(filepath.Join(dir, name)); err != nil || string(raw) != name {
			t.Errorf("published file %s = (%q, %v)", name, string(raw), err)
		}
	}
}

func TestPublishRapidOCRAssetRollsBackOnManifestFailure(t *testing.T) {
	dir := t.TempDir()
	// Seed an existing file, then make manifest.json a non-empty directory so manifest write fails.
	existing := filepath.Join(dir, "a.onnx")
	if err := os.WriteFile(existing, []byte("old-bytes"), 0o644); err != nil {
		t.Fatal(err)
	}
	manifestPath := filepath.Join(dir, rapidOCRManifestFilename)
	if err := os.MkdirAll(filepath.Join(manifestPath, "keep"), 0o755); err != nil {
		t.Fatal(err)
	}
	staged := filepath.Join(dir, ".a.onnx.dl")
	if err := os.WriteFile(staged, []byte("new-bytes"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := publishRapidOCRAsset(dir, "a.onnx", staged, "0123456789abcdef"); err == nil {
		t.Fatal("expected publishRapidOCRAsset to fail when manifest target is a directory")
	}
	// Previous asset file must have been restored on rollback.
	if got, err := os.ReadFile(existing); err != nil || string(got) != "old-bytes" {
		t.Fatalf("existing asset after rollback = (%q, %v), want old-bytes", string(got), err)
	}
}

func TestWriteRapidOCRManifestFailurePreservesExistingTarget(t *testing.T) {
	dir := t.TempDir()
	// Make manifest.json a non-empty directory so atomic replacement fails.
	manifestPath := filepath.Join(dir, rapidOCRManifestFilename)
	if err := os.MkdirAll(filepath.Join(manifestPath, "keep"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := writeRapidOCRManifest(dir, map[string]string{"a.onnx": "0123456789abcdef"}); err == nil {
		t.Fatal("expected writeRapidOCRManifest to fail when target is a directory")
	}
	// Previous target must not have been deleted prior to rename, and no .tmp file may remain.
	if st, err := os.Stat(filepath.Join(manifestPath, "keep")); err != nil || !st.IsDir() {
		t.Fatalf("existing target was disturbed on failed replace: %v", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != rapidOCRManifestFilename {
		t.Fatalf("unexpected files left in dir after failure: %v", entries)
	}
}

func TestPublishRapidOCRAssetRefusesToReplaceExistingDirectory(t *testing.T) {
	dir := t.TempDir()
	existingDir := filepath.Join(dir, "a.onnx")
	keepFile := filepath.Join(existingDir, "keep.txt")
	if err := os.MkdirAll(existingDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keepFile, []byte("precious"), 0o644); err != nil {
		t.Fatal(err)
	}
	staged := filepath.Join(dir, ".a.onnx.dl")
	if err := os.WriteFile(staged, []byte("new-bytes"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := publishRapidOCRAsset(dir, "a.onnx", staged, "0123456789abcdef"); err == nil {
		t.Fatal("expected publishRapidOCRAsset to refuse replacing an existing directory")
	}
	if got, err := os.ReadFile(keepFile); err != nil || string(got) != "precious" {
		t.Fatalf("existing directory contents disturbed: (%q, %v)", string(got), err)
	}
}

type failingPartDownloader struct{}

func (failingPartDownloader) DownloadAndWait(_ context.Context, opts DownloadOptions) (string, error) {
	// Simulate Windows async-cancel timing: keep .part open for 40ms AFTER
	// DownloadAndWait returns an error so the initial RemoveAll hits a sharing lock.
	f, err := os.Create(opts.Dest + ".part")
	if err == nil {
		_, _ = f.WriteString("partial-data")
		go func() {
			time.Sleep(40 * time.Millisecond)
			_ = f.Close()
		}()
	}
	return "", errors.New("simulated mirror cancel")
}

func TestFetchAssetWithFallbackCleansUpPartFilesOnFailure(t *testing.T) {
	dir := t.TempDir()
	spec := AssetSpec{
		Name:   "model.onnx",
		SHA256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		Mirrors: []string{
			"https://mirror1.example.test/model.onnx",
			"https://mirror2.example.test/model.onnx",
		},
	}
	if _, err := FetchAssetWithFallback(context.Background(), failingPartDownloader{}, dir, spec, ""); err == nil {
		t.Fatal("expected FetchAssetWithFallback to fail when all mirrors time out")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("expected zero leftover partial/temp files in %s, got %d entries", dir, len(entries))
	}
}

type lockedCancelDownloader struct {
	cancel context.CancelFunc
	held   *os.File
}

func (d *lockedCancelDownloader) DownloadAndWait(_ context.Context, opts DownloadOptions) (string, error) {
	// Keep .part open past retry exhaustion while cancelling ctx before mirror 2.
	f, err := os.Create(opts.Dest + ".part")
	if err == nil {
		d.held = f
	}
	d.cancel()
	return "", context.Canceled
}

func TestFetchAssetWithFallbackReportsCleanupErrorAfterCancel(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("open-handle sharing lock removal failure is Windows-specific")
	}
	oldRetries, oldDelay := attemptCleanupRetries, attemptCleanupBaseDelay
	attemptCleanupRetries, attemptCleanupBaseDelay = 2, 5*time.Millisecond
	defer func() {
		attemptCleanupRetries, attemptCleanupBaseDelay = oldRetries, oldDelay
	}()

	dir := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	dl := &lockedCancelDownloader{cancel: cancel}
	defer func() {
		if dl.held != nil {
			_ = dl.held.Close()
		}
	}()
	spec := AssetSpec{
		Name:   "model.onnx",
		SHA256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		Mirrors: []string{
			"https://mirror1.example.test/model.onnx",
			"https://mirror2.example.test/model.onnx",
		},
	}
	_, err := FetchAssetWithFallback(ctx, dl, dir, spec, "")
	if err == nil {
		t.Fatal("expected error when download canceled and cleanup failed")
	}
	if !errors.Is(err, context.Canceled) || !strings.Contains(err.Error(), "cleanup") {
		t.Fatalf("expected error to include both context.Canceled and cleanup failure, got: %v", err)
	}
}
