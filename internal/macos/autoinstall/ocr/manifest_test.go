package ocr

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestRecordRapidOCRManifestEntrySerializesConcurrentWrites(t *testing.T) {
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
			if err := recordRapidOCRManifestEntry(dir, name, hash); err != nil {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("recordRapidOCRManifestEntry failed: %v", err)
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
