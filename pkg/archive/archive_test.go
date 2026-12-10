package archive

import (
	"archive/tar"
	"archive/zip"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/klauspost/compress/zstd"
)

func buildTestZip(t *testing.T, entries []struct {
	name string
	body []byte
	mode os.FileMode
}) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "test.zip")
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	for _, e := range entries {
		hdr := &zip.FileHeader{Name: e.name, Method: zip.Deflate}
		if e.mode != 0 {
			hdr.SetMode(e.mode)
		}
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(e.body); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	return p
}

func buildTestTarZst(t *testing.T, fn func(*tar.Writer)) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "test.tar.zst")
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	zw, err := zstd.NewWriter(f)
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(zw)
	fn(tw)
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestExtractZipTraversalAndSymlinkRejected(t *testing.T) {
	badZip := buildTestZip(t, []struct {
		name string
		body []byte
		mode os.FileMode
	}{
		{name: "../escape.txt", body: []byte("boom")},
	})
	if err := ExtractZip(badZip, t.TempDir(), Options{}); err == nil {
		t.Fatal("expected traversal zip to fail")
	}

	symZip := buildTestZip(t, []struct {
		name string
		body []byte
		mode os.FileMode
	}{
		{name: "link", body: []byte("target"), mode: os.ModeSymlink | 0o777},
	})
	if err := ExtractZip(symZip, t.TempDir(), Options{}); err == nil {
		t.Fatal("expected symlink zip to fail")
	}
}

func TestExtractZipBudgetsAndFilterAndHash(t *testing.T) {
	payload := []byte("hello world")
	sum := sha256.Sum256(payload)
	wantHex := hex.EncodeToString(sum[:])

	z := buildTestZip(t, []struct {
		name string
		body []byte
		mode os.FileMode
	}{
		{name: "nested/app.bin", body: payload, mode: 0o755},
		{name: "ignored.txt", body: []byte("skip me")},
	})

	// Exceeding MaxFileBytes fails.
	if err := ExtractZip(z, t.TempDir(), Options{MaxFileBytes: 4}); err == nil {
		t.Fatal("expected MaxFileBytes limit to fail")
	}

	// Exceeding MaxTotalBytes fails.
	if err := ExtractZip(z, t.TempDir(), Options{MaxTotalBytes: 12}); err == nil {
		t.Fatal("expected MaxTotalBytes limit to fail")
	}

	// Filter + OnFile hash works cleanly.
	dst := t.TempDir()
	gotHashes := map[string]string{}
	err := ExtractZip(z, dst, Options{
		MaxFiles:         1,
		MaxFileBytes:     1024,
		MaxTotalBytes:    1024,
		PreserveExecBits: true,
		Filter: func(cleanName string, _ os.FileInfo) (string, bool, error) {
			if strings.HasSuffix(cleanName, ".bin") {
				return "flat.bin", true, nil
			}
			return "", false, nil
		},
		OnFile: func(relPath, absPath string, size int64, sha256Hex string) error {
			gotHashes[relPath] = sha256Hex
			return nil
		},
	})
	if err != nil {
		t.Fatalf("ExtractZip failed: %v", err)
	}
	if gotHashes["flat.bin"] != wantHex {
		t.Fatalf("hash = %q, want %q", gotHashes["flat.bin"], wantHex)
	}
	if _, err := os.Stat(filepath.Join(dst, "ignored.txt")); err == nil {
		t.Fatal("ignored.txt should not have been extracted")
	}
}

func TestExtractTarZstSafetyAndLimits(t *testing.T) {
	escapeTar := buildTestTarZst(t, func(tw *tar.Writer) {
		_ = tw.WriteHeader(&tar.Header{
			Name:     "sub/link",
			Typeflag: tar.TypeSymlink,
			Linkname: "../../etc/passwd",
		})
	})
	if err := ExtractTarZst(escapeTar, t.TempDir(), Options{AllowSymlinks: true}); err == nil {
		t.Fatal("expected escaping symlink tar to fail")
	}

	// Symlink disabled by default.
	safeLinkTar := buildTestTarZst(t, func(tw *tar.Writer) {
		body := []byte("runtime-bin")
		_ = tw.WriteHeader(&tar.Header{Name: "bin/app", Mode: 0o755, Size: int64(len(body)), Typeflag: tar.TypeReg})
		_, _ = tw.Write(body)
		_ = tw.WriteHeader(&tar.Header{Name: "bin/app-link", Typeflag: tar.TypeSymlink, Linkname: "app"})
	})
	if err := ExtractTarZst(safeLinkTar, t.TempDir(), Options{}); err == nil {
		t.Fatal("expected symlink tar to fail when AllowSymlinks=false")
	}

	dst := t.TempDir()
	if err := ExtractTarZst(safeLinkTar, dst, Options{AllowSymlinks: true}); err != nil {
		t.Fatalf("ExtractTarZst with AllowSymlinks=true failed: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(dst, "bin", "app-link"))
	if err != nil || string(got) != "runtime-bin" {
		t.Fatalf("symlink/copy fallback content = %q, err = %v", string(got), err)
	}
}
