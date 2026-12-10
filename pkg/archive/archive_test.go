package archive

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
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

func buildTestTarBytes(t *testing.T, fn func(*tar.Writer)) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	fn(tw)
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestExtractZipTraversalSymlinkAndReservedNamesRejected(t *testing.T) {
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

	devZip := buildTestZip(t, []struct {
		name string
		body []byte
		mode os.FileMode
	}{
		{name: "sub/CON .txt", body: []byte("device")},
	})
	if err := ExtractZip(devZip, t.TempDir(), Options{}); err == nil {
		t.Fatal("expected Windows reserved device name zip to fail")
	}

	superZip := buildTestZip(t, []struct {
		name string
		body []byte
		mode os.FileMode
	}{
		{name: "COM¹.txt", body: []byte("device")},
	})
	if err := ExtractZip(superZip, t.TempDir(), Options{}); err == nil {
		t.Fatal("expected Windows superscript device name zip to fail")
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

	// Exceeding MaxEntries fails even when Filter is set.
	if err := ExtractZip(z, t.TempDir(), Options{
		MaxEntries: 1,
		Filter: func(string, os.FileInfo) (string, bool, error) {
			return "", false, nil
		},
	}); err == nil {
		t.Fatal("expected MaxEntries limit to fail even with Filter")
	}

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
		MaxEntries:       4,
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

func TestExtractTarSafetyBudgetsAndDecodedLimit(t *testing.T) {
	escapeTar := buildTestTarBytes(t, func(tw *tar.Writer) {
		_ = tw.WriteHeader(&tar.Header{
			Name:     "sub/link",
			Typeflag: tar.TypeSymlink,
			Linkname: "../../etc/passwd",
		})
	})
	if err := ExtractTar(bytes.NewReader(escapeTar), t.TempDir(), Options{AllowSymlinks: true}); err == nil {
		t.Fatal("expected escaping symlink tar to fail")
	}

	// Directory entries count toward MaxEntries.
	dirTar := buildTestTarBytes(t, func(tw *tar.Writer) {
		_ = tw.WriteHeader(&tar.Header{Name: "a/", Mode: 0o755, Typeflag: tar.TypeDir})
		_ = tw.WriteHeader(&tar.Header{Name: "b/", Mode: 0o755, Typeflag: tar.TypeDir})
	})
	if err := ExtractTar(bytes.NewReader(dirTar), t.TempDir(), Options{MaxEntries: 1}); err == nil {
		t.Fatal("expected directory count to enforce MaxEntries")
	}

	// Skipped tar entries still count toward MaxDecodedBytes.
	bigSkipped := buildTestTarBytes(t, func(tw *tar.Writer) {
		body := bytes.Repeat([]byte("A"), 4096)
		_ = tw.WriteHeader(&tar.Header{Name: "skip.bin", Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg})
		_, _ = tw.Write(body)
		_ = tw.WriteHeader(&tar.Header{Name: "keep.txt", Mode: 0o644, Size: 2, Typeflag: tar.TypeReg})
		_, _ = tw.Write([]byte("ok"))
	})
	if err := ExtractTar(bytes.NewReader(bigSkipped), t.TempDir(), Options{
		MaxDecodedBytes: 2048,
		Filter: func(cleanName string, _ os.FileInfo) (string, bool, error) {
			return "", cleanName == "keep.txt", nil
		},
	}); err == nil {
		t.Fatal("expected skipped tar entry to hit MaxDecodedBytes")
	}

	// Symlink disabled by default; enabled works with copy fallback on Windows.
	safeLinkTar := buildTestTarBytes(t, func(tw *tar.Writer) {
		body := []byte("runtime-bin")
		_ = tw.WriteHeader(&tar.Header{Name: "bin/app", Mode: 0o755, Size: int64(len(body)), Typeflag: tar.TypeReg})
		_, _ = tw.Write(body)
		_ = tw.WriteHeader(&tar.Header{Name: "bin/app-link", Typeflag: tar.TypeSymlink, Linkname: "app"})
	})
	if err := ExtractTar(bytes.NewReader(safeLinkTar), t.TempDir(), Options{}); err == nil {
		t.Fatal("expected symlink tar to fail when AllowSymlinks=false")
	}

	dst := t.TempDir()
	if err := ExtractTar(bytes.NewReader(safeLinkTar), dst, Options{AllowSymlinks: true}); err != nil {
		t.Fatalf("ExtractTar with AllowSymlinks=true failed: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(dst, "bin", "app-link"))
	if err != nil || string(got) != "runtime-bin" {
		t.Fatalf("symlink/copy fallback content = %q, err = %v", string(got), err)
	}

	// Hardlink to a pre-existing file (not extracted by this archive) must be rejected.
	preDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(preDir, "preexisting.txt"), []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	preLinkTar := buildTestTarBytes(t, func(tw *tar.Writer) {
		_ = tw.WriteHeader(&tar.Header{Name: "stolen.txt", Typeflag: tar.TypeLink, Linkname: "preexisting.txt"})
	})
	if err := ExtractTar(bytes.NewReader(preLinkTar), preDir, Options{AllowHardlinks: true}); err == nil {
		t.Fatal("expected hardlink to pre-existing file to fail")
	}

	// Trailing data past tar EOF must count against MaxDecodedBytes.
	smallTar := buildTestTarBytes(t, func(tw *tar.Writer) {
		_ = tw.WriteHeader(&tar.Header{Name: "a.txt", Mode: 0o644, Size: 1, Typeflag: tar.TypeReg})
		_, _ = tw.Write([]byte("x"))
	})
	withTrailing := append(append([]byte(nil), smallTar...), bytes.Repeat([]byte{0}, 8192)...)
	if err := ExtractTar(bytes.NewReader(withTrailing), t.TempDir(), Options{MaxDecodedBytes: 4096}); err == nil {
		t.Fatal("expected trailing data past tar EOF to exceed MaxDecodedBytes")
	}
}

func TestExtractTarChainedAndForwardSymlinkEscapeRejected(t *testing.T) {
	// Symlink chain where non-cleanable `..` traverses a preceding symlink to escape root:
	// a/b/link -> .. (resolves to a), then a/b/escape -> link/../../etc/passwd.
	chainedEscape := buildTestTarBytes(t, func(tw *tar.Writer) {
		_ = tw.WriteHeader(&tar.Header{Name: "a/b/link", Typeflag: tar.TypeSymlink, Linkname: ".."})
		_ = tw.WriteHeader(&tar.Header{Name: "a/b/escape", Typeflag: tar.TypeSymlink, Linkname: "link/../../etc/passwd"})
	})
	if err := ExtractTar(bytes.NewReader(chainedEscape), t.TempDir(), Options{AllowSymlinks: true}); err == nil {
		t.Fatal("expected chained symlink escape to fail")
	}

	// Same escape in reverse (forward-referencing) order: escape is created before link.
	forwardEscape := buildTestTarBytes(t, func(tw *tar.Writer) {
		_ = tw.WriteHeader(&tar.Header{Name: "a/b/escape", Typeflag: tar.TypeSymlink, Linkname: "link/../../etc/passwd"})
		_ = tw.WriteHeader(&tar.Header{Name: "a/b/link", Typeflag: tar.TypeSymlink, Linkname: ".."})
	})
	if err := ExtractTar(bytes.NewReader(forwardEscape), t.TempDir(), Options{AllowSymlinks: true}); err == nil {
		t.Fatal("expected forward-referencing symlink escape to fail")
	}

	// Direct validator check independent of OS symlink creation privileges:
	// verify a/b/link -> .. followed by link/../../etc/passwd escapes root even
	// if Windows lacks SeCreateSymbolicLinkPrivilege in ExtractTar.
	rootDir := t.TempDir()
	root, err := os.OpenRoot(rootDir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if _, _, err := validateRelativeSymlink(root, "sub/link", "../../escape", nil); err == nil {
		t.Fatal("expected validateRelativeSymlink to reject root escape")
	}
	if _, _, err := validateRelativeSymlink(root, "sub/link", "CON .txt", nil); err == nil {
		t.Fatal("expected validateRelativeSymlink to reject Windows reserved device name")
	}
	if _, _, err := validateRelativeSymlink(root, "sub/link", `a\b/../../escape`, nil); err == nil {
		t.Fatal("expected validateRelativeSymlink to reject backslash in symlink target")
	}
	// Exceeding the per-resolve segment limit must fail fast.
	longTarget := strings.Repeat("a/b/../", 160) + "leaf"
	if _, _, err := validateRelativeSymlink(root, "sub/link", longTarget, nil); err == nil {
		t.Fatal("expected validateRelativeSymlink to reject excessive segment traversal")
	}

	// Mid-stream failure after creating a symlink must clean up all unverified symlinks.
	abortedDst := t.TempDir()
	canSymlink := os.Symlink("target", filepath.Join(t.TempDir(), "probe")) == nil
	if canSymlink {
		abortedTar := buildTestTarBytes(t, func(tw *tar.Writer) {
			_ = tw.WriteHeader(&tar.Header{Name: "a/b/escape", Typeflag: tar.TypeSymlink, Linkname: "link/../../etc/passwd"})
			_ = tw.WriteHeader(&tar.Header{Name: "a/b/link", Typeflag: tar.TypeSymlink, Linkname: ".."})
			_ = tw.WriteHeader(&tar.Header{Name: "trigger.txt", Mode: 0o644, Size: 1, Typeflag: tar.TypeReg})
			_, _ = tw.Write([]byte("x"))
		})
		err := ExtractTar(bytes.NewReader(abortedTar), abortedDst, Options{AllowSymlinks: true, MaxEntries: 2})
		if err == nil || !strings.Contains(err.Error(), "maximum entry count") {
			t.Fatalf("expected aborted tar to fail on MaxEntries, got: %v", err)
		}
		if _, err := os.Lstat(filepath.Join(abortedDst, "a", "b", "escape")); !os.IsNotExist(err) {
			t.Fatalf("expected unverified symlink a/b/escape to be cleaned up on early failure, got err=%v", err)
		}
		if _, err := os.Lstat(filepath.Join(abortedDst, "a", "b", "link")); !os.IsNotExist(err) {
			t.Fatalf("expected unverified symlink a/b/link to be cleaned up on early failure, got err=%v", err)
		}
	}
}

func TestExtractTarPhysicalPAXHeadersCountAgainstMaxEntries(t *testing.T) {
	// Write 3 physical PAX headers (via PAXRecords) plus 1 regular file = 4 physical headers;
	// even though tar.Reader.Next() returns only 1 entry, MaxEntries=2 must reject it.
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	_ = tw.WriteHeader(&tar.Header{
		Name:       "a.txt",
		Mode:       0o644,
		Size:       1,
		Typeflag:   tar.TypeReg,
		Format:     tar.FormatPAX,
		PAXRecords: map[string]string{"comment": "pax-1"},
	})
	_, _ = tw.Write([]byte("1"))
	_ = tw.WriteHeader(&tar.Header{
		Name:       "b.txt",
		Mode:       0o644,
		Size:       1,
		Typeflag:   tar.TypeReg,
		Format:     tar.FormatPAX,
		PAXRecords: map[string]string{"comment": "pax-2"},
	})
	_, _ = tw.Write([]byte("2"))
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	err := ExtractTar(bytes.NewReader(buf.Bytes()), t.TempDir(), Options{MaxEntries: 2})
	if err == nil || !strings.Contains(err.Error(), "maximum entry count") {
		t.Fatalf("expected PAX metadata headers + regular entry to exceed MaxEntries=2, got: %v", err)
	}
	// With MaxEntries=4 (2 PAX headers + 2 regular headers), extraction succeeds.
	if err := ExtractTar(bytes.NewReader(buf.Bytes()), t.TempDir(), Options{MaxEntries: 4}); err != nil {
		t.Fatalf("expected PAX tar with 4 physical headers to succeed under MaxEntries=4: %v", err)
	}
}

func TestExtractZipCentralDirPreCheckRejectsHugeDeclaredCount(t *testing.T) {
	// Build a minimal synthetic ZIP EOCD declaring 50000 entries (no real entries),
	// verifying checkZipCentralDirBudget rejects before zip.NewReader allocates []*zip.File.
	var eocd [22]byte
	binary.LittleEndian.PutUint32(eocd[0:4], zipEOCDSig)
	binary.LittleEndian.PutUint16(eocd[8:10], 50000)
	binary.LittleEndian.PutUint16(eocd[10:12], 50000)
	binary.LittleEndian.PutUint32(eocd[12:16], 100)
	p := filepath.Join(t.TempDir(), "fake-huge.zip")
	if err := os.WriteFile(p, eocd[:], 0o644); err != nil {
		t.Fatal(err)
	}
	err := ExtractZip(p, t.TempDir(), Options{MaxEntries: 100})
	if err == nil || !strings.Contains(err.Error(), "maximum entry count") {
		t.Fatalf("expected EOCD pre-check to reject declared 50000 entries, got: %v", err)
	}
}

func TestExtractRegularOverwritePreservesExternalHardlink(t *testing.T) {
	outsideDir := t.TempDir()
	outsideFile := filepath.Join(outsideDir, "shared.txt")
	if err := os.WriteFile(outsideFile, []byte("original-outside"), 0o644); err != nil {
		t.Fatal(err)
	}
	destDir := t.TempDir()
	insideHardlink := filepath.Join(destDir, "target.txt")
	if err := os.Link(outsideFile, insideHardlink); err != nil {
		t.Skipf("hardlinks unavailable: %v", err)
	}
	tarBytes := buildTestTarBytes(t, func(tw *tar.Writer) {
		body := []byte("overwritten-inside")
		_ = tw.WriteHeader(&tar.Header{Name: "target.txt", Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg})
		_, _ = tw.Write(body)
	})
	if err := ExtractTar(bytes.NewReader(tarBytes), destDir, Options{}); err != nil {
		t.Fatalf("ExtractTar overwrite failed: %v", err)
	}
	gotOutside, err := os.ReadFile(outsideFile)
	if err != nil || string(gotOutside) != "original-outside" {
		t.Fatalf("external hardlink was mutated: (%q, %v), want original-outside", string(gotOutside), err)
	}
	gotInside, err := os.ReadFile(insideHardlink)
	if err != nil || string(gotInside) != "overwritten-inside" {
		t.Fatalf("inside target = (%q, %v), want overwritten-inside", string(gotInside), err)
	}
}

func TestValidateSymlinkRejectsWindowsDirectoryJunction(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows directory junction test")
	}
	outsideDir := t.TempDir()
	rootDir := t.TempDir()
	juncPath := filepath.Join(rootDir, "junc")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", juncPath, outsideDir).CombinedOutput(); err != nil {
		t.Skipf("mklink /J unavailable: %v (%s)", err, string(out))
	}
	root, err := os.OpenRoot(rootDir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if _, _, err := validateRelativeSymlink(root, "sub/link", "../junc", nil); err == nil {
		t.Fatal("expected validateRelativeSymlink to reject target ending at Windows directory junction")
	}
	if err := VerifyContainedSymlinks(rootDir); err == nil {
		t.Fatal("expected VerifyContainedSymlinks to reject directory junction inside root")
	}
	if err := VerifyContainedSymlinks(juncPath); err == nil {
		t.Fatal("expected VerifyContainedSymlinks to reject directory junction passed as root")
	}
	if err := VerifyContainedSymlinks(juncPath + string(os.PathSeparator)); err == nil {
		t.Fatal("expected VerifyContainedSymlinks to reject trailing-separator directory junction root")
	}
}

func TestExtractZipCentralDirWalkRejectsSpoofedEOCDCountAndSize(t *testing.T) {
	// Build a real 4-entry zip, then tamper BOTH EOCD totalEntries (down to 1)
	// AND EOCD cdSize (down to 46 bytes) so only an unbounded Central Directory
	// walk catches MaxEntries=2 before zip.NewReader allocates []*zip.File.
	z := buildTestZip(t, []struct {
		name string
		body []byte
		mode os.FileMode
	}{
		{name: "1.txt", body: []byte("1")},
		{name: "2.txt", body: []byte("2")},
		{name: "3.txt", body: []byte("3")},
		{name: "4.txt", body: []byte("4")},
	})
	raw, err := os.ReadFile(z)
	if err != nil {
		t.Fatal(err)
	}
	eocdOff := bytes.LastIndex(raw, []byte{'P', 'K', 5, 6})
	if eocdOff < 0 {
		t.Fatal("EOCD not found in test zip")
	}
	binary.LittleEndian.PutUint16(raw[eocdOff+8:eocdOff+10], 1)
	binary.LittleEndian.PutUint16(raw[eocdOff+10:eocdOff+12], 1)
	binary.LittleEndian.PutUint32(raw[eocdOff+12:eocdOff+16], 46)
	if err := os.WriteFile(z, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := ExtractZip(z, t.TempDir(), Options{MaxEntries: 2}); err == nil || !strings.Contains(err.Error(), "maximum entry count") {
		t.Fatalf("expected Central Directory walk to reject spoofed EOCD count+size with 4 actual entries, got: %v", err)
	}
}

func TestTarBlockRoundUpRejectsInt64Overflow(t *testing.T) {
	if _, err := roundUpTarBlock(math.MaxInt64); err == nil {
		t.Fatal("expected roundUpTarBlock(MaxInt64) to return overflow error instead of wrapping negative")
	}
	if _, err := roundUpTarBlock(math.MaxInt64 - 10); err == nil {
		t.Fatal("expected roundUpTarBlock(MaxInt64-10) to return overflow error")
	}
	if got, err := parseTarHeaderSize([]byte(" 000012\x00999 ")); err != nil || got != 0o12 {
		t.Fatalf("parseTarHeaderSize with embedded NUL = (%d, %v), want (10, nil)", got, err)
	}
}

func TestExtractTarOverwriteOneHardlinkPreservesSiblingName(t *testing.T) {
	tarBytes := buildTestTarBytes(t, func(tw *tar.Writer) {
		_ = tw.WriteHeader(&tar.Header{Name: "a.txt", Mode: 0o644, Size: 3, Typeflag: tar.TypeReg})
		_, _ = tw.Write([]byte("old"))
		_ = tw.WriteHeader(&tar.Header{Name: "b.txt", Typeflag: tar.TypeLink, Linkname: "a.txt"})
		_ = tw.WriteHeader(&tar.Header{Name: "a.txt", Mode: 0o644, Size: 3, Typeflag: tar.TypeReg})
		_, _ = tw.Write([]byte("new"))
		_ = tw.WriteHeader(&tar.Header{Name: "c.txt", Typeflag: tar.TypeLink, Linkname: "b.txt"})
	})
	dst := t.TempDir()
	if err := ExtractTar(bytes.NewReader(tarBytes), dst, Options{AllowHardlinks: true}); err != nil {
		t.Fatalf("ExtractTar failed when linking sibling hardlink after overwriting original name: %v", err)
	}
	gotA, _ := os.ReadFile(filepath.Join(dst, "a.txt"))
	gotC, _ := os.ReadFile(filepath.Join(dst, "c.txt"))
	if string(gotA) != "new" || string(gotC) != "old" {
		t.Fatalf("got a=%q c=%q, want a=new c=old", string(gotA), string(gotC))
	}
}
