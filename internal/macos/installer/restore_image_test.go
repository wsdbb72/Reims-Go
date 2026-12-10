package installer

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Nwflower/reims-go/internal/macos/applevz"
)

func TestRestoreCacheDownloadValidatesBeforePublishing(t *testing.T) {
	const name = "UniversalMac_27.2.1_26B131_Restore.ipsw"
	const body = "local test fixture, not an Apple image"
	sum := fmt.Sprintf("%x", sha256.Sum256([]byte(body)))
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", fmt.Sprint(len(body)))
		w.Header().Set("x-amz-meta-digest-sha256", sum)
		w.Header().Set("ETag", `"mock"`)
		if r.Method != http.MethodHead {
			fmt.Fprint(w, body)
		}
	}))
	defer server.Close()
	meta, err := restoreHeader(t.Context(), server.Client(), server.URL)
	if err != nil || meta.digest != sum || meta.size != int64(len(body)) {
		t.Fatalf("HEAD metadata: %+v, %v", meta, err)
	}
	cache := RestoreCache{Dir: filepath.Join(t.TempDir(), "restore")}
	for _, valid := range []bool{false, true} {
		r := Release{Build: "26B131", Version: "27.2.1", URL: server.URL, Size: meta.size, Digest: meta.digest}
		if !valid {
			r.Digest = fmt.Sprintf("%064d", 0)
		}
		var inspected bool
		_, err := cache.download(t.Context(), r, name, server.Client(), func(_ context.Context, path string) (applevz.RestoreImage, error) {
			inspected = true
			if filepath.Ext(path) != ".ipsw" {
				t.Errorf("staged image must end in .ipsw: %s", path)
			}
			return applevz.RestoreImage{Version: r.Version, Build: r.Build}, nil
		}, nil)
		if (err == nil) != valid || inspected != valid {
			t.Fatalf("download valid=%t, inspected=%t: %v", valid, inspected, err)
		}
		list, err := cache.List()
		if err != nil || len(list) != map[bool]int{true: 1, false: 0}[valid] {
			t.Fatalf("cache valid=%t: %+v %v", valid, list, err)
		}
		if valid && (list[0].Kind != RestoreKind || list[0].Path != filepath.Join(cache.Dir, name) || list[0].Partial) {
			t.Fatalf("cached image: %+v", list[0])
		}
	}
	if err := cache.Delete(t.Context(), "../"+name); err == nil {
		t.Fatal("allowed deletion outside cache")
	}
	if err := cache.Delete(t.Context(), name); err != nil {
		t.Fatal(err)
	}
	part := filepath.Join(cache.Dir, "UniversalMac_27.2.1_26B131_Restore.part.ipsw")
	if err := os.WriteFile(part, []byte("partial"), 0o600); err != nil {
		t.Fatal(err)
	}
	list, err := cache.List()
	if err != nil || len(list) != 1 || !list[0].Partial || list[0].Path != "" || list[0].Version != "27.2.1" {
		t.Fatalf("unsafe partial exposed: %+v %v", list, err)
	}
}

func TestRestoreCacheRetriesInspectionAgainstCompletePart(t *testing.T) {
	const name = "UniversalMac_27.2.1_26B131_Restore.ipsw"
	const body = "local fixture, not an Apple image"
	const tag = `"stable"`
	exact := fmt.Sprintf("bytes=%d-", len(body))
	for _, tc := range []struct {
		name       string
		inspectErr error
		image      applevz.RestoreImage
	}{
		{name: "nested timeout", inspectErr: fmt.Errorf("Nivfold inspect: %w", context.DeadlineExceeded)},
		{name: "process error", inspectErr: errors.New("Nivfold inspect: exit status 1")},
		{name: "decode error", inspectErr: fmt.Errorf("decode Nivfold restore image metadata: %w", &json.SyntaxError{})},
		{name: "incompatible response", inspectErr: errors.New("Nivfold inspect: no supported configuration on this host")},
		{name: "incomplete metadata", image: applevz.RestoreImage{Version: "27.2.1"}},
		{name: "malformed metadata", image: applevz.RestoreImage{Version: "unknown", Build: "26B131"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var requests []string
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("ETag", tag)
				requested := r.Header.Get("Range")
				requests = append(requests, requested)
				if requested != "" {
					if r.Header.Get("If-Range") != tag {
						t.Errorf("If-Range = %q, want %q", r.Header.Get("If-Range"), tag)
					}
					w.Header().Set("Content-Range", fmt.Sprintf("bytes */%d", len(body)))
					w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
					return
				}
				fmt.Fprint(w, body)
			}))
			defer server.Close()
			cache := RestoreCache{Dir: filepath.Join(t.TempDir(), "restore")}
			r := Release{Build: "26B131", Version: "27.2.1", URL: server.URL, Size: int64(len(body)), Digest: fmt.Sprintf("%x", sha256.Sum256([]byte(body)))}
			part := filepath.Join(cache.Dir, strings.TrimSuffix(name, ".ipsw")+".part.ipsw")
			final := filepath.Join(cache.Dir, name)
			result, err := cache.download(t.Context(), r, name, server.Client(), func(context.Context, string) (applevz.RestoreImage, error) {
				return tc.image, tc.inspectErr
			}, nil)
			if result != nil || err == nil || tc.inspectErr != nil && !errors.Is(err, tc.inspectErr) {
				t.Fatalf("failed inspect result = %+v, error = %v (wanted failure %v)", result, err, tc.inspectErr)
			}
			for file, want := range map[string]string{part: body, part + ".etag": tag} {
				if got, err := os.ReadFile(file); err != nil || string(got) != want {
					t.Fatalf("resumable file %s = %q, %v; want %q", file, got, err, want)
				}
			}
			if _, err := os.Stat(final); !os.IsNotExist(err) {
				t.Fatalf("published after failed inspection: %v", err)
			}
			inspected := false
			result, err = cache.download(t.Context(), r, name, server.Client(), func(_ context.Context, path string) (applevz.RestoreImage, error) {
				inspected = true
				if path != part {
					t.Errorf("inspection path = %q, want %q", path, part)
				}
				return applevz.RestoreImage{Version: r.Version, Build: r.Build}, nil
			}, nil)
			if err != nil || result == nil || result.Image != final || !inspected {
				t.Fatalf("retry result = %+v, inspected = %t, error = %v", result, inspected, err)
			}
			if want := []string{"", exact}; !slices.Equal(requests, want) {
				t.Fatalf("requests = %q, want %q", requests, want)
			}
			if got, err := os.ReadFile(final); err != nil || string(got) != body {
				t.Fatalf("final = %q, %v", got, err)
			}
		})
	}
}

func TestRestoreCacheDiscardsConfirmedBadCompletePart(t *testing.T) {
	const name = "UniversalMac_27.2.1_26B131_Restore.ipsw"
	const body = "local fixture, not an Apple image"
	const tag = `"stable"`
	goodDigest := fmt.Sprintf("%x", sha256.Sum256([]byte(body)))
	for _, tc := range []struct {
		name, digest  string
		size          int64
		image         applevz.RestoreImage
		wantInspected bool
	}{
		{"size", goodDigest, int64(len(body) + 1), applevz.RestoreImage{}, false},
		{"digest", strings.Repeat("0", 64), int64(len(body)), applevz.RestoreImage{}, false},
		{"version", goodDigest, int64(len(body)), applevz.RestoreImage{Version: "27.2.2", Build: "26B131"}, true},
		{"build", goodDigest, int64(len(body)), applevz.RestoreImage{Version: "27.2.1", Build: "26B132"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var requests []string
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests = append(requests, r.Header.Get("Range"))
				w.Header().Set("ETag", tag)
				w.Header().Set("Content-Range", fmt.Sprintf("bytes */%d", len(body)))
				w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
			}))
			defer server.Close()
			cache := RestoreCache{Dir: t.TempDir()}
			part := filepath.Join(cache.Dir, strings.TrimSuffix(name, ".ipsw")+".part.ipsw")
			for file, data := range map[string]string{part: body, part + ".etag": tag} {
				if err := os.WriteFile(file, []byte(data), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			r := Release{Build: "26B131", Version: "27.2.1", URL: server.URL, Size: tc.size, Digest: tc.digest}
			inspected := false
			result, err := cache.download(t.Context(), r, name, server.Client(), func(context.Context, string) (applevz.RestoreImage, error) {
				inspected = true
				return tc.image, nil
			}, nil)
			if result != nil || err == nil || inspected != tc.wantInspected {
				t.Fatalf("result = %+v, inspected = %t, error = %v", result, inspected, err)
			}
			if want := []string{fmt.Sprintf("bytes=%d-", len(body))}; !slices.Equal(requests, want) {
				t.Fatalf("requests = %q, want %q", requests, want)
			}
			for _, file := range []string{part, part + ".etag", filepath.Join(cache.Dir, name)} {
				if _, err := os.Stat(file); !os.IsNotExist(err) {
					t.Fatalf("invalid download left %s: %v", file, err)
				}
			}
		})
	}
}

func TestRestoreCatalogRejectsUntrustedURLs(t *testing.T) {
	const name = "UniversalMac_27.2.1_26B131_Restore.ipsw"
	for _, tc := range []struct {
		base  string
		valid bool
	}{
		{"https://updates.cdn-apple.com/catalog/", true}, {"https://updates.apple.com/", true},
		{"http://updates.apple.com/", false}, {"https://updates.apple.com.evil.example/", false},
		{"https://other.example@updates.apple.com/", false}, {"https://updates.apple.com:9443/", false},
	} {
		r := Release{Version: "27.2.1", Build: "26B131", URL: tc.base + name}
		if _, err := restoreFilename(r); (err == nil) != tc.valid {
			t.Errorf("catalog source %s: %v", tc.base, err)
		}
		r.Build = "26B132"
		if _, err := restoreFilename(r); err == nil {
			t.Fatalf("catalog source accepted a mismatching build: %+v", r)
		}
	}
}

func TestRestoreHTTPClientUsesProxyAndPreservesCDNGuards(t *testing.T) {
	c := restoreHTTPClient()
	tr, ok := c.Transport.(*http.Transport)
	if !ok || tr == nil {
		t.Fatalf("Transport = %T, want *http.Transport", c.Transport)
	}
	if tr.Proxy == nil {
		t.Fatal("restoreHTTPClient must configure proxy resolution")
	}
	if !tr.DisableCompression {
		t.Fatal("restoreHTTPClient must disable transparent compression for resume/digest stability")
	}
	if tr.ResponseHeaderTimeout != 30*time.Second {
		t.Fatalf("ResponseHeaderTimeout = %v, want 30s", tr.ResponseHeaderTimeout)
	}
	req1, _ := http.NewRequest(http.MethodGet, "https://updates.cdn-apple.com/a/UniversalMac_27.2.1_26B131_Restore.ipsw", nil)
	reqSame, _ := http.NewRequest(http.MethodGet, "https://updates.apple.com/b/UniversalMac_27.2.1_26B131_Restore.ipsw", nil)
	reqDiff, _ := http.NewRequest(http.MethodGet, "https://updates.apple.com/b/Other.ipsw", nil)
	if err := c.CheckRedirect(reqSame, []*http.Request{req1}); err != nil {
		t.Fatalf("expected same-filename Apple CDN redirect to succeed: %v", err)
	}
	if err := c.CheckRedirect(reqDiff, []*http.Request{req1}); err == nil {
		t.Fatal("expected different-filename redirect to be rejected")
	}
}
