package installer

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/Nwflower/reims-go/internal/config"
	"github.com/Nwflower/reims-go/internal/fetch"
	"github.com/Nwflower/reims-go/internal/filelock"
	"github.com/Nwflower/reims-go/internal/macos/applevz"
	"github.com/Nwflower/reims-go/internal/netproxy"
)

// RestoreKind is the installer task/cache kind for Apple Silicon guests.
const RestoreKind = "ipsw"
const maxRestoreBytes int64 = 64 << 30

var restoreNamePattern = regexp.MustCompile(`^UniversalMac_([0-9]{1,3}\.[0-9]{1,3}(?:\.[0-9]{1,3})?)_([0-9]{1,4}[A-Z][0-9]{1,8}[a-z]?)_Restore\.ipsw$`)

// RestoreDir keeps native images separate from reims-ctl installers.
func RestoreDir(cfg *config.Config) string { return filepath.Join(cfg.ImagesDir(), "apple-restore") }

func LatestRestore(ctx context.Context) (Release, error) {
	image, err := applevz.New(applevz.Options{}).LatestRestoreImage(ctx)
	if err != nil {
		return Release{}, err
	}
	r := Release{Title: "macOS " + image.Version, Version: image.Version, Build: image.Build, URL: image.URL}
	if _, err := restoreFilename(r); err != nil {
		return Release{}, err
	}
	// Metadata only: the CDN may omit Content-Length or decline HEAD.
	if meta, err := restoreHeader(ctx, restoreHTTPClient(), r.URL); err == nil {
		r.Size = meta.size
	}
	return r, nil
}

func restoreImageName(version, build string) string {
	return "UniversalMac_" + version + "_" + build + "_Restore.ipsw"
}

func restoreFilename(r Release) (string, error) {
	u, err := url.Parse(r.URL)
	name := restoreImageName(r.Version, r.Build)
	if err != nil || !appleRestoreURL(u) || !restoreNamePattern.MatchString(name) || path.Base(u.Path) != name {
		return "", errors.New("Apple restore catalog returned an invalid image")
	}
	return name, nil
}

func appleRestoreURL(u *url.URL) bool {
	if u == nil || u.Scheme != "https" || u.User != nil || u.Fragment != "" ||
		(u.Port() != "" && u.Port() != "443") {
		return false
	}
	return strings.EqualFold(u.Hostname(), "updates.cdn-apple.com") || strings.EqualFold(u.Hostname(), "updates.apple.com")
}

type RestoreCache struct{ Dir string }

func (c RestoreCache) List() ([]Cached, error) {
	cacheDir, err := c.cacheDir(false)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(cacheDir)
	if err != nil {
		return nil, err
	}
	var out []Cached
	for _, e := range entries {
		if !e.Type().IsRegular() {
			continue
		}
		name := e.Name()
		base, partial := strings.CutSuffix(name, ".part.ipsw")
		if partial {
			base += ".ipsw"
		}
		parts := restoreNamePattern.FindStringSubmatch(base)
		if parts == nil {
			continue
		}
		info, err := e.Info()
		if err != nil || info.Size() <= 0 {
			continue
		}
		item := Cached{Name: name, Kind: RestoreKind, Partial: partial, Title: "macOS " + parts[1], Version: parts[1], Build: parts[2], Bytes: info.Size()}
		if !partial {
			item.Path = filepath.Join(cacheDir, name)
		}
		out = append(out, item)
	}
	return out, nil
}

func (c RestoreCache) Delete(ctx context.Context, name string) error {
	base, partial := strings.CutSuffix(name, ".part.ipsw")
	if partial {
		base += ".ipsw"
	}
	if !restoreNamePattern.MatchString(base) {
		return errors.New("not a cached restore image name")
	}
	dir, err := c.cacheDir(false)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 300*time.Millisecond)
	defer cancel()
	release, err := lockRestoreCache(ctx, dir)
	if err != nil {
		return fmt.Errorf("restore image cache is busy: %w", err)
	}
	defer release()
	file := filepath.Join(dir, name)
	info, err := os.Lstat(file)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return errors.New("restore image cache entry is not a regular file")
	}
	if err := os.Remove(file); err != nil {
		return err
	}
	if partial {
		if err := os.Remove(file + ".etag"); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

func (c RestoreCache) Download(ctx context.Context, r Release, onUpdate func(Update)) (*Result, error) {
	name, err := restoreFilename(r)
	if err != nil {
		return nil, err
	}
	client := restoreHTTPClient()
	if meta, err := restoreHeader(ctx, client, r.URL); err == nil {
		r.Size, r.Digest = meta.size, meta.digest
	}
	if r.Size > maxRestoreBytes {
		return nil, errors.New("Apple restore image exceeds the download size limit")
	}
	inspect := applevz.New(applevz.Options{}).InspectRestoreImage
	return c.download(ctx, r, name, client, inspect, onUpdate)
}

func (c RestoreCache) download(ctx context.Context, r Release, name string, client *http.Client,
	inspect func(context.Context, string) (applevz.RestoreImage, error), onUpdate func(Update)) (*Result, error) {
	dir, err := c.cacheDir(true)
	if err != nil {
		return nil, err
	}
	if onUpdate == nil {
		onUpdate = func(Update) {}
	}
	onUpdate(Update{Kind: KindNote, Message: WaitingNote})
	release, err := lockRestoreCache(ctx, dir)
	if err != nil {
		return nil, err
	}
	defer release()
	onUpdate(Update{Kind: KindStep, Message: "Downloading macOS " + r.Version + " restore image", Percent: -1})
	final := filepath.Join(dir, name)
	part := filepath.Join(dir, strings.TrimSuffix(name, ".ipsw")+".part.ipsw")
	err = fetch.ResumeValidated(ctx, client, r.URL, final, part, maxRestoreBytes, func(done, total int64) {
		onUpdate(Update{Kind: KindProgress, Done: done, Total: total, Percent: float64(done) * 100 / float64(total)})
	}, func(ctx context.Context, file string) error {
		onUpdate(Update{Kind: KindStep, Message: "Checking macOS restore image", Percent: -1})
		if err := verifyRestoreFile(ctx, file, r.Size, r.Digest); err != nil {
			return err
		}
		image, err := inspect(ctx, file)
		if err != nil {
			return err
		}
		if !restoreNamePattern.MatchString(restoreImageName(image.Version, image.Build)) {
			return errors.New("Nivfold returned invalid or incomplete restore image metadata")
		}
		if image.Version != r.Version || image.Build != r.Build {
			return &fetch.InvalidDownloadError{Err: errors.New("downloaded restore image does not match the Apple catalog")}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &Result{Image: final, Version: r.Version, Build: r.Build}, nil
}

type restoreHeaders struct {
	size   int64
	digest string
}

func restoreHeader(ctx context.Context, client *http.Client, rawURL string) (restoreHeaders, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, rawURL, nil)
	if err != nil {
		return restoreHeaders{}, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return restoreHeaders{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return restoreHeaders{}, fmt.Errorf("Apple restore metadata: HTTP %d", resp.StatusCode)
	}
	meta := restoreHeaders{size: max(0, resp.ContentLength)}
	if digest := resp.Header.Get("x-amz-meta-digest-sha256"); digest != "" {
		if decoded, err := hex.DecodeString(digest); err == nil && len(decoded) == sha256.Size {
			meta.digest = strings.ToLower(digest)
		}
	}
	return meta, nil
}

func verifyRestoreFile(ctx context.Context, path string, size int64, digest string) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return err
	}
	if size > 0 && info.Size() != size {
		return &fetch.InvalidDownloadError{Err: errors.New("restore image size does not match Apple's download metadata")}
	}
	if digest == "" {
		return nil
	}
	h := sha256.New()
	buf := make([]byte, 1<<20)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		n, err := file.Read(buf)
		h.Write(buf[:n])
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
	}
	if hex.EncodeToString(h.Sum(nil)) != digest {
		return &fetch.InvalidDownloadError{Err: errors.New("restore image SHA-256 does not match Apple's download metadata")}
	}
	return nil
}

func restoreHTTPClient() *http.Client {
	transport := netproxy.NewTransport()
	transport.DisableCompression = true
	transport.ResponseHeaderTimeout = 30 * time.Second
	return &http.Client{Transport: transport, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 || !appleRestoreURL(req.URL) || path.Base(req.URL.Path) != path.Base(via[0].URL.Path) {
			return errors.New("unexpected redirect while downloading Apple restore image")
		}
		return nil
	}}
}

func (c RestoreCache) cacheDir(create bool) (string, error) {
	if !filepath.IsAbs(c.Dir) {
		return "", errors.New("restore images need an absolute data directory")
	}
	if create {
		if err := os.MkdirAll(c.Dir, 0o700); err != nil {
			return "", err
		}
	}
	info, err := os.Lstat(c.Dir)
	if err != nil {
		return "", err
	}
	if !info.IsDir() {
		return "", errors.New("restore image cache is not a directory")
	}
	return c.Dir, nil
}

func lockRestoreCache(ctx context.Context, dir string) (func(), error) {
	lock := filepath.Join(dir, ".restore.lock")
	if info, err := os.Lstat(lock); err == nil && !info.Mode().IsRegular() {
		return nil, errors.New("restore image cache lock is not a regular file")
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	return filelock.Acquire(ctx, lock, 200*time.Millisecond)
}
