package app

// In-app update: download the new release's Windows executable as a tracked
// task, check it against GitHub's assets[].digest SHA-256, then swap it in and
// restart (internal/selfupdate). Running VMs are separate processes and keep
// running; Guest Tools reconnects once the new window is up.

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/Nwflower/reims-go/internal/cli"
	"github.com/Nwflower/reims-go/internal/fetch"
	"github.com/Nwflower/reims-go/internal/host"
	"github.com/Nwflower/reims-go/internal/i18n"
	"github.com/Nwflower/reims-go/internal/netproxy"
	"github.com/Nwflower/reims-go/internal/selfupdate"
	"github.com/Nwflower/reims-go/internal/version"
	"github.com/Nwflower/reims-go/pkg/archive"
)

// appUpdateTaskKind is the task kind the frontend watches for update host.
const appUpdateTaskKind = "app-update"

// appUpdateReady is the verified download InstallAppUpdate swaps in.
var appUpdateReady struct {
	sync.Mutex
	version string
	path    string
	sha256  string
}

func (a *App) locale() i18n.Locale {
	a.mu.Lock()
	raw := a.cfg.Locale
	a.mu.Unlock()
	return i18n.EffectiveLocale(raw)
}

func (a *App) updateErr(key string, args ...any) error {
	return errors.New(i18n.T(a.locale(), key, args...))
}

func (a *App) updateSupported() error {
	if err := selfupdate.Supported(); err != nil {
		if errors.Is(err, selfupdate.ErrDevBuild) {
			return a.updateErr("err.update_dev_build")
		}
		return err
	}
	return nil
}

func appUpdateDir(dataRoot string) string {
	return filepath.Join(dataRoot, "downloads", "app")
}

// DownloadAppUpdate downloads the newest eligible release on the selected
// update channel in the background and returns the task ID ("app-update",
// subject = the release tag). Canceling keeps the partial file so the next
// download resumes from there.
func (a *App) DownloadAppUpdate() (string, error) {
	if err := a.updateSupported(); err != nil {
		return "", err
	}
	if err := a.requireWritableDataRoot(); err != nil {
		return "", err
	}
	a.mu.Lock()
	dataRoot := a.cfg.DataRoot
	a.mu.Unlock()

	info, err := a.CheckAppUpdate(false)
	if err != nil {
		return "", err
	}
	switch {
	case !info.HasUpdate:
		return "", a.updateErr("err.update_none")
	case info.DownloadURL == "" || info.AssetName == "":
		return "", a.updateErr("err.update_no_asset")
	case info.AssetSHA256 == "":
		return "", a.updateErr("err.update_no_sums")
	}
	for _, t := range tasks.list() {
		if t.Kind == appUpdateTaskKind && t.Status == TaskRunning {
			return t.ID, nil
		}
	}

	a.ensureTaskEmitter()
	ctx, cancel := context.WithCancel(a.baseCtx())
	id := tasks.start(appUpdateTaskKind, info.Latest, "", cancel)
	go func() {
		defer cancel()
		path, sum, err := downloadAppUpdate(ctx, info, appUpdateDir(dataRoot), func(done, total int64) {
			tasks.update(id, host.Update{
				Kind: host.KindProgress, Step: "downloading " + info.AssetName,
				Done: done, Total: total, Percent: percent(done, total),
			})
		})
		switch {
		case err == nil:
			appUpdateReady.Lock()
			appUpdateReady.version, appUpdateReady.path, appUpdateReady.sha256 = info.Latest, path, sum
			appUpdateReady.Unlock()
			a.emitLog("app", fmt.Sprintf("Update %s downloaded and verified (SHA-256 %s)", info.Latest, sum))
			tasks.finish(id, info.Latest, nil)
		case ctx.Err() != nil:
			tasks.finish(id, "", context.Canceled)
		default:
			a.emitLog("app", "Update download error: "+err.Error())
			tasks.finish(id, "", err)
		}
	}()
	return id, nil
}

// downloadAppUpdate fetches info's release asset (.zip or .exe) into dir,
// checks it against GitHub's assets[].digest SHA-256, extracts the executable
// when a .zip archive was downloaded, and returns the executable path and its
// SHA-256 hash.
func downloadAppUpdate(ctx context.Context, info version.UpdateInfo, dir string, onProgress fetch.Progress) (string, string, error) {
	want := strings.ToLower(strings.TrimSpace(info.AssetSHA256))
	if len(want) != 64 {
		return "", "", errors.New("missing or invalid release asset SHA-256 digest")
	}
	client := netproxy.NewClient()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", "", err
	}
	path, err := fetch.Resume(ctx, client, info.DownloadURL, filepath.Join(dir, info.AssetName), info.AssetSize, want, onProgress)
	if err != nil {
		return "", "", err
	}
	if strings.HasSuffix(strings.ToLower(path), ".zip") {
		exePath, exeSum, err := extractAppUpdateZip(path, dir)
		if err != nil {
			return "", "", err
		}
		return exePath, exeSum, nil
	}
	return path, want, nil
}

// extractAppUpdateZip extracts the single Windows executable from a verified
// release .zip into an exclusive staging directory and moves it into dir only
// after extraction succeeds, returning its path and SHA-256 digest.
func extractAppUpdateZip(zipPath, dir string) (string, string, error) {
	const maxUpdateExeBytes = 256 << 20 // 256 MiB safety cap against zip bombs
	stageDir, err := os.MkdirTemp(dir, ".update-extract-*")
	if err != nil {
		return "", "", fmt.Errorf("create update staging dir: %w", err)
	}
	defer os.RemoveAll(stageDir)

	var (
		picked   bool
		staged   string
		baseName string
		destHash string
	)
	err = archive.ExtractZip(zipPath, stageDir, archive.Options{
		MaxEntries:    256,
		MaxFiles:      1,
		MaxFileBytes:  maxUpdateExeBytes,
		MaxTotalBytes: maxUpdateExeBytes,
		FileMode:      0o755,
		Filter: func(cleanName string, _ os.FileInfo) (string, bool, error) {
			if picked || strings.Contains(cleanName, "/") {
				return "", false, nil
			}
			lower := strings.ToLower(cleanName)
			if !strings.HasSuffix(lower, ".exe") || strings.Contains(lower, "-cli-") {
				return "", false, nil
			}
			picked = true
			return cleanName, true, nil
		},
		OnFile: func(relPath string, absPath string, _ int64, sha256Hex string) error {
			baseName = relPath
			staged = absPath
			destHash = sha256Hex
			return nil
		},
	})
	if err != nil {
		return "", "", fmt.Errorf("extract update archive: %w", err)
	}
	if staged == "" {
		return "", "", errors.New("update archive does not contain a Windows executable")
	}
	destPath := filepath.Join(dir, baseName)
	_ = os.Remove(destPath)
	if err := os.Rename(staged, destPath); err != nil {
		return "", "", fmt.Errorf("publish extracted update %s: %w", baseName, err)
	}
	return destPath, destHash, nil
}

// InstallAppUpdate swaps the downloaded update in for the running executable,
// starts it, and quits this window. The new window waits for this process to
// exit before it opens. Running VMs are not touched.
func (a *App) InstallAppUpdate() error {
	if err := a.updateSupported(); err != nil {
		return err
	}
	if err := a.requireWritableDataRoot(); err != nil {
		return err
	}
	appUpdateReady.Lock()
	ver, path, want := appUpdateReady.version, appUpdateReady.path, appUpdateReady.sha256
	appUpdateReady.Unlock()
	if path == "" {
		return a.updateErr("err.update_not_ready")
	}
	// The file sat in the data folder since the download: check it again.
	if got, err := fetch.FileSHA256(path); err != nil || !strings.EqualFold(got, want) {
		appUpdateReady.Lock()
		appUpdateReady.path = ""
		appUpdateReady.Unlock()
		return a.updateErr("err.update_changed")
	}

	exe, err := selfupdate.Executable()
	if err != nil {
		return err
	}
	if err := selfupdate.Writable(filepath.Dir(exe)); err != nil {
		return a.updateErr("err.update_not_writable", filepath.Dir(exe))
	}
	// A file still named after a release takes the new release's name.
	a.mu.Lock()
	channel := version.ChannelStable
	if a.cfg != nil {
		channel = version.NormalizeChannel(a.cfg.AppUpdateChannel)
	}
	a.mu.Unlock()
	target := selfupdate.Target(exe, filepath.Base(path))
	if err := selfupdate.Swap(exe, target, path, version.KeepsPreviousInstall(channel)); err != nil {
		return err
	}
	a.emitLog("app", fmt.Sprintf("Installed update %s at %s; restarting", ver, target))

	a.uiHealth.mu.Lock()
	hidden := a.uiHealth.windowHidden
	a.uiHealth.mu.Unlock()
	args := cli.WindowArgs{Background: hidden, WaitPID: uint32(os.Getpid())}.Args()
	if err := selfupdate.Launch(target, args); err != nil {
		a.emitLog("app", "Could not start the updated Reims-Go: "+err.Error())
		return a.updateErr("err.update_relaunch")
	}
	// Return to the frontend first, then quit for real (not to the tray).
	go func() {
		time.Sleep(300 * time.Millisecond)
		a.QuitApp()
	}()
	return nil
}

// finishAppUpdate runs at startup: on the stable channel it removes what an
// earlier swap left next to the executable and, after an update restart, the
// downloaded installer files. On alpha/dev channels those old executables and
// downloaded installers are preserved for safe manual rollback.
func (a *App) finishAppUpdate() {
	exe, err := selfupdate.Executable()
	if err != nil {
		return
	}
	a.finishAppUpdateWithExe(exe)
}

func (a *App) finishAppUpdateWithExe(exe string) {
	a.mu.Lock()
	dataRoot := ""
	channel := version.ChannelStable
	if a.cfg != nil {
		dataRoot = a.cfg.DataRoot
		channel = version.NormalizeChannel(a.cfg.AppUpdateChannel)
	}
	a.mu.Unlock()

	keepOld := version.KeepsPreviousInstall(channel)
	if keepOld {
		selfupdate.CleanupStaging(exe)
	} else {
		selfupdate.Cleanup(exe)
	}
	if a.launch.WaitPID == 0 {
		return
	}
	if !keepOld && dataRoot != "" && a.dataRootUsable() {
		_ = os.RemoveAll(appUpdateDir(dataRoot))
	}
	if keepOld {
		a.emitLog("app", fmt.Sprintf("Reims-Go updated to %s (%s channel; previous executable and downloaded installers preserved)", version.Version, channel))
	} else {
		a.emitLog("app", "Reims-Go updated to "+version.Version)
	}
}
