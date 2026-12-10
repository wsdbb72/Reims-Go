package installer

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

//go:embed helper_install.sh
var rawHelperInstallScript string

// HelperInstallScript returns the shell script placed on /Volumes/REIMSHELP.
// It auto-formats a single blank VM disk (>= 30 GB) when no target volume
// exists yet (and prompts/requires --erase before touching any non-blank disk),
// unpacks InstallApp.tar directly with BSD tar (no `installer` or `pkgutil`
// required in macOS Recovery), copies InstallAssistant.pkg as SharedSupport.dmg,
// and launches startosinstall.
func HelperInstallScript() []byte {
	return []byte(strings.ReplaceAll(rawHelperInstallScript, "\r\n", "\n"))
}

// EnsureOfflineHelperImage prepares (or reuses from cache) a small HFS Plus
// helper disk image containing InstallApp.tar + install.sh extracted from an
// offline installer image's InstallAssistant.pkg Payload.
func EnsureOfflineHelperImage(xdgCacheDir, offlineImgPath string) (string, error) {
	info, err := os.Stat(offlineImgPath)
	if err != nil {
		return "", fmt.Errorf("stat offline installer: %w", err)
	}
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s|%d|%d|v4", filepath.Base(offlineImgPath), info.Size(), info.ModTime().UnixNano())))
	key := hex.EncodeToString(sum[:8])
	helperDir := filepath.Join(xdgCacheDir, "reims-go", "offline-helpers")
	helperPath := filepath.Join(helperDir, fmt.Sprintf("reims-helper-%s.img", key))
	if st, err := os.Stat(helperPath); err == nil && st.Size() > 0 {
		return helperPath, nil
	}

	f, err := os.Open(offlineImgPath)
	if err != nil {
		return "", fmt.Errorf("open offline installer: %w", err)
	}
	defer f.Close()

	pkgOff, pkgSize, err := FindFileInHFSPlusImage(f, "InstallAssistant.pkg")
	if err != nil {
		return "", fmt.Errorf("locate InstallAssistant.pkg: %w", err)
	}

	if err := os.MkdirAll(helperDir, 0o755); err != nil {
		return "", err
	}
	tarFile, err := os.CreateTemp(helperDir, "installapp-*.tar")
	if err != nil {
		return "", err
	}
	tarPath := tarFile.Name()
	defer os.Remove(tarPath)

	if err := ExtractPkgPayloadToTar(f, pkgOff, pkgSize, tarFile); err != nil {
		_ = tarFile.Close()
		return "", fmt.Errorf("extract InstallAssistant.pkg payload: %w", err)
	}
	if err := tarFile.Close(); err != nil {
		return "", err
	}
	tarInfo, err := os.Stat(tarPath)
	if err != nil {
		return "", err
	}
	script := HelperInstallScript()

	files := []HFSFile{
		{
			Name: "InstallApp.tar",
			Mode: 0o100644,
			Size: tarInfo.Size(),
			Open: func() (io.ReadCloser, error) { return os.Open(tarPath) },
		},
		{
			Name: "install.sh",
			Mode: 0o100755,
			Size: int64(len(script)),
			Open: func() (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(string(script))), nil },
		},
	}
	if err := BuildHFSPlusDiskImage(helperPath, "REIMSHELP", files); err != nil {
		return "", fmt.Errorf("build helper disk image: %w", err)
	}
	return helperPath, nil
}
