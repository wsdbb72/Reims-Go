package installer

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

const (
	// ProvisionVolumeName is the HFS+ volume label mounted at /Volumes/REIMSPROV.
	ProvisionVolumeName = "REIMSPROV"
	// ProvisionImageFilename is the per-VM read-only provisioning disk stored
	// inside the VM directory and securely wiped on finish_install / DeleteVM.
	ProvisionImageFilename        = ".reims-go-provision.img"
	provisionStagedMarkerFilename = ".reims-go-provision-staged"
	provisionWipePendingFilename  = ".reims-go-provision-wipe"
	provisionReadyMarkerFilename  = ".reims-go-provision-ready"
	// ProvisionSerialReadyMarker is written to the serial console on first boot
	// of the installed macOS system by a self-deleting one-shot LaunchDaemon.
	ProvisionSerialReadyMarker = "REIMS_PROVISION_BOOT_OK"
	// InstallPkgUnsupportedMarker is emitted by REIMSHELP/install.sh when
	// startosinstall rejects --installpackage and falls back to plain install.
	InstallPkgUnsupportedMarker = "REIMS_INSTALLPKG_UNSUPPORTED"

	provisionPBKDF2Iterations = 40000
	provisionPBKDF2SaltLen    = 32
	provisionPBKDF2KeyLen     = 128
	provisionUserUID          = 501
	provisionUserGID          = 20
)

var (
	provisionAccountRE = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)
)

// ProvisionGuestToolFile holds one Guest Tools file bundled into REIMSPROV and
// self-contained inside provision.pkg's Scripts archive so first-boot login
// starts Guest Tools without requiring a manual REIMSTOOLS mount.
type ProvisionGuestToolFile struct {
	Name string
	Mode uint32
	Data []byte
}

// ProvisionConfig describes the user-supplied offline first-boot provisioning
// settings. Plaintext Password is only used in memory to derive the macOS
// SALTED-SHA512-PBKDF2 ShadowHashData blob and is never written to disk.
type ProvisionConfig struct {
	FullName    string                   `json:"full_name"`
	AccountName string                   `json:"account_name"`
	Password    string                   `json:"password"`
	Appearance  string                   `json:"appearance,omitempty"` // "auto" | "light" | "dark"
	SLAAccepted bool                     `json:"sla_accepted"`
	GuestTools  []ProvisionGuestToolFile `json:"-"`
}

// ValidateProvisionConfig checks ASCII/safety constraints before building REIMSPROV.
func ValidateProvisionConfig(cfg *ProvisionConfig) error {
	if cfg == nil {
		return errors.New("provision config is nil")
	}
	cfg.FullName = strings.TrimSpace(cfg.FullName)
	cfg.AccountName = strings.ToLower(strings.TrimSpace(cfg.AccountName))
	cfg.Appearance = strings.ToLower(strings.TrimSpace(cfg.Appearance))
	if cfg.Appearance == "" {
		cfg.Appearance = "auto"
	}
	if !cfg.SLAAccepted {
		return errors.New("Apple software license agreement confirmation is required")
	}
	if cfg.FullName == "" || !isPrintableASCII(cfg.FullName) {
		return errors.New("full_name must be non-empty printable ASCII")
	}
	if !provisionAccountRE.MatchString(cfg.AccountName) {
		return errors.New("account_name must match ^[a-z][a-z0-9_-]{0,31}$")
	}
	if len(cfg.Password) < 4 || !isPrintableASCII(cfg.Password) {
		return errors.New("password must be at least 4 printable ASCII characters")
	}
	switch cfg.Appearance {
	case "auto", "light", "dark":
	default:
		return fmt.Errorf("invalid appearance %q (want auto, light, or dark)", cfg.Appearance)
	}
	return nil
}

func isPrintableASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7E {
			return false
		}
	}
	return true
}

// ProvisionImagePath returns the per-VM REIMSPROV image path inside vmDir.
func ProvisionImagePath(vmDir string) string {
	if strings.TrimSpace(vmDir) == "" {
		return ""
	}
	return filepath.Join(vmDir, ProvisionImageFilename)
}

// HasProvisionImage reports whether vmDir currently holds a non-empty REIMSPROV image.
func HasProvisionImage(vmDir string) bool {
	p := ProvisionImagePath(vmDir)
	if p == "" {
		return false
	}
	st, err := os.Stat(p)
	return err == nil && !st.IsDir() && st.Size() > 0
}

func provisionMarkerExists(vmDir, name string) bool {
	if strings.TrimSpace(vmDir) == "" {
		return false
	}
	st, err := os.Stat(filepath.Join(vmDir, name))
	return err == nil && !st.IsDir()
}

func writeProvisionMarker(vmDir, name string) {
	if strings.TrimSpace(vmDir) == "" {
		return
	}
	_ = os.WriteFile(filepath.Join(vmDir, name), []byte("1\n"), 0o600)
}

func removeProvisionMarker(vmDir, name string) {
	if strings.TrimSpace(vmDir) == "" {
		return
	}
	_ = os.Remove(filepath.Join(vmDir, name))
}

// HasProvisionStagedMarker reports whether a freshly staged REIMSPROV image is
// waiting for its first boot (even when the VM has no installer or recovery
// marker yet).
func HasProvisionStagedMarker(vmDir string) bool {
	return provisionMarkerExists(vmDir, provisionStagedMarkerFilename)
}

// ClearProvisionStagedMarker consumes the one-shot staged marker once REIMSPROV
// is attached to a non-installer/non-recovery boot or cleared.
func ClearProvisionStagedMarker(vmDir string) {
	removeProvisionMarker(vmDir, provisionStagedMarkerFilename)
}

// HasProvisionWipePending reports whether a previous SecureRemoveProvisionImage
// could not delete the image (for example because QEMU still held it open on
// Windows) and the next cold start must securely wipe it without re-attaching.
func HasProvisionWipePending(vmDir string) bool {
	return provisionMarkerExists(vmDir, provisionWipePendingFilename)
}

// WriteProvisionReadyMarker records that REIMS_PROVISION_BOOT_OK was observed
// on the serial console so the status persists across reboots and app restarts
// until finish_install completes.
func WriteProvisionReadyMarker(vmDir string) {
	writeProvisionMarker(vmDir, provisionReadyMarkerFilename)
}

// HasProvisionReadyMarker reports whether vmDir has a persisted provision-ready marker.
func HasProvisionReadyMarker(vmDir string) bool {
	return provisionMarkerExists(vmDir, provisionReadyMarkerFilename)
}

// ClearProvisionReadyMarker removes any persisted provision-ready marker.
func ClearProvisionReadyMarker(vmDir string) {
	removeProvisionMarker(vmDir, provisionReadyMarkerFilename)
}

// SecureRemoveProvisionImage overwrites <vmDir>/.reims-go-provision.img with
// zeros and removes it so password hashes and per-VM tokens do not linger after
// finish_install or VM deletion. If removal fails (for example while QEMU holds
// the file open on Windows), a pending-wipe marker is written so the next cold
// start retries wiping and never re-attaches the image.
func SecureRemoveProvisionImage(vmDir string) error {
	ClearProvisionStagedMarker(vmDir)
	ClearProvisionReadyMarker(vmDir)
	p := ProvisionImagePath(vmDir)
	if p == "" {
		return nil
	}
	st, err := os.Stat(p)
	if err != nil {
		if os.IsNotExist(err) {
			removeProvisionMarker(vmDir, provisionWipePendingFilename)
			return nil
		}
		writeProvisionMarker(vmDir, provisionWipePendingFilename)
		return err
	}
	if !st.IsDir() && st.Size() > 0 {
		_ = os.Chmod(p, 0o600)
		f, err := os.OpenFile(p, os.O_WRONLY, 0)
		if err != nil {
			writeProvisionMarker(vmDir, provisionWipePendingFilename)
			return fmt.Errorf("open provisioning image for secure wipe: %w", err)
		}
		zeros := make([]byte, 64*1024)
		rem := st.Size()
		var wipeErr error
		for rem > 0 {
			n := int64(len(zeros))
			if rem < n {
				n = rem
			}
			written, werr := f.Write(zeros[:n])
			if werr != nil {
				wipeErr = fmt.Errorf("overwrite provisioning image: %w", werr)
				break
			}
			rem -= int64(written)
		}
		if wipeErr == nil {
			if serr := f.Sync(); serr != nil {
				wipeErr = fmt.Errorf("sync wiped provisioning image: %w", serr)
			}
		}
		if cerr := f.Close(); cerr != nil && wipeErr == nil {
			wipeErr = fmt.Errorf("close wiped provisioning image: %w", cerr)
		}
		if wipeErr != nil {
			// Refuse to unlink an unwiped credential image; mark wipe-pending
			// so the next cold start retries full overwrite before deletion.
			writeProvisionMarker(vmDir, provisionWipePendingFilename)
			return wipeErr
		}
	}
	if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
		writeProvisionMarker(vmDir, provisionWipePendingFilename)
		return err
	}
	removeProvisionMarker(vmDir, provisionWipePendingFilename)
	return nil
}

// BuildProvisionDiskImage validates cfg, derives the macOS SALTED-SHA512-PBKDF2
// ShadowHashData binary plist in memory (never persisting plaintext password),
// builds a pure-Go XAR Distribution flat package (`provision.pkg`) and an
// equivalent Recovery fallback script (`provision-offline.sh`), and writes a
// read-only HFS+ disk image ("REIMSPROV") to <vmDir>/.reims-go-provision.img.
func BuildProvisionDiskImage(vmDir string, cfg ProvisionConfig) (string, error) {
	if strings.TrimSpace(vmDir) == "" {
		return "", errors.New("VM directory is required")
	}
	if err := ValidateProvisionConfig(&cfg); err != nil {
		return "", err
	}
	if err := os.MkdirAll(vmDir, 0o755); err != nil {
		return "", err
	}

	shadowBPlist, err := deriveMacOSShadowHashBPlist(cfg.Password, provisionPBKDF2Iterations)
	if err != nil {
		return "", err
	}
	shadowB64 := base64.StdEncoding.EncodeToString(shadowBPlist)
	userUUID, err := newUpperUUIDv4()
	if err != nil {
		return "", err
	}

	postinstall := renderProvisionScript(cfg, shadowB64, userUUID, true)
	offlineScript := renderProvisionScript(cfg, shadowB64, userUUID, false)

	pkgBytes, err := buildDistributionPkg(postinstall, cfg.GuestTools)
	if err != nil {
		return "", fmt.Errorf("build provision.pkg: %w", err)
	}

	files := []HFSFile{
		{
			Name: "provision.pkg",
			Mode: 0o100644,
			Size: int64(len(pkgBytes)),
			Open: func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(pkgBytes)), nil },
		},
		{
			Name: "provision-offline.sh",
			Mode: 0o100755,
			Size: int64(len(offlineScript)),
			Open: func() (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(offlineScript)), nil },
		},
	}
	for _, gt := range cfg.GuestTools {
		if strings.TrimSpace(gt.Name) == "" || len(gt.Data) == 0 {
			continue
		}
		name := "gt-" + filepath.Base(gt.Name)
		data := append([]byte(nil), gt.Data...)
		mode := uint16(gt.Mode)
		if mode == 0 {
			mode = 0o100644
		}
		files = append(files, HFSFile{
			Name: name,
			Mode: mode,
			Size: int64(len(data)),
			Open: func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(data)), nil },
		})
	}

	outPath := ProvisionImagePath(vmDir)
	if err := BuildHFSPlusDiskImage(outPath, ProvisionVolumeName, files); err != nil {
		return "", fmt.Errorf("build REIMSPROV image: %w", err)
	}
	removeProvisionMarker(vmDir, provisionWipePendingFilename)
	removeProvisionMarker(vmDir, provisionReadyMarkerFilename)
	writeProvisionMarker(vmDir, provisionStagedMarkerFilename)
	return outPath, nil
}
