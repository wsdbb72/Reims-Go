package guesttools

import (
	"bytes"
	_ "embed"
	"fmt"
	"io"
	"strconv"
	"strings"
)

func shellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func normalizeLF(s string) string {
	return strings.ReplaceAll(s, "\r\n", "\n")
}

const (
	ToolsVolumeName = "REIMSTOOLS"
	InstallCommand  = "sh /Volumes/REIMSTOOLS/Install-Reims-Tools.command"
)

//go:embed file_sync.sh
var guestFileSync string

//go:embed drop_resolve.js
var guestDropResolveJS string

//go:embed drop_agent.sh
var guestDropAgent string

//go:embed active_window_reporter.js
var guestWindowReporter []byte

//go:embed dns-proxy.pl
var guestDNSProxy []byte

//go:embed Apply-Host-DNS.command
var guestApplyHostDNS []byte

//go:embed Disable-Host-DNS.command
var guestDisableHostDNS []byte

//go:embed scripts/guest_helpers_identity.sh
var rawGuestIdentityHelpers string

//go:embed scripts/guest_helpers_share_unmount.sh
var rawShareUnmountScript string

//go:embed scripts/guest_helpers_urlencode.sh
var rawGuestURLencode string

//go:embed scripts/guest_helpers_folder_mount.sh
var rawFolderMountHelpers string

//go:embed scripts/guest_agent_common.sh
var rawGuestAgentCommon string

//go:embed scripts/guest_agent_mounts.sh
var rawGuestAgentMounts string

//go:embed scripts/guest_agent_clipboard.sh
var rawGuestAgentClipboard string

//go:embed scripts/guest_agent_main.sh
var rawGuestAgentMain string

//go:embed scripts/install_tools.command
var rawGuestInstallScript string

//go:embed scripts/uninstall_tools.command
var rawGuestUninstallScript string

//go:embed scripts/pmset_tools.command
var rawGuestPmsetScript string

// ProvisionFile describes one pre-staged Guest Tools file to copy into an
// offline provisioning disk without coupling guesttools to a specific OS installer.
type ProvisionFile struct {
	Name string
	Mode uint32
	Data []byte
}

// ToolsProvisionFiles returns the per-VM Guest Tools agent payload files so
// offline macOS provisioning (REIMSPROV) can pre-stage Guest Tools for
// automatic startup on first login once NAT is enabled.
func ToolsProvisionFiles(cfg VMConfig) []ProvisionFile {
	confBytes := []byte(fmt.Sprintf("REIMS_HOST_URL='http://10.0.2.2:%d'\nREIMS_HOST_PORT='%d'\nREIMS_TOKEN=%s\nREIMS_VM=%s\n",
		cfg.Port, cfg.Port, shellSingleQuote(cfg.Token), shellSingleQuote(cfg.VMName)))
	agentBytes := GuestAgentScript()
	dropResolveJS := []byte(normalizeLF(guestDropResolveJS))
	files := []ProvisionFile{
		{Name: "config", Mode: 0o100600, Data: confBytes},
		{Name: "guest-tools.sh", Mode: 0o100755, Data: agentBytes},
		{Name: "drop-resolve.js", Mode: 0o100755, Data: dropResolveJS},
	}
	if len(guestWindowReporter) > 0 {
		files = append(files, ProvisionFile{
			Name: "active-window-reporter.js",
			Mode: 0o100755,
			Data: bytes.ReplaceAll(guestWindowReporter, []byte("\r\n"), []byte("\n")),
		})
	}
	return files
}

// ToolsDiskFile describes one file to place into the read-only REIMSTOOLS
// disk image without coupling guesttools to a specific disk-image format.
type ToolsDiskFile struct {
	Name string
	Mode uint16
	Size int64
	Open func() (io.ReadCloser, error)
}

// ToolsDiskFiles returns the files to package into the read-only REIMSTOOLS
// image: per-VM Bearer token config, POSIX guest agent, and install/pmset/DNS/
// timezone scripts.
func ToolsDiskFiles(cfg VMConfig) []ToolsDiskFile {
	confBytes := []byte(fmt.Sprintf("REIMS_HOST_URL='http://10.0.2.2:%d'\nREIMS_HOST_PORT='%d'\nREIMS_TOKEN=%s\nREIMS_VM=%s\n",
		cfg.Port, cfg.Port, shellSingleQuote(cfg.Token), shellSingleQuote(cfg.VMName)))
	agentBytes := GuestAgentScript()
	dropResolveJS := normalizeLF(guestDropResolveJS)
	installBytes := GuestInstallScript()
	uninstallBytes := GuestUninstallScript()
	pmsetBytes := GuestPmsetScript()

	files := []ToolsDiskFile{
		{
			Name: "config",
			Mode: 0o100600,
			Size: int64(len(confBytes)),
			Open: func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(confBytes)), nil },
		},
		{
			Name: "drop-resolve.js",
			Mode: 0o100755,
			Size: int64(len(dropResolveJS)),
			Open: func() (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(dropResolveJS)), nil },
		},
		{
			Name: "guest-tools.sh",
			Mode: 0o100755,
			Size: int64(len(agentBytes)),
			Open: func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(agentBytes)), nil },
		},
		{
			Name: "Install-Reims-Tools.command",
			Mode: 0o100755,
			Size: int64(len(installBytes)),
			Open: func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(installBytes)), nil },
		},
		{
			Name: "Uninstall-Reims-Tools.command",
			Mode: 0o100755,
			Size: int64(len(uninstallBytes)),
			Open: func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(uninstallBytes)), nil },
		},
		{
			Name: "Apply-Prevent-Sleep-pmset.command",
			Mode: 0o100755,
			Size: int64(len(pmsetBytes)),
			Open: func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(pmsetBytes)), nil },
		},
		{
			Name: "set-timezone.sh",
			Mode: 0o100755,
			Size: int64(len(guestTimezoneHelper)),
			Open: func() (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(guestTimezoneHelper)), nil },
		},
		{
			Name: "Apply-Timezone.command",
			Mode: 0o100755,
			Size: int64(len(guestApplyTimezone)),
			Open: func() (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(guestApplyTimezone)), nil },
		},
	}
	for _, script := range []struct {
		name string
		data []byte
	}{
		{"dns-proxy.pl", guestDNSProxy},
		{"Apply-Host-DNS.command", guestApplyHostDNS},
		{"Disable-Host-DNS.command", guestDisableHostDNS},
		{"active-window-reporter.js", guestWindowReporter},
	} {
		// The Windows checkout may have CRLF line endings.
		data := bytes.ReplaceAll(script.data, []byte("\r\n"), []byte("\n"))
		files = append(files, ToolsDiskFile{
			Name: script.name,
			Mode: 0o100755,
			Size: int64(len(data)),
			Open: func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(data)), nil },
		})
	}
	return files
}

// GuestAgentScript returns the stock-macOS POSIX shell daemon handling
// clipboard sync, WebDAV and fallback folder shares, read-only host drive
// mounts, caffeinate prevent-sleep, and timezone sync.
func GuestAgentScript() []byte {
	idHelpers := normalizeLF(rawGuestIdentityHelpers)
	urlencode := normalizeLF(rawGuestURLencode)
	folderHelpers := normalizeLF(rawFolderMountHelpers)
	fileSyncAndDrop := normalizeLF(guestFileSync + guestDropAgent)

	replacer := strings.NewReplacer(
		"__REIMS_TIMEZONE_AGENT__", normalizeLF(guestTimezoneAgent+guestTimezoneConfig),
		"__REIMS_IDENTITY_HELPERS__", idHelpers,
		"__REIMS_URLENCODE__", urlencode,
		"__REIMS_FOLDER_MOUNT_HELPERS__", folderHelpers,
		"__REIMS_AGENT_VERSION__", strconv.Itoa(CurrentAgentVersion),
		"__REIMS_FILE_SYNC_AND_DROP__", fileSyncAndDrop,
	)
	joined := normalizeLF(rawGuestAgentCommon) + "\n" +
		normalizeLF(rawGuestAgentMounts) + "\n" +
		normalizeLF(rawGuestAgentClipboard) + "\n" +
		normalizeLF(rawGuestAgentMain)
	return []byte(replacer.Replace(joined))
}

// GuestInstallScript returns the double-clickable / one-command installer script
// placed on /Volumes/REIMSTOOLS.
func GuestInstallScript() []byte {
	helpers := normalizeLF(rawGuestIdentityHelpers) +
		normalizeLF(rawGuestURLencode) +
		normalizeLF(rawFolderMountHelpers) +
		normalizeLF(rawShareUnmountScript)
	replacer := strings.NewReplacer(
		"__REIMS_INSTALL_HELPERS__", helpers,
		"__REIMS_TIMEZONE_SELECTION__", normalizeLF(guestTimezoneSelection),
	)
	return []byte(replacer.Replace(normalizeLF(rawGuestInstallScript)))
}

// GuestUninstallScript removes Guest Tools and restores DNS while preserving user files.
func GuestUninstallScript() []byte {
	helpers := normalizeLF(rawGuestURLencode) +
		normalizeLF(rawFolderMountHelpers) +
		normalizeLF(rawShareUnmountScript)
	replacer := strings.NewReplacer(
		"__REIMS_UNINSTALL_HELPERS__", helpers,
		"__REIMS_TIMEZONE_UNINSTALL__", normalizeLF(guestTimezoneUninstall),
	)
	return []byte(replacer.Replace(normalizeLF(rawGuestUninstallScript)))
}

// GuestPmsetScript offers an optional system-wide pmset configuration command
// for users who want persistent no-sleep settings even before login.
func GuestPmsetScript() []byte {
	return []byte(normalizeLF(rawGuestPmsetScript))
}
