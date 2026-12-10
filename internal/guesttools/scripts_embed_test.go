package guesttools

import (
	"bytes"
	"io"
	"strings"
	"testing"
)

func TestEmbeddedGuestScriptsLFAndPlaceholders(t *testing.T) {
	scripts := map[string][]byte{
		"guest-tools.sh":                 GuestAgentScript(),
		"Install-Reims-Tools.command":    GuestInstallScript(),
		"Uninstall-Reims-Tools.command":  GuestUninstallScript(),
		"Apply-Prevent-Sleep-pmset.command": GuestPmsetScript(),
		"Apply-Timezone.command":         []byte(guestApplyTimezone),
	}
	for name, body := range scripts {
		if len(body) == 0 {
			t.Fatalf("%s is empty", name)
		}
		if !bytes.HasPrefix(body, []byte("#!/bin/sh\n")) {
			t.Errorf("%s does not start with LF shebang", name)
		}
		if bytes.Contains(body, []byte("\r\n")) {
			t.Errorf("%s contains CRLF line endings", name)
		}
		if strings.Contains(string(body), "__REIMS_") {
			t.Errorf("%s contains unresolved placeholder token", name)
		}
	}

	files := ToolsDiskFiles(VMConfig{VMName: "test-vm", Port: 9999, Token: "tok"})
	modes := map[string]uint16{}
	for _, f := range files {
		modes[f.Name] = f.Mode
		rc, err := f.Open()
		if err != nil {
			t.Fatalf("open %s: %v", f.Name, err)
		}
		data, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil {
			t.Fatalf("read %s: %v", f.Name, err)
		}
		if int64(len(data)) != f.Size {
			t.Errorf("%s size mismatch: got %d, header %d", f.Name, len(data), f.Size)
		}
		if bytes.Contains(data, []byte("\r\n")) {
			t.Errorf("%s on ToolsDiskFiles contains CRLF", f.Name)
		}
	}
	if modes["config"] != 0o100600 {
		t.Errorf("config mode = %o, want 0100600", modes["config"])
	}
	for _, execFile := range []string{"guest-tools.sh", "Install-Reims-Tools.command", "Uninstall-Reims-Tools.command", "Apply-Timezone.command"} {
		if modes[execFile] != 0o100755 {
			t.Errorf("%s mode = %o, want 0100755", execFile, modes[execFile])
		}
	}
}
