package archtest

import (
	"strings"
	"testing"
)

// maxFileLines is the stop line for hand-written Go files (D1). A file
// approaching this limit should be split by responsibility instead of extended.
const maxFileLines = 750

// oversizeGoFiles records pre-existing files above maxFileLines at their exact
// ceiling. They may not grow past their recorded ceiling, and once split below
// maxFileLines their entry must be removed so the baseline ratchets toward zero.
var oversizeGoFiles = map[string]int{
	"internal/app/agent_session_flow.go":                  1841,
	"internal/app/computer_use_host.go":                   1341,
	"internal/app/install_guide_test.go":                  1115,
	"internal/app/plugins_flow.go":                        1398,
	"internal/appwindow/viewer_windows.go":                802,
	"internal/cli/cli.go":                                 835,
	"internal/downloader/parallel.go":                     819,
	"internal/driver/driver.go":                           790,
	"internal/guesttools/clipboard_agent_test.go":         1618,
	"internal/guesttools/guesttools_test.go":              871,
	"internal/guesttools/image.go":                        1975,
	"internal/guesttools/server.go":                       1634,
	"internal/host/host_windows.go":                       771,
	"internal/host/sessionoverlay/island_model.go":        883,
	"internal/host/sessionoverlay/overlay_windows.go":     1482,
	"internal/host/sessionoverlay/overlay_windows_test.go": 917,
	"internal/host/sessionoverlay/render_windows.go":      1443,
	"internal/macos/autoinstall/runner/runner.go":         2224,
	"internal/macos/autoinstall/runner/runner_test.go":    2111,
	"internal/macos/installguide/appearance_windows.go":   1427,
	"internal/macos/installer/hfs_image.go":               981,
	"internal/macos/installer/provision_pkg.go":           1035,
	"internal/macos/opencore/image.go":                    761,
	"internal/macos/reims/compat_test.go":                 870,
	"internal/macos/reims/reims.go":                       996,
	"internal/macos/stambhadriver/stambha.go":             1320,
	"internal/plugin/manager.go":                          1592,
	"internal/plugin/manager_locale.go":                   844,
	"internal/plugin/market/market.go":                    927,
	"internal/plugin/package.go":                          1167,
	"internal/plugin/registry.go":                         1768,
	"internal/plugin/scanner.go":                          1045,
	"internal/plugin/types.go":                            836,
	"internal/qmp/migrate_test.go":                        1114,
	"internal/runtime/runtime.go":                         873,
	"pkg/pluginsdk/sdk.go":                                878,
}

func isGeneratedGoSource(src source) bool {
	if strings.HasSuffix(src.rel, "_gen.go") {
		return true
	}
	head := src.raw
	if len(head) > 512 {
		head = head[:512]
	}
	return strings.Contains(head, "Code generated") && strings.Contains(head, "DO NOT EDIT.")
}

func countSourceLines(raw string) int {
	norm := strings.ReplaceAll(raw, "\r\n", "\n")
	norm = strings.TrimSuffix(norm, "\n")
	if norm == "" {
		return 0
	}
	return strings.Count(norm, "\n") + 1
}

func TestFileSizeStopLine(t *testing.T) {
	seen := make(map[string]bool, len(oversizeGoFiles))
	for _, src := range sources(t) {
		if isGeneratedGoSource(src) {
			continue
		}
		lines := countSourceLines(src.raw)
		ceiling, allowed := oversizeGoFiles[src.rel]
		if allowed {
			seen[src.rel] = true
			if lines > ceiling {
				t.Errorf("%s has %d lines, exceeding its recorded ceiling %d (stop line %d); split by responsibility instead of growing it", src.rel, lines, ceiling, maxFileLines)
			} else if lines <= maxFileLines {
				t.Errorf("%s is now %d lines (<= %d); remove its stale entry from oversizeGoFiles", src.rel, lines, maxFileLines)
			}
			continue
		}
		if lines > maxFileLines {
			t.Errorf("%s has %d lines, over the %d-line stop line; split by responsibility", src.rel, lines, maxFileLines)
		}
	}
	for rel := range oversizeGoFiles {
		if !seen[rel] {
			t.Errorf("oversizeGoFiles contains missing or generated file %s; remove the stale entry", rel)
		}
	}
}
