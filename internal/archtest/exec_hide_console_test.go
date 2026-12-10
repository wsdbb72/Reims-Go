package archtest

import (
	"go/ast"
	"go/build/constraint"
	"path/filepath"
	"strings"
	"testing"
)

// interactiveOrDetachedExecAllowlist documents Windows-compiled production files
// whose exec.Command calls intentionally do not use HideConsole (for example,
// interactive terminals, desktop shell openers, self-update/CLI handoff, or
// custom SysProcAttr such as sidecar job assignment and Vulkan display launch).
var interactiveOrDetachedExecAllowlist = map[string]string{
	"internal/app/endpoints_flow.go":          "launches interactive external viewer/terminal for VM endpoint",
	"internal/app/ssh_flow.go":                "opens interactive SSH terminal or editor window",
	"internal/cli/handoff_windows.go":         "hands off control to desktop executable with inherited console/window behavior",
	"internal/host/open_windows.go":           "launches Windows Explorer desktop window",
	"internal/macos/applevz/restore.go":       "Apple Virtualization.framework helper only runs on macOS",
	"internal/macos/applevz/runner.go":        "Apple Virtualization.framework helper only runs on macOS",
	"internal/macos/stambhadriver/stambha.go": "QEMU display launch uses stambhaStartProcess (CREATE_NO_WINDOW without SW_HIDE so Vulkan window shows)",
	"internal/plugin/broker.go":               "sidecar child process configured via sidecarproc.ConfigureCommand",
	"internal/plugin/sidecar.go":              "sidecar child process configured via sidecarproc.ConfigureCommand",
	"internal/selfupdate/launch_windows.go":   "launches replacement GUI executable with visible window",
	"pkg/drivertest/sidecar_runner.go":        "conformance harness launches test sidecar over stdio pipes",
}

func buildsOnWindows(s source) bool {
	base := filepath.Base(s.rel)
	name := strings.TrimSuffix(base, ".go")
	for _, nonWin := range []string{"_darwin", "_linux", "_unix", "_freebsd", "_openbsd", "_netbsd", "_other"} {
		if strings.HasSuffix(name, nonWin) {
			return false
		}
	}
	for _, line := range strings.Split(s.raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "package ") {
			break
		}
		if strings.HasPrefix(trimmed, "//go:build ") {
			expr, err := constraint.Parse(trimmed)
			if err == nil {
				return expr.Eval(func(tag string) bool {
					return tag == "windows" || tag == "amd64" || tag == "arm64"
				})
			}
		}
	}
	return true
}

func funcHasHiddenConsole(fn ast.Node) bool {
	found := false
	ast.Inspect(fn, func(n ast.Node) bool {
		if found {
			return false
		}
		switch node := n.(type) {
		case *ast.CallExpr:
			sel, ok := node.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			switch sel.Sel.Name {
			case "HideConsole", "CommandHidden", "RunHidden":
				found = true
				return false
			}
		case *ast.KeyValueExpr:
			if id, ok := node.Key.(*ast.Ident); ok {
				if id.Name == "HideWindow" || id.Name == "CreationFlags" {
					found = true
					return false
				}
			}
		}
		return true
	})
	return found
}

// TestWindowsBackgroundExecHidesConsole verifies that Windows-compiled
// production code launching background subprocesses via exec.Command /
// exec.CommandContext hides the console window (via host.HideConsole,
// executil.CommandHidden/RunHidden, or explicit SysProcAttr) unless the file is
// explicitly allowlisted for interactive/GUI/sidecar execution.
func TestWindowsBackgroundExecHidesConsole(t *testing.T) {
	seenAllow := map[string]bool{}
	for _, s := range sources(t) {
		if s.isTest() || isGeneratedGoSource(s) || strings.HasPrefix(s.rel, "scripts/") {
			continue
		}
		if s.dir() == "internal/executil" || !buildsOnWindows(s) {
			continue
		}
		execAlias := findStdImportAlias(s.file, "os/exec")
		if execAlias == "" {
			continue
		}
		if _, ok := interactiveOrDetachedExecAllowlist[s.rel]; ok {
			seenAllow[s.rel] = true
			continue
		}
		for _, decl := range s.file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			var execLines []int
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				id, ok := sel.X.(*ast.Ident)
				if !ok || id.Name != execAlias {
					return true
				}
				if sel.Sel.Name == "Command" || sel.Sel.Name == "CommandContext" {
					execLines = append(execLines, fileSet.Position(call.Pos()).Line)
				}
				return true
			})
			if len(execLines) == 0 {
				continue
			}
			if !funcHasHiddenConsole(fn.Body) {
				t.Errorf("%s:%d (%s): Windows background subprocess via %s.Command* must call host.HideConsole / executil.CommandHidden / executil.RunHidden", s.rel, execLines[0], fn.Name.Name, execAlias)
			}
		}
	}
	for rel := range interactiveOrDetachedExecAllowlist {
		if !seenAllow[rel] {
			t.Errorf("interactiveOrDetachedExecAllowlist entry %s no longer calls os/exec on Windows; remove it", rel)
		}
	}
}
