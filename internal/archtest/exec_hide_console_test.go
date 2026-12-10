package archtest

import (
	"go/ast"
	"go/build/constraint"
	"go/token"
	"path/filepath"
	"strings"
	"testing"
)

// interactiveOrDetachedExecAllowlist documents exact Windows-compiled production
// callsites (<relpath>:<enclosingFuncOrVar>) whose exec.Command* invocation
// intentionally does not hide a console window (interactive terminals, desktop
// shell openers, GUI/CLI handoff, macOS-only runtime helpers, or custom
// SysProcAttr configured in another helper such as sidecarproc/stambhaStartProcess).
var interactiveOrDetachedExecAllowlist = map[string]string{
	"internal/app/endpoints_flow.go:OpenVMEndpoint":           "launches interactive external viewer/terminal for VM endpoint",
	"internal/app/ssh_flow.go:OpenSSHTerminal":                "opens interactive SSH terminal window",
	"internal/app/ssh_flow.go:OpenVSCodeSSH":                  "opens external VS Code editor window",
	"internal/cli/handoff_windows.go:spawnWindowWithDataRoot": "hands off control to desktop GUI executable",
	"internal/host/open_windows.go:OpenFolder":                "launches Windows Explorer desktop window",
	"internal/host/open_windows.go:RevealFile":                "launches Windows Explorer desktop window",
	"internal/macos/applevz/restore.go:queryRestoreImage":     "Apple Virtualization.framework helper only runs on macOS",
	"internal/macos/applevz/runner.go:runProbe":               "Apple Virtualization.framework helper only runs on macOS",
	"internal/macos/applevz/runner.go:invoke":                 "Apple Virtualization.framework helper only runs on macOS",
	"internal/macos/applevz/runner.go:launch":                 "Apple Virtualization.framework helper only runs on macOS",
	"internal/macos/stambhadriver/stambha.go:Start":           "QEMU display launch uses stambhaStartProcess (CREATE_NO_WINDOW without SW_HIDE so Vulkan window shows)",
	"internal/plugin/broker.go:spawnManagedVMProcessChecked":  "managed VM child process configured via sidecarproc",
	"internal/plugin/sidecar.go:spawnInstance":                "sidecar child process configured via sidecarproc",
	"internal/selfupdate/launch_windows.go:startDetached":     "launches replacement GUI executable with visible window",
	"pkg/drivertest/sidecar_runner.go:startSidecar":           "conformance harness launches test sidecar over stdio pipes",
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
					return tag == "windows" || tag == "amd64"
				})
			}
		}
	}
	return true
}

func exprIsExecCommandCall(expr ast.Expr, execAlias string) bool {
	call, ok := expr.(*ast.CallExpr)
	if !ok {
		return false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	id, ok := sel.X.(*ast.Ident)
	return ok && id.Name == execAlias && (sel.Sel.Name == "Command" || sel.Sel.Name == "CommandContext")
}

func sysProcAttrHidesConsole(expr ast.Expr) bool {
	if unary, ok := expr.(*ast.UnaryExpr); ok && unary.Op == token.AND {
		expr = unary.X
	}
	comp, ok := expr.(*ast.CompositeLit)
	if !ok {
		return false
	}
	for _, elt := range comp.Elts {
		kv, ok := elt.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		id, ok := kv.Key.(*ast.Ident)
		if !ok {
			continue
		}
		switch id.Name {
		case "HideWindow":
			if val, ok := kv.Value.(*ast.Ident); ok && val.Name == "true" {
				return true
			}
		case "CreationFlags":
			foundFlag := false
			ast.Inspect(kv.Value, func(n ast.Node) bool {
				if sel, ok := n.(*ast.SelectorExpr); ok && sel.Sel.Name == "CREATE_NO_WINDOW" {
					foundFlag = true
					return false
				}
				if ident, ok := n.(*ast.Ident); ok && ident.Name == "CREATE_NO_WINDOW" {
					foundFlag = true
					return false
				}
				return true
			})
			if foundFlag {
				return true
			}
		}
	}
	return false
}

// cmdVarIsHiddenInScope checks whether the specific *exec.Cmd variable cmdVar
// is passed to HideConsole or receives SysProcAttr with HideWindow: true or
// CreationFlags containing CREATE_NO_WINDOW within scope (excluding nested
// FuncLits that shadow cmdVar).
func cmdVarIsHiddenInScope(scope ast.Node, cmdVar string) bool {
	if cmdVar == "" {
		return false
	}
	hidden := false
	ast.Inspect(scope, func(n ast.Node) bool {
		if hidden {
			return false
		}
		if lit, ok := n.(*ast.FuncLit); ok && lit != scope {
			return false
		}
		switch node := n.(type) {
		case *ast.CallExpr:
			sel, ok := node.Fun.(*ast.SelectorExpr)
			if !ok || sel.Sel.Name != "HideConsole" || len(node.Args) == 0 {
				return true
			}
			if arg, ok := node.Args[0].(*ast.Ident); ok && arg.Name == cmdVar {
				hidden = true
				return false
			}
		case *ast.AssignStmt:
			for i, lhs := range node.Lhs {
				sel, ok := lhs.(*ast.SelectorExpr)
				if !ok || sel.Sel.Name != "SysProcAttr" {
					continue
				}
				id, ok := sel.X.(*ast.Ident)
				if !ok || id.Name != cmdVar {
					continue
				}
				if i < len(node.Rhs) && sysProcAttrHidesConsole(node.Rhs[i]) {
					hidden = true
					return false
				}
			}
		}
		return true
	})
	return hidden
}

// TestWindowsBackgroundExecHidesConsole verifies EVERY exec.Command /
// exec.CommandContext callsite in Windows-compiled production code (including
// closures and package-level initializers) hides its own console window via
// host.HideConsole / executil.HideConsole or explicit HideWindow/CREATE_NO_WINDOW
// SysProcAttr, unless that specific callsite is explicitly allowlisted.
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

		checkScope := func(ownerName string, scope ast.Node) {
			var inspectBlock func(node ast.Node)
			inspectBlock = func(node ast.Node) {
				if node == nil {
					return
				}
				handled := map[*ast.CallExpr]bool{}
				ast.Inspect(node, func(n ast.Node) bool {
					if n == nil {
						return false
					}
					// Recurse into nested closures independently so one hidden
					// command in an outer function cannot excuse a nested closure.
					if lit, ok := n.(*ast.FuncLit); ok && lit != node {
						inspectBlock(lit.Body)
						return false
					}
					switch stmt := n.(type) {
					case *ast.AssignStmt:
						for i, rhs := range stmt.Rhs {
							call, ok := rhs.(*ast.CallExpr)
							if !ok || !exprIsExecCommandCall(call, execAlias) {
								continue
							}
							handled[call] = true
							var cmdVar string
							if i < len(stmt.Lhs) {
								if id, ok := stmt.Lhs[i].(*ast.Ident); ok {
									cmdVar = id.Name
								}
							}
							key := s.rel + ":" + ownerName
							if _, ok := interactiveOrDetachedExecAllowlist[key]; ok {
								seenAllow[key] = true
								continue
							}
							if !cmdVarIsHiddenInScope(node, cmdVar) {
								pos := fileSet.Position(rhs.Pos())
								t.Errorf("%s:%d (%s): Windows subprocess %q via %s.Command* must call host.HideConsole / executil.CommandHidden / executil.RunHidden", s.rel, pos.Line, ownerName, cmdVar, execAlias)
							}
						}
						return true
					case *ast.CallExpr:
						if !handled[stmt] && exprIsExecCommandCall(stmt, execAlias) {
							key := s.rel + ":" + ownerName
							if _, ok := interactiveOrDetachedExecAllowlist[key]; ok {
								seenAllow[key] = true
								return false
							}
							pos := fileSet.Position(stmt.Pos())
							t.Errorf("%s:%d (%s): direct %s.Command* call without hiding console; use executil.CommandHidden/RunHidden or host.HideConsole", s.rel, pos.Line, ownerName, execAlias)
							return false
						}
					}
					return true
				})
			}
			inspectBlock(scope)
		}

		for _, decl := range s.file.Decls {
			switch d := decl.(type) {
			case *ast.FuncDecl:
				if d.Body != nil {
					checkScope(d.Name.Name, d.Body)
				}
			case *ast.GenDecl:
				for _, spec := range d.Specs {
					vs, ok := spec.(*ast.ValueSpec)
					if !ok {
						continue
					}
					for i, val := range vs.Values {
						name := "init"
						if i < len(vs.Names) {
							name = vs.Names[i].Name
						}
						checkScope(name, val)
					}
				}
			}
		}
	}
	for key := range interactiveOrDetachedExecAllowlist {
		if !seenAllow[key] {
			t.Errorf("interactiveOrDetachedExecAllowlist entry %s no longer calls os/exec on Windows; remove it", key)
		}
	}
}
