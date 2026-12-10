package archtest

import (
	"fmt"
	"go/ast"
	"go/build/constraint"
	"go/token"
	"path/filepath"
	"strings"
	"testing"
)

// interactiveOrDetachedExecAllowlist documents exact Windows-compiled production
// callsites (<relpath>:<enclosingFuncOrVar>#<1-based-call-index>) whose
// exec.Command* invocation intentionally does not hide a console window
// (interactive terminals, desktop shell openers, GUI/CLI handoff, macOS-only
// runtime helpers, or custom SysProcAttr configured in another helper).
var interactiveOrDetachedExecAllowlist = map[string]string{
	"internal/app/endpoints_flow.go:OpenVMEndpoint#1":           "launches interactive external viewer/terminal for VM endpoint",
	"internal/app/ssh_flow.go:OpenSSHTerminal#1":                "opens interactive SSH terminal window (non-Windows/custom spec)",
	"internal/app/ssh_flow.go:OpenSSHTerminal#2":                "opens interactive Windows Terminal SSH tab",
	"internal/app/ssh_flow.go:OpenSSHTerminal#3":                "opens interactive PowerShell SSH window",
	"internal/app/ssh_flow.go:OpenVSCodeSSH#1":                  "opens external VS Code editor window",
	"internal/cli/handoff_windows.go:spawnWindowWithDataRoot#1": "hands off control to desktop GUI executable",
	"internal/host/open_windows.go:OpenFolder#1":                "launches Windows Explorer desktop window",
	"internal/host/open_windows.go:RevealFile#1":                "launches Windows Explorer desktop window",
	"internal/macos/applevz/restore.go:queryRestoreImage#1":     "Apple Virtualization.framework helper only runs on macOS",
	"internal/macos/applevz/runner.go:runProbe#1":               "Apple Virtualization.framework helper only runs on macOS",
	"internal/macos/applevz/runner.go:invoke#1":                 "Apple Virtualization.framework helper only runs on macOS",
	"internal/macos/applevz/runner.go:launch#1":                 "Apple Virtualization.framework helper only runs on macOS",
	"internal/macos/stambhadriver/stambha.go:Start#1":           "QEMU display launch uses stambhaStartProcess (CREATE_NO_WINDOW without SW_HIDE so Vulkan window shows)",
	"internal/plugin/broker.go:spawnManagedVMProcessChecked#1":  "managed VM child process configured via sidecarproc",
	"internal/plugin/sidecar.go:spawnInstance#1":                "sidecar child process configured via sidecarproc",
	"internal/selfupdate/launch_windows.go:startDetached#1":     "launches replacement GUI executable with visible window",
	"pkg/drivertest/sidecar_runner.go:startSidecar#1":           "conformance harness launches test sidecar over stdio pipes",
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
				// Evaluate under both default and release Windows build tags so
				// release-only Windows code is still checked.
				defaultWin := expr.Eval(func(tag string) bool {
					return tag == "windows" || tag == "amd64"
				})
				releaseWin := expr.Eval(func(tag string) bool {
					return tag == "windows" || tag == "amd64" || tag == "release"
				})
				return defaultWin || releaseWin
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

// exprGuaranteedCreateNoWindow reports whether expr unconditionally sets
// CREATE_NO_WINDOW (either directly or via bitwise OR `|`, never via `&^`,
// `&`, `^`, etc. that could clear the bit).
func exprGuaranteedCreateNoWindow(expr ast.Expr) bool {
	switch e := expr.(type) {
	case *ast.ParenExpr:
		return exprGuaranteedCreateNoWindow(e.X)
	case *ast.SelectorExpr:
		return e.Sel.Name == "CREATE_NO_WINDOW"
	case *ast.Ident:
		return e.Name == "CREATE_NO_WINDOW"
	case *ast.BinaryExpr:
		if e.Op == token.OR {
			return exprGuaranteedCreateNoWindow(e.X) || exprGuaranteedCreateNoWindow(e.Y)
		}
		return false
	default:
		return false
	}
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
			if exprGuaranteedCreateNoWindow(kv.Value) {
				return true
			}
		}
	}
	return false
}

type cmdBinding struct {
	pos     token.Pos
	varName string
	hidden  bool
	callIdx int
}

// TestWindowsBackgroundExecHidesConsole verifies EVERY exec.Command /
// exec.CommandContext callsite in Windows-compiled production code (including
// closures, package initializers, and release-tag files) hides its own console
// window via sequential per-binding tracking of HideConsole or explicit
// HideWindow/CREATE_NO_WINDOW SysProcAttr, unless that exact callsite is
// individually allowlisted.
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

		checkOwner := func(ownerName string, root ast.Node) {
			callSeq := 0
			reportOrAllow := func(b *cmdBinding, direct bool) {
				if b.hidden {
					return
				}
				key := fmt.Sprintf("%s:%s#%d", s.rel, ownerName, b.callIdx)
				if _, ok := interactiveOrDetachedExecAllowlist[key]; ok {
					seenAllow[key] = true
					return
				}
				pos := fileSet.Position(b.pos)
				if direct {
					t.Errorf("%s:%d (%s #%d): direct %s.Command* call without hiding console; use executil.CommandHidden/RunHidden or host.HideConsole", s.rel, pos.Line, ownerName, b.callIdx, execAlias)
				} else {
					t.Errorf("%s:%d (%s #%d): Windows subprocess %q via %s.Command* must call host.HideConsole / executil.CommandHidden / executil.RunHidden", s.rel, pos.Line, ownerName, b.callIdx, b.varName, execAlias)
				}
			}

			var walkStmts func(stmts []ast.Stmt, active map[string]*cmdBinding)
			var walkExpr func(expr ast.Expr, active map[string]*cmdBinding)

			markHiddenInExpr := func(expr ast.Expr, active map[string]*cmdBinding) {
				ast.Inspect(expr, func(n ast.Node) bool {
					if lit, ok := n.(*ast.FuncLit); ok {
						walkStmts(lit.Body.List, map[string]*cmdBinding{})
						return false
					}
					if call, ok := n.(*ast.CallExpr); ok {
						if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "HideConsole" && len(call.Args) > 0 {
							if arg, ok := call.Args[0].(*ast.Ident); ok {
								if b := active[arg.Name]; b != nil {
									b.hidden = true
								}
							}
						}
					}
					return true
				})
			}

			walkExpr = func(expr ast.Expr, active map[string]*cmdBinding) {
				if expr == nil {
					return
				}
				ast.Inspect(expr, func(n ast.Node) bool {
					if lit, ok := n.(*ast.FuncLit); ok {
						walkStmts(lit.Body.List, map[string]*cmdBinding{})
						return false
					}
					if call, ok := n.(*ast.CallExpr); ok && exprIsExecCommandCall(call, execAlias) {
						callSeq++
						reportOrAllow(&cmdBinding{pos: call.Pos(), callIdx: callSeq}, true)
						return false
					}
					return true
				})
			}

			walkStmts = func(stmts []ast.Stmt, active map[string]*cmdBinding) {
				localBindings := []*cmdBinding{}
				for _, stmt := range stmts {
					switch st := stmt.(type) {
					case *ast.AssignStmt:
						// First inspect RHS for HideConsole / SysProcAttr updates and exec.Command assignments.
						for i, rhs := range st.Rhs {
							if call, ok := rhs.(*ast.CallExpr); ok && exprIsExecCommandCall(call, execAlias) {
								callSeq++
								var varName string
								if i < len(st.Lhs) {
									if id, ok := st.Lhs[i].(*ast.Ident); ok {
										varName = id.Name
									}
								}
								if varName == "" || varName == "_" {
									reportOrAllow(&cmdBinding{pos: call.Pos(), callIdx: callSeq}, true)
									continue
								}
								// Reassigning cmdVar ends any prior binding's window to be hidden.
								if prev := active[varName]; prev != nil {
									reportOrAllow(prev, false)
									prev.hidden = true // already reported
								}
								b := &cmdBinding{pos: call.Pos(), varName: varName, callIdx: callSeq}
								active[varName] = b
								localBindings = append(localBindings, b)
								continue
							}
							// Check cmd.SysProcAttr = &syscall.SysProcAttr{...}
							if i < len(st.Lhs) {
								if sel, ok := st.Lhs[i].(*ast.SelectorExpr); ok && sel.Sel.Name == "SysProcAttr" {
									if id, ok := sel.X.(*ast.Ident); ok {
										if b := active[id.Name]; b != nil && sysProcAttrHidesConsole(rhs) {
											b.hidden = true
										}
									}
								}
							}
							walkExpr(rhs, active)
						}
					case *ast.ExprStmt:
						markHiddenInExpr(st.X, active)
						walkExpr(st.X, active)
					case *ast.IfStmt:
						if st.Init != nil {
							walkStmts([]ast.Stmt{st.Init}, active)
						}
						walkExpr(st.Cond, active)
						walkStmts(st.Body.List, active)
						if st.Else != nil {
							walkStmts([]ast.Stmt{st.Else}, active)
						}
					case *ast.BlockStmt:
						walkStmts(st.List, active)
					case *ast.ForStmt:
						if st.Init != nil {
							walkStmts([]ast.Stmt{st.Init}, active)
						}
						walkExpr(st.Cond, active)
						walkStmts(st.Body.List, active)
					case *ast.RangeStmt:
						walkExpr(st.X, active)
						walkStmts(st.Body.List, active)
					case *ast.SwitchStmt:
						if st.Init != nil {
							walkStmts([]ast.Stmt{st.Init}, active)
						}
						walkExpr(st.Tag, active)
						walkStmts(st.Body.List, active)
					case *ast.TypeSwitchStmt:
						if st.Init != nil {
							walkStmts([]ast.Stmt{st.Init}, active)
						}
						walkStmts(st.Body.List, active)
					case *ast.CaseClause:
						walkStmts(st.Body, active)
					case *ast.SelectStmt:
						walkStmts(st.Body.List, active)
					case *ast.CommClause:
						walkStmts(st.Body, active)
					case *ast.DeferStmt:
						markHiddenInExpr(st.Call, active)
						walkExpr(st.Call, active)
					case *ast.GoStmt:
						markHiddenInExpr(st.Call, active)
						walkExpr(st.Call, active)
					case *ast.ReturnStmt:
						for _, res := range st.Results {
							walkExpr(res, active)
						}
					case *ast.DeclStmt:
						if gd, ok := st.Decl.(*ast.GenDecl); ok {
							for _, sp := range gd.Specs {
								if vs, ok := sp.(*ast.ValueSpec); ok {
									for _, val := range vs.Values {
										walkExpr(val, active)
									}
								}
							}
						}
					}
				}
				for _, b := range localBindings {
					reportOrAllow(b, false)
					b.hidden = true
				}
			}

			switch r := root.(type) {
			case *ast.BlockStmt:
				walkStmts(r.List, map[string]*cmdBinding{})
			case ast.Expr:
				walkExpr(r, map[string]*cmdBinding{})
			}
		}

		for _, decl := range s.file.Decls {
			switch d := decl.(type) {
			case *ast.FuncDecl:
				if d.Body != nil {
					checkOwner(d.Name.Name, d.Body)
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
						checkOwner(name, val)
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
