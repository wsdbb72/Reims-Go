package archtest

import (
	"fmt"
	"go/ast"
	"go/build/constraint"
	"go/token"
	"maps"
	"path/filepath"
	"strconv"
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

const winCreateNoWindowBit uint64 = 0x08000000

type uintConstEntry struct {
	expr     ast.Expr
	winAlias string
}

func evalUintConstExpr(expr ast.Expr, winAlias string, rawEntries map[string]uintConstEntry, resolved map[string]uint64, failed map[string]bool, visiting map[string]bool) (uint64, bool) {
	switch e := expr.(type) {
	case *ast.ParenExpr:
		return evalUintConstExpr(e.X, winAlias, rawEntries, resolved, failed, visiting)
	case *ast.BasicLit:
		if e.Kind != token.INT {
			return 0, false
		}
		v, err := strconv.ParseUint(e.Value, 0, 64)
		if err != nil {
			return 0, false
		}
		return v, true
	case *ast.SelectorExpr:
		if id, ok := e.X.(*ast.Ident); ok && winAlias != "" && id.Name == winAlias && e.Sel.Name == "CREATE_NO_WINDOW" {
			return winCreateNoWindowBit, true
		}
		return 0, false
	case *ast.Ident:
		if v, ok := resolved[e.Name]; ok {
			return v, true
		}
		if failed[e.Name] || visiting[e.Name] {
			return 0, false
		}
		sub, ok := rawEntries[e.Name]
		if !ok {
			return 0, false
		}
		visiting[e.Name] = true
		v, ok := evalUintConstExpr(sub.expr, sub.winAlias, rawEntries, resolved, failed, visiting)
		delete(visiting, e.Name)
		if ok {
			resolved[e.Name] = v
		} else {
			failed[e.Name] = true
		}
		return v, ok
	case *ast.BinaryExpr:
		if e.Op != token.OR {
			return 0, false
		}
		l, ok1 := evalUintConstExpr(e.X, winAlias, rawEntries, resolved, failed, visiting)
		r, ok2 := evalUintConstExpr(e.Y, winAlias, rawEntries, resolved, failed, visiting)
		if ok1 && ok2 {
			return l | r, true
		}
		return 0, false
	default:
		return 0, false
	}
}

func collectPackageUintConsts(all []source) map[string]map[string]uint64 {
	rawByPkg := map[string]map[string]uintConstEntry{}
	for _, s := range all {
		if s.isTest() || isGeneratedGoSource(s) || strings.HasPrefix(s.rel, "scripts/") {
			continue
		}
		dir := s.dir()
		winAlias := findImportAlias(s.file, "golang.org/x/sys/windows")
		for _, decl := range s.file.Decls {
			gd, ok := decl.(*ast.GenDecl)
			if !ok || gd.Tok != token.CONST {
				continue
			}
			var prevValues []ast.Expr
			for _, sp := range gd.Specs {
				vs, ok := sp.(*ast.ValueSpec)
				if !ok {
					continue
				}
				vals := vs.Values
				if len(vals) > 0 {
					prevValues = vals
				} else {
					vals = prevValues
				}
				for i, name := range vs.Names {
					if i >= len(vals) {
						continue
					}
					if rawByPkg[dir] == nil {
						rawByPkg[dir] = map[string]uintConstEntry{}
					}
					rawByPkg[dir][name.Name] = uintConstEntry{expr: vals[i], winAlias: winAlias}
				}
			}
		}
	}
	out := map[string]map[string]uint64{}
	for dir, entries := range rawByPkg {
		resolved := map[string]uint64{}
		failed := map[string]bool{}
		for name, entry := range entries {
			if _, ok := resolved[name]; ok || failed[name] {
				continue
			}
			visiting := map[string]bool{name: true}
			if v, ok := evalUintConstExpr(entry.expr, entry.winAlias, entries, resolved, failed, visiting); ok {
				resolved[name] = v
			} else {
				failed[name] = true
			}
		}
		out[dir] = resolved
	}
	return out
}

func findImportAlias(f *ast.File, targetPath string) string {
	for _, imp := range f.Imports {
		if strings.Trim(imp.Path.Value, `"`) != targetPath {
			continue
		}
		if imp.Name != nil {
			if imp.Name.Name == "_" || imp.Name.Name == "." {
				return ""
			}
			return imp.Name.Name
		}
		parts := strings.Split(targetPath, "/")
		return parts[len(parts)-1]
	}
	return ""
}

// exprGuaranteedCreateNoWindow reports whether expr unconditionally sets bit
// 0x08000000 (CREATE_NO_WINDOW) via golang.org/x/sys/windows.CREATE_NO_WINDOW,
// a verified constant with bit 0x08000000 set, or bitwise OR `|` (never `&^`,
// `&`, `^`, etc. that could clear the bit).
func exprGuaranteedCreateNoWindow(expr ast.Expr, winAlias string, pkgConsts map[string]uint64) bool {
	switch e := expr.(type) {
	case *ast.ParenExpr:
		return exprGuaranteedCreateNoWindow(e.X, winAlias, pkgConsts)
	case *ast.BasicLit:
		if e.Kind != token.INT {
			return false
		}
		v, err := strconv.ParseUint(e.Value, 0, 64)
		return err == nil && (v&winCreateNoWindowBit) != 0
	case *ast.SelectorExpr:
		id, ok := e.X.(*ast.Ident)
		return ok && winAlias != "" && id.Name == winAlias && e.Sel.Name == "CREATE_NO_WINDOW"
	case *ast.Ident:
		v, ok := pkgConsts[e.Name]
		return ok && (v&winCreateNoWindowBit) != 0
	case *ast.BinaryExpr:
		if e.Op == token.OR {
			return exprGuaranteedCreateNoWindow(e.X, winAlias, pkgConsts) || exprGuaranteedCreateNoWindow(e.Y, winAlias, pkgConsts)
		}
		return false
	default:
		return false
	}
}

func sysProcAttrHidesConsole(expr ast.Expr, winAlias string, pkgConsts map[string]uint64) bool {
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
			if exprGuaranteedCreateNoWindow(kv.Value, winAlias, pkgConsts) {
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

func snapshotHidden(active map[string]*cmdBinding) map[*cmdBinding]bool {
	snap := make(map[*cmdBinding]bool, len(active))
	for _, b := range active {
		if b != nil {
			snap[b] = b.hidden
		}
	}
	return snap
}

func restoreHidden(snap map[*cmdBinding]bool) {
	for b, wasHidden := range snap {
		b.hidden = wasHidden
	}
}

// TestWindowsBackgroundExecHidesConsole verifies EVERY exec.Command /
// exec.CommandContext callsite in Windows-compiled production code (including
// closures, package initializers, and release-tag files) hides its own console
// window via path-sensitive sequential per-binding tracking of HideConsole or
// verified HideWindow/CREATE_NO_WINDOW SysProcAttr, unless that exact callsite
// is individually allowlisted.
func TestWindowsBackgroundExecHidesConsole(t *testing.T) {
	all := sources(t)
	pkgUintConsts := collectPackageUintConsts(all)
	seenAllow := map[string]bool{}
	for _, s := range all {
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
		winAlias := findImportAlias(s.file, "golang.org/x/sys/windows")
		uintConsts := pkgUintConsts[s.dir()]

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
										if b := active[id.Name]; b != nil && sysProcAttrHidesConsole(rhs, winAlias, uintConsts) {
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
						ifScope := maps.Clone(active)
						if st.Init != nil {
							walkStmts([]ast.Stmt{st.Init}, ifScope)
						}
						walkExpr(st.Cond, ifScope)
						before := snapshotHidden(ifScope)
						walkStmts(st.Body.List, maps.Clone(ifScope))
						thenHidden := snapshotHidden(ifScope)
						restoreHidden(before)
						var elseHidden map[*cmdBinding]bool
						if st.Else != nil {
							walkStmts([]ast.Stmt{st.Else}, maps.Clone(ifScope))
							elseHidden = snapshotHidden(ifScope)
							restoreHidden(before)
						}
						for b, wasHidden := range before {
							b.hidden = wasHidden || (elseHidden != nil && thenHidden[b] && elseHidden[b])
						}
					case *ast.BlockStmt:
						walkStmts(st.List, maps.Clone(active))
					case *ast.ForStmt:
						forScope := maps.Clone(active)
						if st.Init != nil {
							walkStmts([]ast.Stmt{st.Init}, forScope)
						}
						walkExpr(st.Cond, forScope)
						before := snapshotHidden(forScope)
						walkStmts(st.Body.List, maps.Clone(forScope))
						if st.Post != nil {
							walkStmts([]ast.Stmt{st.Post}, maps.Clone(forScope))
						}
						restoreHidden(before)
					case *ast.RangeStmt:
						walkExpr(st.X, active)
						before := snapshotHidden(active)
						walkStmts(st.Body.List, maps.Clone(active))
						restoreHidden(before)
					case *ast.SwitchStmt:
						swScope := maps.Clone(active)
						if st.Init != nil {
							walkStmts([]ast.Stmt{st.Init}, swScope)
						}
						walkExpr(st.Tag, swScope)
						before := snapshotHidden(swScope)
						hasDefault := false
						allHid := make(map[*cmdBinding]bool, len(before))
						for b := range before {
							allHid[b] = true
						}
						for _, clause := range st.Body.List {
							cc, ok := clause.(*ast.CaseClause)
							if !ok {
								continue
							}
							if cc.List == nil {
								hasDefault = true
							}
							restoreHidden(before)
							walkStmts(cc.Body, maps.Clone(swScope))
							for b := range before {
								if !b.hidden {
									allHid[b] = false
								}
							}
						}
						for b, wasHidden := range before {
							b.hidden = wasHidden || (hasDefault && allHid[b])
						}
					case *ast.TypeSwitchStmt:
						swScope := maps.Clone(active)
						if st.Init != nil {
							walkStmts([]ast.Stmt{st.Init}, swScope)
						}
						before := snapshotHidden(swScope)
						hasDefault := false
						allHid := make(map[*cmdBinding]bool, len(before))
						for b := range before {
							allHid[b] = true
						}
						for _, clause := range st.Body.List {
							cc, ok := clause.(*ast.CaseClause)
							if !ok {
								continue
							}
							if cc.List == nil {
								hasDefault = true
							}
							restoreHidden(before)
							walkStmts(cc.Body, maps.Clone(swScope))
							for b := range before {
								if !b.hidden {
									allHid[b] = false
								}
							}
						}
						for b, wasHidden := range before {
							b.hidden = wasHidden || (hasDefault && allHid[b])
						}
					case *ast.SelectStmt:
						before := snapshotHidden(active)
						allHid := make(map[*cmdBinding]bool, len(before))
						for b := range before {
							allHid[b] = len(st.Body.List) > 0
						}
						for _, clause := range st.Body.List {
							cc, ok := clause.(*ast.CommClause)
							if !ok {
								continue
							}
							restoreHidden(before)
							walkStmts(cc.Body, maps.Clone(active))
							for b := range before {
								if !b.hidden {
									allHid[b] = false
								}
							}
						}
						for b, wasHidden := range before {
							b.hidden = wasHidden || allHid[b]
						}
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
