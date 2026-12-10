package archtest

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/build"
	"go/parser"
	"go/printer"
	"go/token"
	"maps"
	"path/filepath"
	"strings"
	"testing"
)

type execAllowEntry struct {
	arg0   string
	reason string
}

// interactiveOrDetachedExecAllowlist documents exact Windows-compiled production
// callsites (<relpath>:<receiverQualifiedOwner>#<1-based-call-index>) together
// with the rendered executable-argument expression (`arg0`) whose exec.Command*
// intentionally does not use HideConsole / executil.CommandHidden.
var interactiveOrDetachedExecAllowlist = map[string]execAllowEntry{
	"internal/app/endpoints_flow.go:(*App).OpenVMEndpoint#1":                {arg0: "spec.exe", reason: "launches interactive external viewer/terminal for VM endpoint"},
	"internal/app/ssh_flow.go:(*App).OpenSSHTerminal#1":                     {arg0: "spec.exe", reason: "opens interactive SSH terminal window (non-Windows/custom spec)"},
	"internal/app/ssh_flow.go:(*App).OpenSSHTerminal#2":                     {arg0: "wt", reason: "opens interactive Windows Terminal SSH tab"},
	"internal/app/ssh_flow.go:(*App).OpenSSHTerminal#3":                     {arg0: "ps", reason: "opens interactive PowerShell SSH window"},
	"internal/app/ssh_flow.go:(*App).OpenVSCodeSSH#1":                       {arg0: "bin", reason: "opens external VS Code editor window"},
	"internal/cli/handoff_windows.go:spawnWindowWithDataRoot#1":             {arg0: "exe", reason: "hands off control to desktop GUI executable"},
	"internal/host/open_windows.go:OpenFolder#1":                            {arg0: `"explorer.exe"`, reason: "launches Windows Explorer desktop window"},
	"internal/host/open_windows.go:RevealFile#1":                            {arg0: `"explorer.exe"`, reason: "launches Windows Explorer desktop window"},
	"internal/macos/applevz/restore.go:(*Driver).queryRestoreImage#1":       {arg0: "path", reason: "Apple Virtualization.framework helper only runs on macOS"},
	"internal/macos/applevz/runner.go:(*Driver).runProbe#1":                 {arg0: "path", reason: "Apple Virtualization.framework helper only runs on macOS"},
	"internal/macos/applevz/runner.go:(*Driver).invoke#1":                   {arg0: "path", reason: "Apple Virtualization.framework helper only runs on macOS"},
	"internal/macos/applevz/runner.go:(*Driver).launch#1":                   {arg0: "path", reason: "Apple Virtualization.framework helper only runs on macOS"},
	"internal/macos/stambhadriver/stambha.go:(*StambhaDriver).Start#1":      {arg0: "plan.Exe", reason: "QEMU display launch uses stambhaStartProcess (CREATE_NO_WINDOW without SW_HIDE so Vulkan window shows)"},
	"internal/macos/stambhadriver/stambha_windows.go:stambhaStartProcess#1": {arg0: "cmd.Path", reason: "in-job retry of stambhaStartProcess using CREATE_NO_WINDOW without SW_HIDE so Vulkan display window shows"},
	"internal/plugin/broker.go:(*Broker).spawnManagedVMProcessChecked#1":    {arg0: "exePath", reason: "managed VM child process configured via sidecarproc"},
	"internal/plugin/sidecar.go:(*SidecarSupervisor).spawnInstance#1":       {arg0: "s.opts.ExePath", reason: "sidecar child process configured via sidecarproc"},
	"internal/selfupdate/launch_windows.go:startDetached#1":                 {arg0: "exe", reason: "launches replacement GUI executable with visible window"},
	"pkg/drivertest/sidecar_runner.go:startSidecar#1":                       {arg0: "sc.ExePath", reason: "conformance harness launches test sidecar over stdio pipes"},
}

func filterSourcesForWindowsTarget(t *testing.T, all []source, tags []string) []source {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}
	ctx := build.Default
	ctx.GOOS = "windows"
	ctx.GOARCH = "amd64"
	ctx.BuildTags = tags

	var matched []source
	for _, s := range all {
		if s.isTest() || isGeneratedGoSource(s) || strings.HasPrefix(s.rel, "scripts/") {
			continue
		}
		absPath := filepath.Join(root, filepath.FromSlash(s.rel))
		ok, err := ctx.MatchFile(filepath.Dir(absPath), filepath.Base(absPath))
		if err != nil {
			t.Fatalf("build.Context.MatchFile(%s): %v", s.rel, err)
		}
		if ok {
			matched = append(matched, s)
		}
	}
	return matched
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

func renderExprShort(fset *token.FileSet, expr ast.Expr) string {
	if expr == nil {
		return ""
	}
	var buf bytes.Buffer
	if err := printer.Fprint(&buf, fset, expr); err != nil {
		return ""
	}
	return buf.String()
}

func formatFuncOwnerName(d *ast.FuncDecl) string {
	if d.Recv == nil || len(d.Recv.List) == 0 {
		return d.Name.Name
	}
	recvStr := renderExprShort(token.NewFileSet(), d.Recv.List[0].Type)
	if strings.HasPrefix(recvStr, "*") {
		return fmt.Sprintf("(%s).%s", recvStr, d.Name.Name)
	}
	return fmt.Sprintf("%s.%s", recvStr, d.Name.Name)
}

func execCommandArg0(fset *token.FileSet, call *ast.CallExpr) string {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return ""
	}
	idx := 0
	if sel.Sel.Name == "CommandContext" {
		idx = 1
	}
	if idx < len(call.Args) {
		return renderExprShort(fset, call.Args[idx])
	}
	return ""
}

// referencesSysProcAttr reports whether varName.SysProcAttr is accessed
// anywhere in root (covering direct assignment, field writes, and pointer
// aliases such as `p := cmd.SysProcAttr; p.HideWindow = false`).
func referencesSysProcAttr(root ast.Node, varName string) bool {
	found := false
	ast.Inspect(root, func(n ast.Node) bool {
		if found {
			return false
		}
		sel, ok := n.(*ast.SelectorExpr)
		if !ok || sel.Sel.Name != "SysProcAttr" {
			return true
		}
		x := sel.X
		for {
			p, ok := x.(*ast.ParenExpr)
			if !ok {
				break
			}
			x = p.X
		}
		if id, ok := x.(*ast.Ident); ok && id.Name == varName {
			found = true
			return false
		}
		return true
	})
	return found
}

func addFieldNamesToMap(dst map[string]bool, fl *ast.FieldList) {
	if fl == nil {
		return
	}
	for _, f := range fl.List {
		for _, n := range f.Names {
			if n.Name != "" && n.Name != "_" {
				dst[n.Name] = true
			}
		}
	}
}

// analyzeFileExecHideConsole enforces a strict, single-pass syntactic invariant
// on every exec.Command / exec.CommandContext call outside internal/executil:
// either it is uniquely allowlisted by <file>:<receiverQualifiedOwner>#<idx>
// + arg0, OR it is assigned to a single variable `v` whose IMMEDIATELY next
// statement in the same block is `<unshadowed host|executil>.HideConsole(v)`
// and `v.SysProcAttr` is never mutated anywhere in the enclosing function.
func analyzeFileExecHideConsole(
	fset *token.FileSet,
	relPath string,
	pkgDir string,
	file *ast.File,
	allowlist map[string]execAllowEntry,
	seenAllow map[string]int,
) []string {
	execAlias := findStdImportAlias(file, "os/exec")
	if execAlias == "" {
		return nil
	}
	hostAlias := findImportAlias(file, "github.com/Nwflower/reims-go/internal/host")
	executilAlias := findImportAlias(file, "github.com/Nwflower/reims-go/internal/executil")

	isExecCmd := func(expr ast.Expr) (*ast.CallExpr, bool) {
		call, ok := expr.(*ast.CallExpr)
		if !ok {
			return nil, false
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return nil, false
		}
		id, ok := sel.X.(*ast.Ident)
		return call, ok && id.Name == execAlias && (sel.Sel.Name == "Command" || sel.Sel.Name == "CommandContext")
	}

	isValidImmediateHideStmt := func(stmt ast.Stmt, varName string, declared map[string]bool) bool {
		es, ok := stmt.(*ast.ExprStmt)
		if !ok {
			return false
		}
		call, ok := es.X.(*ast.CallExpr)
		if !ok || len(call.Args) != 1 {
			return false
		}
		arg, ok := call.Args[0].(*ast.Ident)
		if !ok || arg.Name != varName {
			return false
		}
		switch fn := call.Fun.(type) {
		case *ast.SelectorExpr:
			id, ok := fn.X.(*ast.Ident)
			if !ok || fn.Sel.Name != "HideConsole" || declared[id.Name] {
				return false
			}
			return (hostAlias != "" && id.Name == hostAlias) || (executilAlias != "" && id.Name == executilAlias)
		case *ast.Ident:
			return pkgDir == "internal/host" && fn.Name == "HideConsole" && !declared["HideConsole"]
		default:
			return false
		}
	}

	var issues []string

	checkOwner := func(ownerName string, root ast.Node, fnType *ast.FuncType, recv *ast.FieldList) {
		// Walk statements lexically so inner-block variable declarations only
		// shadow imports within their own scope (never outer/sibling blocks).
		safeCalls := map[*ast.CallExpr]bool{}
		var walkStmtsLex func(stmts []ast.Stmt, shadowed map[string]bool)
		var walkExprLex func(expr ast.Expr, shadowed map[string]bool)

		walkExprLex = func(expr ast.Expr, shadowed map[string]bool) {
			if expr == nil {
				return
			}
			ast.Inspect(expr, func(n ast.Node) bool {
				if lit, ok := n.(*ast.FuncLit); ok {
					litSh := maps.Clone(shadowed)
					addFieldNamesToMap(litSh, lit.Type.Params)
					addFieldNamesToMap(litSh, lit.Type.Results)
					walkStmtsLex(lit.Body.List, litSh)
					return false
				}
				return true
			})
		}

		walkStmtsLex = func(stmts []ast.Stmt, shadowed map[string]bool) {
			for i, stmt := range stmts {
				switch st := stmt.(type) {
				case *ast.LabeledStmt:
					walkStmtsLex([]ast.Stmt{st.Stmt}, shadowed)
				case *ast.AssignStmt:
					if len(st.Lhs) == 1 && len(st.Rhs) == 1 {
						if id, ok := st.Lhs[0].(*ast.Ident); ok && id.Name != "_" {
							if call, ok := isExecCmd(st.Rhs[0]); ok && !shadowed[execAlias] {
								nextSh := maps.Clone(shadowed)
								if st.Tok == token.DEFINE {
									nextSh[id.Name] = true
								}
								if i+1 < len(stmts) && isValidImmediateHideStmt(stmts[i+1], id.Name, nextSh) && !referencesSysProcAttr(root, id.Name) {
									safeCalls[call] = true
								}
							}
						}
					}
					for _, lhs := range st.Lhs {
						walkExprLex(lhs, shadowed)
					}
					for _, rhs := range st.Rhs {
						walkExprLex(rhs, shadowed)
					}
					if st.Tok == token.DEFINE {
						for _, lhs := range st.Lhs {
							if id, ok := lhs.(*ast.Ident); ok && id.Name != "_" {
								shadowed[id.Name] = true
							}
						}
					}
				case *ast.DeclStmt:
					if gd, ok := st.Decl.(*ast.GenDecl); ok {
						for _, sp := range gd.Specs {
							if vs, ok := sp.(*ast.ValueSpec); ok {
								for _, val := range vs.Values {
									walkExprLex(val, shadowed)
								}
								for _, name := range vs.Names {
									if name.Name != "_" {
										shadowed[name.Name] = true
									}
								}
							}
						}
					}
				case *ast.ExprStmt:
					walkExprLex(st.X, shadowed)
				case *ast.BlockStmt:
					walkStmtsLex(st.List, maps.Clone(shadowed))
				case *ast.IfStmt:
					ifSh := maps.Clone(shadowed)
					if st.Init != nil {
						walkStmtsLex([]ast.Stmt{st.Init}, ifSh)
					}
					walkExprLex(st.Cond, ifSh)
					walkStmtsLex(st.Body.List, maps.Clone(ifSh))
					if st.Else != nil {
						walkStmtsLex([]ast.Stmt{st.Else}, maps.Clone(ifSh))
					}
				case *ast.ForStmt:
					forSh := maps.Clone(shadowed)
					if st.Init != nil {
						walkStmtsLex([]ast.Stmt{st.Init}, forSh)
					}
					walkExprLex(st.Cond, forSh)
					if st.Post != nil {
						walkStmtsLex([]ast.Stmt{st.Post}, forSh)
					}
					walkStmtsLex(st.Body.List, maps.Clone(forSh))
				case *ast.RangeStmt:
					walkExprLex(st.X, shadowed)
					rSh := maps.Clone(shadowed)
					if st.Tok == token.DEFINE {
						if id, ok := st.Key.(*ast.Ident); ok && id.Name != "_" {
							rSh[id.Name] = true
						}
						if id, ok := st.Value.(*ast.Ident); ok && id.Name != "_" {
							rSh[id.Name] = true
						}
					}
					walkStmtsLex(st.Body.List, rSh)
				case *ast.SwitchStmt:
					swSh := maps.Clone(shadowed)
					if st.Init != nil {
						walkStmtsLex([]ast.Stmt{st.Init}, swSh)
					}
					walkExprLex(st.Tag, swSh)
					for _, cl := range st.Body.List {
						if cc, ok := cl.(*ast.CaseClause); ok {
							for _, e := range cc.List {
								walkExprLex(e, swSh)
							}
							walkStmtsLex(cc.Body, maps.Clone(swSh))
						}
					}
				case *ast.TypeSwitchStmt:
					swSh := maps.Clone(shadowed)
					if st.Init != nil {
						walkStmtsLex([]ast.Stmt{st.Init}, swSh)
					}
					if st.Assign != nil {
						walkStmtsLex([]ast.Stmt{st.Assign}, swSh)
					}
					for _, cl := range st.Body.List {
						if cc, ok := cl.(*ast.CaseClause); ok {
							walkStmtsLex(cc.Body, maps.Clone(swSh))
						}
					}
				case *ast.SelectStmt:
					for _, cl := range st.Body.List {
						if cc, ok := cl.(*ast.CommClause); ok {
							cSh := maps.Clone(shadowed)
							if cc.Comm != nil {
								walkStmtsLex([]ast.Stmt{cc.Comm}, cSh)
							}
							walkStmtsLex(cc.Body, cSh)
						}
					}
				case *ast.ReturnStmt:
					for _, r := range st.Results {
						walkExprLex(r, shadowed)
					}
				case *ast.DeferStmt:
					walkExprLex(st.Call, shadowed)
				case *ast.GoStmt:
					walkExprLex(st.Call, shadowed)
				case *ast.SendStmt:
					walkExprLex(st.Chan, shadowed)
					walkExprLex(st.Value, shadowed)
				}
			}
		}

		initSh := map[string]bool{}
		addFieldNamesToMap(initSh, recv)
		if fnType != nil {
			addFieldNamesToMap(initSh, fnType.Params)
			addFieldNamesToMap(initSh, fnType.Results)
		}
		switch r := root.(type) {
		case *ast.BlockStmt:
			walkStmtsLex(r.List, initSh)
		case ast.Expr:
			walkExprLex(r, initSh)
		}

		// Single deterministic pass over all exec.Command* calls assigns unique indices.
		callSeq := 0
		ast.Inspect(root, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			if _, isExec := isExecCmd(call); !isExec {
				return true
			}
			callSeq++
			if safeCalls[call] {
				return true
			}
			key := fmt.Sprintf("%s:%s#%d", relPath, ownerName, callSeq)
			arg0 := execCommandArg0(fset, call)
			if entry, ok := allowlist[key]; ok {
				seenAllow[key]++
				if entry.arg0 != "" && arg0 != entry.arg0 {
					pos := fset.Position(call.Pos())
					issues = append(issues, fmt.Sprintf("%s:%d (%s): allowlist entry %s expects arg0=%q, got %q (callsite shifted?)", relPath, pos.Line, ownerName, key, entry.arg0, arg0))
				}
				return true
			}
			pos := fset.Position(call.Pos())
			issues = append(issues, fmt.Sprintf("%s:%d (%s #%d): Windows subprocess via %s.Command* must use executil.CommandHidden/RunHidden or immediately call host.HideConsole/executil.HideConsole on the next statement without mutating SysProcAttr", relPath, pos.Line, ownerName, callSeq, execAlias))
			return true
		})
	}

	for _, decl := range file.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			if d.Body != nil {
				checkOwner(formatFuncOwnerName(d), d.Body, d.Type, d.Recv)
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
					checkOwner(name, val, nil, nil)
				}
			}
		}
	}
	return issues
}

// TestWindowsBackgroundExecHidesConsole verifies EVERY exec.Command /
// exec.CommandContext callsite across default, release, and desktop+production
// Windows build targets using Go's real build matcher.
func TestWindowsBackgroundExecHidesConsole(t *testing.T) {
	all := sources(t)
	seenAcrossBuilds := map[string]bool{}

	targets := []struct {
		name string
		tags []string
	}{
		{name: "windows/amd64", tags: nil},
		{name: "windows/amd64+release", tags: []string{"release"}},
		{name: "windows/amd64+desktop,production", tags: []string{"desktop", "production"}},
	}

	for _, target := range targets {
		targetSources := filterSourcesForWindowsTarget(t, all, target.tags)
		seenInTarget := map[string]int{}
		for _, s := range targetSources {
			if s.dir() == "internal/executil" {
				continue
			}
			for _, msg := range analyzeFileExecHideConsole(fileSet, s.rel, s.dir(), s.file, interactiveOrDetachedExecAllowlist, seenInTarget) {
				t.Errorf("[%s] %s", target.name, msg)
			}
		}
		for key, count := range seenInTarget {
			seenAcrossBuilds[key] = true
			if count > 1 {
				t.Errorf("[%s] allowlist key %s matched %d callsites; keys must uniquely identify one callsite", target.name, key, count)
			}
		}
	}

	for key := range interactiveOrDetachedExecAllowlist {
		if !seenAcrossBuilds[key] {
			t.Errorf("interactiveOrDetachedExecAllowlist entry %s no longer matches any Windows os/exec callsite; remove it", key)
		}
	}
}

func TestExecHideConsoleAnalyzerEdgeCases(t *testing.T) {
	cases := []struct {
		name       string
		src        string
		wantIssues bool
	}{
		{
			name: "immediate_host_HideConsole_accepted",
			src: `package p
import ("os/exec"; "github.com/Nwflower/reims-go/internal/host")
func f() { cmd := exec.Command("a"); host.HideConsole(cmd); _ = cmd.Run() }`,
			wantIssues: false,
		},
		{
			name: "run_before_hide_rejected",
			src: `package p
import ("os/exec"; "github.com/Nwflower/reims-go/internal/host")
func f() { cmd := exec.Command("a"); _ = cmd.Run(); host.HideConsole(cmd) }`,
			wantIssues: true,
		},
		{
			name: "defer_hide_rejected",
			src: `package p
import ("os/exec"; "github.com/Nwflower/reims-go/internal/host")
func f() { cmd := exec.Command("a"); defer host.HideConsole(cmd); _ = cmd.Run() }`,
			wantIssues: true,
		},
		{
			name: "subsequent_SysProcAttr_mutation_rejected",
			src: `package p
import ("os/exec"; "github.com/Nwflower/reims-go/internal/host")
func f(ok bool) {
	cmd := exec.Command("a")
	host.HideConsole(cmd)
	if ok { cmd.SysProcAttr = nil }
	_ = cmd.Run()
}`,
			wantIssues: true,
		},
		{
			name: "arbitrary_method_named_HideConsole_rejected",
			src: `package p
import "os/exec"
type fake struct{}
func (fake) HideConsole(*exec.Cmd) {}
func f(x fake) { cmd := exec.Command("a"); x.HideConsole(cmd); _ = cmd.Run() }`,
			wantIssues: true,
		},
		{
			name: "shadowed_host_import_rejected",
			src: `package p
import ("os/exec"; "github.com/Nwflower/reims-go/internal/host")
type fake struct{}
func (fake) HideConsole(*exec.Cmd) {}
func f(host fake) { cmd := exec.Command("a"); host.HideConsole(cmd); _ = cmd.Run() }`,
			wantIssues: true,
		},
		{
			name: "pointer_alias_SysProcAttr_mutation_rejected",
			src: `package p
import ("os/exec"; "github.com/Nwflower/reims-go/internal/host")
func f() {
	cmd := exec.Command("a")
	host.HideConsole(cmd)
	p := cmd.SysProcAttr
	p.HideWindow = false
	_ = cmd.Run()
}`,
			wantIssues: true,
		},
		{
			name: "parenthesized_SysProcAttr_mutation_rejected",
			src: `package p
import ("os/exec"; "github.com/Nwflower/reims-go/internal/host")
func f() {
	cmd := exec.Command("a")
	host.HideConsole(cmd)
	(cmd).SysProcAttr = nil
	_ = cmd.Run()
}`,
			wantIssues: true,
		},
		{
			name: "unrelated_inner_host_var_does_not_shadow_outer_HideConsole",
			src: `package p
import ("os/exec"; "github.com/Nwflower/reims-go/internal/host")
func f(ok bool) {
	if ok { host := "127.0.0.1"; _ = host }
	cmd := exec.Command("a")
	host.HideConsole(cmd)
	_ = cmd.Run()
}`,
			wantIssues: false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fset := token.NewFileSet()
			f, err := parser.ParseFile(fset, "sample.go", tc.src, 0)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			issues := analyzeFileExecHideConsole(fset, "sample.go", "internal/sample", f, nil, map[string]int{})
			if tc.wantIssues && len(issues) == 0 {
				t.Fatalf("expected analyzer to flag %s, got no issues", tc.name)
			}
			if !tc.wantIssues && len(issues) > 0 {
				t.Fatalf("expected %s to pass, got issues: %v", tc.name, issues)
			}
		})
	}
}
