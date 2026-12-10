package archtest

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/build"
	"go/parser"
	"go/printer"
	"go/token"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

type execAllowEntry struct {
	arg0   string
	reason string
}

// interactiveOrDetachedExecAllowlist documents exact Windows-compiled production
// callsites (<relpath>:<receiverQualifiedOwner>#<1-based-call-index>) together
// with the rendered executable-argument expression (`arg0`) so duplicate keys
// or inserted callsites that shift call indices are detected immediately.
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
	"internal/plugin/broker.go:(*Broker).spawnManagedVMProcessChecked#1":    {arg0: "exePath", reason: "managed VM child process configured via sidecarproc"},
	"internal/plugin/sidecar.go:(*SidecarSupervisor).spawnInstance#1":       {arg0: "s.opts.ExePath", reason: "sidecar child process configured via sidecarproc"},
	"internal/selfupdate/launch_windows.go:startDetached#1":                 {arg0: "exe", reason: "launches replacement GUI executable with visible window"},
	"pkg/drivertest/sidecar_runner.go:startSidecar#1":                       {arg0: "sc.ExePath", reason: "conformance harness launches test sidecar over stdio pipes"},
}

const winCreateNoWindowBit uint64 = 0x08000000

type lexObj struct {
	name string
}

type lexScope struct {
	parent *lexScope
	objs   map[string]*lexObj
}

func newLexScope(parent *lexScope) *lexScope {
	return &lexScope{parent: parent, objs: map[string]*lexObj{}}
}

func (s *lexScope) define(name string) *lexObj {
	if name == "" || name == "_" {
		return nil
	}
	obj := &lexObj{name: name}
	s.objs[name] = obj
	return obj
}

func (s *lexScope) lookup(name string) *lexObj {
	for cur := s; cur != nil; cur = cur.parent {
		if obj, ok := cur.objs[name]; ok {
			return obj
		}
	}
	return nil
}

func (s *lexScope) defineFieldList(fl *ast.FieldList) {
	if fl == nil {
		return
	}
	for _, f := range fl.List {
		for _, n := range f.Names {
			s.define(n.Name)
		}
	}
}

func exprGuaranteedCreateNoWindow(expr ast.Expr, winAlias string, pkgConsts map[string]uint64, scope *lexScope) bool {
	switch e := expr.(type) {
	case *ast.ParenExpr:
		return exprGuaranteedCreateNoWindow(e.X, winAlias, pkgConsts, scope)
	case *ast.BasicLit:
		if e.Kind != token.INT {
			return false
		}
		v, err := strconv.ParseUint(e.Value, 0, 64)
		return err == nil && (v&winCreateNoWindowBit) != 0
	case *ast.SelectorExpr:
		id, ok := e.X.(*ast.Ident)
		return ok && winAlias != "" && scope.lookup(id.Name) == nil && id.Name == winAlias && e.Sel.Name == "CREATE_NO_WINDOW"
	case *ast.Ident:
		if scope.lookup(e.Name) != nil {
			return false
		}
		v, ok := pkgConsts[e.Name]
		return ok && (v&winCreateNoWindowBit) != 0
	case *ast.BinaryExpr:
		if e.Op == token.OR {
			return exprGuaranteedCreateNoWindow(e.X, winAlias, pkgConsts, scope) || exprGuaranteedCreateNoWindow(e.Y, winAlias, pkgConsts, scope)
		}
		return false
	default:
		return false
	}
}

func parseSysProcAttrHiding(expr ast.Expr, winAlias string, pkgConsts map[string]uint64, scope *lexScope) (hw, cnw bool) {
	if unary, ok := expr.(*ast.UnaryExpr); ok && unary.Op == token.AND {
		expr = unary.X
	}
	comp, ok := expr.(*ast.CompositeLit)
	if !ok {
		return false, false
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
			if val, ok := kv.Value.(*ast.Ident); ok && scope.lookup(val.Name) == nil && val.Name == "true" {
				hw = true
			}
		case "CreationFlags":
			if exprGuaranteedCreateNoWindow(kv.Value, winAlias, pkgConsts, scope) {
				cnw = true
			}
		}
	}
	return hw, cnw
}

// filterSourcesForWindowsTarget selects the exact non-test Go source files
// compiled under GOOS=windows, GOARCH=amd64 with the given build tags using
// go/build.Context.MatchFile (matching Go's real filename + //go:build rules).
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

func collectPackageUintConstsForTarget(targetSources []source) map[string]map[string]uint64 {
	rawByPkg := map[string]map[string]uintConstEntry{}
	for _, s := range targetSources {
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

// TestWindowsBackgroundExecHidesConsole verifies EVERY exec.Command /
// exec.CommandContext callsite across both default and release Windows build
// targets using Go's real build matcher, lexical object identity, launch-site
// checks, independent HideWindow/CreationFlags tracking, and verified
// HideConsole / CREATE_NO_WINDOW provenance.
func TestWindowsBackgroundExecHidesConsole(t *testing.T) {
	all := sources(t)
	seenAcrossBuilds := map[string]bool{}

	targets := []struct {
		name string
		tags []string
	}{
		{name: "windows/amd64", tags: nil},
		{name: "windows/amd64+release", tags: []string{"release"}},
	}

	for _, target := range targets {
		targetSources := filterSourcesForWindowsTarget(t, all, target.tags)
		pkgUintConsts := collectPackageUintConstsForTarget(targetSources)
		seenInTarget := map[string]int{}

		for _, s := range targetSources {
			if s.dir() == "internal/executil" {
				continue
			}
			findings := analyzeFileExecHideConsole(fileSet, s.rel, s.dir(), s.file, pkgUintConsts[s.dir()], interactiveOrDetachedExecAllowlist, seenInTarget)
			for _, msg := range findings {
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
			name: "loop_revoke_then_break_rejected",
			src: `package p
import ("os/exec"; "github.com/Nwflower/reims-go/internal/host")
func f(ok bool) {
	cmd := exec.Command("a")
	host.HideConsole(cmd)
loop:
	for ok {
		cmd.SysProcAttr = nil
		break loop
	}
	_ = cmd.Run()
}`,
			wantIssues: true,
		},
		{
			name: "inner_shadowed_cmd_does_not_hide_outer",
			src: `package p
import ("os/exec"; "github.com/Nwflower/reims-go/internal/host")
func f() {
	cmd := exec.Command("outer")
	{
		cmd := exec.Command("inner")
		host.HideConsole(cmd)
		_ = cmd.Run()
	}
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
			name: "independent_HideWindow_and_CreationFlags_preserved",
			src: `package p
import ("os/exec"; "syscall")
func f() {
	cmd := exec.Command("a")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	cmd.SysProcAttr.CreationFlags = 0
	_ = cmd.Run()
}`,
			wantIssues: false,
		},
		{
			name: "clearing_only_active_flag_rejected",
			src: `package p
import ("os/exec"; "syscall")
func f() {
	cmd := exec.Command("a")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	cmd.SysProcAttr.HideWindow = false
	_ = cmd.Run()
}`,
			wantIssues: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fset := token.NewFileSet()
			f, err := parser.ParseFile(fset, "sample.go", tc.src, 0)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			issues := analyzeFileExecHideConsole(fset, "sample.go", "internal/sample", f, nil, nil, map[string]int{})
			if tc.wantIssues && len(issues) == 0 {
				t.Fatalf("expected analyzer to flag %s, got no issues", tc.name)
			}
			if !tc.wantIssues && len(issues) > 0 {
				t.Fatalf("expected %s to pass, got issues: %v", tc.name, issues)
			}
		})
	}
}
