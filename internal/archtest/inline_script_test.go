package archtest

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

const maxInlineScriptLines = 80

type stringConstScope struct {
	parent   *stringConstScope
	raw      map[string]ast.Expr
	resolved map[string]string
	failed   map[string]bool
	shadowed map[string]bool
}

func newStringConstScope(parent *stringConstScope) *stringConstScope {
	return &stringConstScope{
		parent:   parent,
		raw:      map[string]ast.Expr{},
		resolved: map[string]string{},
		failed:   map[string]bool{},
		shadowed: map[string]bool{},
	}
}

func (s *stringConstScope) shadow(name string) {
	if name == "" || name == "_" {
		return
	}
	s.shadowed[name] = true
	delete(s.raw, name)
	delete(s.resolved, name)
	delete(s.failed, name)
}

func (s *stringConstScope) shadowFieldList(fl *ast.FieldList) {
	if fl == nil {
		return
	}
	for _, f := range fl.List {
		for _, n := range f.Names {
			s.shadow(n.Name)
		}
	}
}

// addPackageConstDecl registers package-level const specs where forward
// references within the same package are legal in Go.
func (s *stringConstScope) addPackageConstDecl(gd *ast.GenDecl) {
	if gd == nil || gd.Tok != token.CONST {
		return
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
			if i >= len(vals) || name.Name == "_" {
				continue
			}
			s.raw[name.Name] = vals[i]
			delete(s.resolved, name.Name)
			delete(s.failed, name.Name)
			delete(s.shadowed, name.Name)
		}
	}
}

// addLocalConstDecl evaluates and checks each local const ValueSpec in order
// (checking and evaluating RHS in the current scope BEFORE binding its LHS
// names) so both outer rebinding (`const x = x + "b"`) and intra-block
// concatenation (`const ( a = ...; b = a + ... )`) are handled accurately.
func (s *stringConstScope) addLocalConstDecl(fset *token.FileSet, relPath string, gd *ast.GenDecl, issues *[]string, reportedPos map[token.Pos]bool) {
	if gd == nil || gd.Tok != token.CONST {
		return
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
		for _, val := range vs.Values {
			checkInlineScriptExpr(fset, relPath, val, s, issues, reportedPos)
		}
		evaluated := make([]struct {
			name string
			pos  token.Pos
			val  string
			ok   bool
		}, 0, len(vs.Names))
		for i, name := range vs.Names {
			if name.Name == "_" {
				continue
			}
			if i >= len(vals) {
				evaluated = append(evaluated, struct {
					name string
					pos  token.Pos
					val  string
					ok   bool
				}{name: name.Name, pos: name.Pos()})
				continue
			}
			v, ok := evalScopedConstString(vals[i], s, map[string]bool{})
			evaluated = append(evaluated, struct {
				name string
				pos  token.Pos
				val  string
				ok   bool
			}{name: name.Name, pos: name.Pos(), val: v, ok: ok})
		}
		for _, item := range evaluated {
			if item.ok {
				s.resolved[item.name] = item.val
				delete(s.raw, item.name)
				delete(s.failed, item.name)
				delete(s.shadowed, item.name)
				lines := strings.Count(item.val, "\n") + 1
				if lines > maxInlineScriptLines && looksLikeInlineScript(item.val) && !reportedPos[item.pos] {
					reportedPos[item.pos] = true
					pos := fset.Position(item.pos)
					*issues = append(*issues, fmt.Sprintf("%s:%d: inline script string const %q has %d lines (> %d); move it to a standalone file loaded via //go:embed", relPath, pos.Line, item.name, lines, maxInlineScriptLines))
				}
			} else {
				// Non-string local const still shadows any outer string const.
				s.shadow(item.name)
			}
		}
	}
}

func (s *stringConstScope) lookupOwner(name string) *stringConstScope {
	for cur := s; cur != nil; cur = cur.parent {
		if cur.shadowed[name] {
			return nil
		}
		if _, ok := cur.resolved[name]; ok {
			return cur
		}
		if _, ok := cur.raw[name]; ok {
			return cur
		}
	}
	return nil
}

func evalScopedConstString(expr ast.Expr, scope *stringConstScope, visiting map[string]bool) (string, bool) {
	switch e := expr.(type) {
	case *ast.BasicLit:
		if e.Kind != token.STRING {
			return "", false
		}
		val, err := strconv.Unquote(e.Value)
		if err != nil {
			return "", false
		}
		return val, true
	case *ast.Ident:
		if scope == nil {
			return "", false
		}
		owner := scope.lookupOwner(e.Name)
		if owner == nil {
			return "", false
		}
		if v, ok := owner.resolved[e.Name]; ok {
			return v, true
		}
		if owner.failed[e.Name] {
			return "", false
		}
		visitKey := fmt.Sprintf("%p:%s", owner, e.Name)
		if visiting[visitKey] {
			return "", false
		}
		sub, ok := owner.raw[e.Name]
		if !ok {
			return "", false
		}
		visiting[visitKey] = true
		v, ok := evalScopedConstString(sub, owner, visiting)
		delete(visiting, visitKey)
		if ok {
			owner.resolved[e.Name] = v
		} else {
			owner.failed[e.Name] = true
		}
		return v, ok
	case *ast.BinaryExpr:
		if e.Op != token.ADD {
			return "", false
		}
		left, ok1 := evalScopedConstString(e.X, scope, visiting)
		right, ok2 := evalScopedConstString(e.Y, scope, visiting)
		if ok1 && ok2 {
			return left + right, true
		}
		return "", false
	case *ast.ParenExpr:
		return evalScopedConstString(e.X, scope, visiting)
	default:
		return "", false
	}
}

func collectPackageStringConstScopes(all []source) map[string]*stringConstScope {
	scopes := map[string]*stringConstScope{}
	for _, s := range all {
		if s.isTest() || isGeneratedGoSource(s) || strings.HasPrefix(s.rel, "scripts/") {
			continue
		}
		dir := s.dir()
		sc := scopes[dir]
		if sc == nil {
			sc = newStringConstScope(nil)
			scopes[dir] = sc
		}
		for _, decl := range s.file.Decls {
			if gd, ok := decl.(*ast.GenDecl); ok && gd.Tok == token.CONST {
				sc.addPackageConstDecl(gd)
			}
		}
	}
	return scopes
}

// isShellSetDirective matches real POSIX shell `set` strict-mode directives
// with exact option boundaries (e.g., `set -e`, `set -eu`, `set -euo pipefail`,
// `set -o errexit`), rejecting non-directives such as `set -example`.
func isShellSetDirective(line string) bool {
	fields := strings.Fields(line)
	if len(fields) < 2 || fields[0] != "set" {
		return false
	}
	flag := fields[1]
	if flag == "-o" {
		return len(fields) >= 3
	}
	if !strings.HasPrefix(flag, "-") || len(flag) < 2 {
		return false
	}
	hasStrict := false
	for _, ch := range flag[1:] {
		switch ch {
		case 'e', 'u':
			hasStrict = true
		case 'x', 'f', 'a', 'b', 'C', 'h', 'm', 'n', 'v', 'o':
		default:
			return false
		}
	}
	return hasStrict
}

func isShellIdent(s string) bool {
	if s == "" {
		return false
	}
	for i, ch := range s {
		if i == 0 {
			if !((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || ch == '_') {
				return false
			}
		} else {
			if !((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '_') {
				return false
			}
		}
	}
	return true
}

func isShellControlLine(line, nextLine string) bool {
	if strings.HasPrefix(line, "if [") || strings.HasPrefix(line, "if [[") {
		return true
	}
	fields := strings.Fields(line)
	if len(fields) >= 4 && fields[0] == "for" && isShellIdent(fields[1]) && fields[2] == "in" {
		if strings.Contains(line, ";do") || strings.Contains(line, "; do") ||
			nextLine == "do" || strings.HasPrefix(nextLine, "do ") ||
			strings.ContainsAny(line, `$"*'`+"`") {
			return true
		}
	}
	if strings.HasPrefix(line, "while [") || strings.HasPrefix(line, "while [[") || strings.HasPrefix(line, "while read ") ||
		(strings.HasPrefix(line, "while ") && (strings.Contains(line, ";do") || strings.Contains(line, "; do") || nextLine == "do")) {
		return true
	}
	if len(fields) >= 3 && fields[0] == "case" && fields[len(fields)-1] == "in" {
		return true
	}
	return false
}

func looksLikeInlineScript(body string) bool {
	trimmed := strings.TrimSpace(body)
	if strings.HasPrefix(trimmed, "#!/bin/") || strings.HasPrefix(trimmed, "#!/usr/bin/") {
		return true
	}
	rawLines := strings.Split(body, "\n")
	nonEmpty := make([]string, 0, len(rawLines))
	for _, rawLine := range rawLines {
		if line := strings.TrimSpace(rawLine); line != "" {
			nonEmpty = append(nonEmpty, line)
		}
	}
	var (
		hasShebang       bool
		hasLeadingSetFlg bool
		hasMidSetFlag    bool
		hasPowerShell    bool
		hasShellFn       bool
		hasShellCtrl     bool
		hasShellClose    bool
		sawFirstCodeLine bool
	)
	for i, line := range nonEmpty {
		nextLine := ""
		if i+1 < len(nonEmpty) {
			nextLine = nonEmpty[i+1]
		}
		if strings.HasPrefix(line, "#!/bin/") || strings.HasPrefix(line, "#!/usr/bin/") {
			hasShebang = true
		}
		if !sawFirstCodeLine && !strings.HasPrefix(line, "#") {
			sawFirstCodeLine = true
			if isShellSetDirective(line) {
				hasLeadingSetFlg = true
			}
		} else if isShellSetDirective(line) {
			hasMidSetFlag = true
		}
		if strings.Contains(line, "$ErrorActionPreference") || strings.HasPrefix(line, "param(") {
			hasPowerShell = true
		}
		if strings.HasSuffix(line, "() {") || strings.HasSuffix(line, "() (") {
			hasShellFn = true
		}
		if isShellControlLine(line, nextLine) {
			hasShellCtrl = true
		}
		if line == "done" || line == "fi" || line == "esac" {
			hasShellClose = true
		}
	}
	score := 0
	if hasShebang {
		score += 2
	}
	if hasLeadingSetFlg {
		score += 2
	} else if hasMidSetFlag {
		score++
	}
	if hasPowerShell {
		score += 2
	}
	if hasShellFn {
		score++
	}
	if hasShellCtrl {
		score++
		if hasShellClose {
			score++
		}
	}
	return score >= 2
}

func checkInlineScriptExpr(fset *token.FileSet, relPath string, expr ast.Expr, scope *stringConstScope, issues *[]string, reportedPos map[token.Pos]bool) {
	if expr == nil {
		return
	}
	visited := map[ast.Node]bool{}
	ast.Inspect(expr, func(n ast.Node) bool {
		if n == nil || visited[n] {
			return false
		}
		if lit, ok := n.(*ast.FuncLit); ok {
			litSc := newStringConstScope(scope)
			litSc.shadowFieldList(lit.Type.Params)
			litSc.shadowFieldList(lit.Type.Results)
			walkBlockInlineScripts(fset, relPath, lit.Body, litSc, issues, reportedPos)
			return false
		}
		switch e := n.(type) {
		case *ast.BinaryExpr:
			if e.Op != token.ADD {
				return true
			}
			if body, ok := evalScopedConstString(e, scope, map[string]bool{}); ok {
				ast.Inspect(e, func(sub ast.Node) bool {
					if sub != nil {
						visited[sub] = true
					}
					return true
				})
				lines := strings.Count(body, "\n") + 1
				if lines > maxInlineScriptLines && looksLikeInlineScript(body) && !reportedPos[e.Pos()] {
					reportedPos[e.Pos()] = true
					pos := fset.Position(e.Pos())
					*issues = append(*issues, fmt.Sprintf("%s:%d: inline script string expression has %d lines (> %d); move it to a standalone file loaded via //go:embed", relPath, pos.Line, lines, maxInlineScriptLines))
				}
				return false
			}
		case *ast.BasicLit:
			if e.Kind != token.STRING {
				return true
			}
			body, err := strconv.Unquote(e.Value)
			if err != nil {
				return true
			}
			lines := strings.Count(body, "\n") + 1
			if lines > maxInlineScriptLines && looksLikeInlineScript(body) && !reportedPos[e.Pos()] {
				reportedPos[e.Pos()] = true
				pos := fset.Position(e.Pos())
				*issues = append(*issues, fmt.Sprintf("%s:%d: inline script string literal has %d lines (> %d); move it to a standalone file loaded via //go:embed", relPath, pos.Line, lines, maxInlineScriptLines))
			}
		}
		return true
	})
}

func analyzeFileInlineScripts(fset *token.FileSet, relPath string, file *ast.File, pkgScope *stringConstScope) []string {
	var issues []string
	reportedPos := map[token.Pos]bool{}
	for _, decl := range file.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			if d.Body != nil {
				fnSc := newStringConstScope(pkgScope)
				fnSc.shadowFieldList(d.Recv)
				fnSc.shadowFieldList(d.Type.Params)
				fnSc.shadowFieldList(d.Type.Results)
				walkBlockInlineScripts(fset, relPath, d.Body, fnSc, &issues, reportedPos)
			}
		case *ast.GenDecl:
			for _, sp := range d.Specs {
				if vs, ok := sp.(*ast.ValueSpec); ok {
					for _, val := range vs.Values {
						checkInlineScriptExpr(fset, relPath, val, pkgScope, &issues, reportedPos)
					}
				}
			}
		}
	}
	return issues
}

func walkBlockInlineScripts(fset *token.FileSet, relPath string, block *ast.BlockStmt, scope *stringConstScope, issues *[]string, reportedPos map[token.Pos]bool) {
	if block == nil {
		return
	}
	var walkStmt func(stmt ast.Stmt, sc *stringConstScope)
	walkStmt = func(stmt ast.Stmt, sc *stringConstScope) {
		if stmt == nil {
			return
		}
		switch st := stmt.(type) {
		case *ast.DeclStmt:
			if gd, ok := st.Decl.(*ast.GenDecl); ok {
				if gd.Tok == token.CONST {
					sc.addLocalConstDecl(fset, relPath, gd, issues, reportedPos)
				} else {
					for _, sp := range gd.Specs {
						if vs, ok := sp.(*ast.ValueSpec); ok {
							for _, val := range vs.Values {
								checkInlineScriptExpr(fset, relPath, val, sc, issues, reportedPos)
							}
							for _, name := range vs.Names {
								sc.shadow(name.Name)
							}
						}
					}
				}
			}
		case *ast.LabeledStmt:
			walkStmt(st.Stmt, sc)
		case *ast.BlockStmt:
			walkBlockInlineScripts(fset, relPath, st, newStringConstScope(sc), issues, reportedPos)
		case *ast.AssignStmt:
			for _, lhs := range st.Lhs {
				checkInlineScriptExpr(fset, relPath, lhs, sc, issues, reportedPos)
			}
			for _, rhs := range st.Rhs {
				checkInlineScriptExpr(fset, relPath, rhs, sc, issues, reportedPos)
			}
			if st.Tok == token.DEFINE {
				for _, lhs := range st.Lhs {
					if id, ok := lhs.(*ast.Ident); ok {
						sc.shadow(id.Name)
					}
				}
			}
		case *ast.ExprStmt:
			checkInlineScriptExpr(fset, relPath, st.X, sc, issues, reportedPos)
		case *ast.ReturnStmt:
			for _, res := range st.Results {
				checkInlineScriptExpr(fset, relPath, res, sc, issues, reportedPos)
			}
		case *ast.DeferStmt:
			checkInlineScriptExpr(fset, relPath, st.Call, sc, issues, reportedPos)
		case *ast.GoStmt:
			checkInlineScriptExpr(fset, relPath, st.Call, sc, issues, reportedPos)
		case *ast.SendStmt:
			checkInlineScriptExpr(fset, relPath, st.Chan, sc, issues, reportedPos)
			checkInlineScriptExpr(fset, relPath, st.Value, sc, issues, reportedPos)
		case *ast.IfStmt:
			ifSc := newStringConstScope(sc)
			walkStmt(st.Init, ifSc)
			checkInlineScriptExpr(fset, relPath, st.Cond, ifSc, issues, reportedPos)
			walkBlockInlineScripts(fset, relPath, st.Body, newStringConstScope(ifSc), issues, reportedPos)
			walkStmt(st.Else, newStringConstScope(ifSc))
		case *ast.ForStmt:
			forSc := newStringConstScope(sc)
			walkStmt(st.Init, forSc)
			checkInlineScriptExpr(fset, relPath, st.Cond, forSc, issues, reportedPos)
			walkStmt(st.Post, forSc)
			walkBlockInlineScripts(fset, relPath, st.Body, newStringConstScope(forSc), issues, reportedPos)
		case *ast.RangeStmt:
			checkInlineScriptExpr(fset, relPath, st.X, sc, issues, reportedPos)
			rSc := newStringConstScope(sc)
			if st.Tok == token.DEFINE {
				if id, ok := st.Key.(*ast.Ident); ok {
					rSc.shadow(id.Name)
				}
				if id, ok := st.Value.(*ast.Ident); ok {
					rSc.shadow(id.Name)
				}
			}
			walkBlockInlineScripts(fset, relPath, st.Body, rSc, issues, reportedPos)
		case *ast.SwitchStmt:
			swSc := newStringConstScope(sc)
			walkStmt(st.Init, swSc)
			checkInlineScriptExpr(fset, relPath, st.Tag, swSc, issues, reportedPos)
			for _, cl := range st.Body.List {
				if cc, ok := cl.(*ast.CaseClause); ok {
					for _, e := range cc.List {
						checkInlineScriptExpr(fset, relPath, e, swSc, issues, reportedPos)
					}
					cSc := newStringConstScope(swSc)
					for _, s := range cc.Body {
						walkStmt(s, cSc)
					}
				}
			}
		case *ast.TypeSwitchStmt:
			swSc := newStringConstScope(sc)
			walkStmt(st.Init, swSc)
			walkStmt(st.Assign, swSc)
			for _, cl := range st.Body.List {
				if cc, ok := cl.(*ast.CaseClause); ok {
					cSc := newStringConstScope(swSc)
					for _, s := range cc.Body {
						walkStmt(s, cSc)
					}
				}
			}
		case *ast.SelectStmt:
			for _, cl := range st.Body.List {
				if cc, ok := cl.(*ast.CommClause); ok {
					cSc := newStringConstScope(sc)
					walkStmt(cc.Comm, cSc)
					for _, s := range cc.Body {
						walkStmt(s, cSc)
					}
				}
			}
		}
	}

	for _, stmt := range block.List {
		walkStmt(stmt, scope)
	}
}

// TestNoLargeInlineScripts rejects large executable shell/script string
// expressions (> 80 lines, including concatenated literals, package or local
// lexical constants, omitted const initializers, and escaped strings) in
// production Go files, and enforces the 750-line D1 stop line on standalone
// embedded script files under internal/.
func TestNoLargeInlineScripts(t *testing.T) {
	all := sources(t)
	pkgScopes := collectPackageStringConstScopes(all)

	for _, s := range all {
		if s.isTest() || isGeneratedGoSource(s) || strings.HasPrefix(s.rel, "scripts/") {
			continue
		}
		for _, msg := range analyzeFileInlineScripts(fileSet, s.rel, s.file, pkgScopes[s.dir()]) {
			t.Error(msg)
		}
	}

	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}
	scriptExts := map[string]bool{
		".sh":      true,
		".tmpl":    true,
		".command": true,
		".pl":      true,
		".js":      true,
	}
	err = filepath.Walk(filepath.Join(root, "internal"), func(p string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return err
		}
		if !scriptExts[strings.ToLower(filepath.Ext(p))] {
			return nil
		}
		raw, rerr := os.ReadFile(p)
		if rerr != nil {
			return rerr
		}
		lines := countSourceLines(string(raw))
		if lines > maxFileLines {
			rel, _ := filepath.Rel(root, p)
			t.Errorf("%s has %d lines (stop line %d); split embedded script by responsibility", filepath.ToSlash(rel), lines, maxFileLines)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk embedded scripts: %v", err)
	}
}

func TestInlineScriptAnalyzerEdgeCases(t *testing.T) {
	manyEcho := strings.Repeat("echo hi\n", 45)
	manyProse := strings.Repeat("This is a plain documentation line.\n", 45)

	fset := token.NewFileSet()

	// Local const referencing same-named outer const must resolve outer value.
	outer := newStringConstScope(nil)
	outer.resolved["part"] = "set -eu\n" + manyEcho
	localRebindSrc := fmt.Sprintf("package p\nfunc f() string {\n\tconst part = part + %q\n\treturn part\n}\n", manyEcho)
	f1, err := parser.ParseFile(fset, "rebind.go", localRebindSrc, 0)
	if err != nil {
		t.Fatal(err)
	}
	if issues := analyzeFileInlineScripts(fset, "rebind.go", f1, outer); len(issues) == 0 {
		t.Fatal("expected local const rebinding outer const to be flagged")
	}

	// Plain prose containing mid-text `set -eu` AND English lines with `for ... in ...` or `case ... in ...` must NOT false-positive.
	proseSrc := fmt.Sprintf("package p\nvar doc = %q\n", manyProse+"set -eu\nfor items in the list, run this.\ncase work in progress.\n"+manyProse)
	f2, err := parser.ParseFile(fset, "prose.go", proseSrc, 0)
	if err != nil {
		t.Fatal(err)
	}
	if issues := analyzeFileInlineScripts(fset, "prose.go", f2, newStringConstScope(nil)); len(issues) != 0 {
		t.Fatalf("expected plain prose not to be flagged, got: %v", issues)
	}

	// Intra-block const concatenation (`const ( a = ...; b = a + ... )`) must be caught.
	intraBlockSrc := fmt.Sprintf("package p\nfunc f() string {\n\tconst (\n\t\ta = %q\n\t\tb = a + %q\n\t)\n\treturn b\n}\n", "set -eu\n"+manyEcho, manyEcho)
	fIntra, err := parser.ParseFile(fset, "intra.go", intraBlockSrc, 0)
	if err != nil {
		t.Fatal(err)
	}
	if issues := analyzeFileInlineScripts(fset, "intra.go", fIntra, newStringConstScope(nil)); len(issues) == 0 {
		t.Fatal("expected intra-block local const concatenation to be flagged")
	}

	// Non-directive `set -example` on first line must NOT false-positive.
	nonDirSrc := fmt.Sprintf("package p\nvar doc = %q\n", "set -example\n"+manyProse+manyProse)
	f3, err := parser.ParseFile(fset, "nondir.go", nonDirSrc, 0)
	if err != nil {
		t.Fatal(err)
	}
	if issues := analyzeFileInlineScripts(fset, "nondir.go", f3, newStringConstScope(nil)); len(issues) != 0 {
		t.Fatalf("expected `set -example` not to be flagged as shell set directive, got: %v", issues)
	}
	// Full gate check: >80-line scripts whose only shell signals are `for ...;do`/`done`
	// or multi-line `for ...\ndo`/`done` must be rejected by analyzeFileInlineScripts.
	for _, tc := range []struct {
		name   string
		header string
	}{
		{name: "semicolon_do", header: "for item in a b;do\n"},
		{name: "multiline_do", header: "for item in a b\ndo\n"},
	} {
		src := fmt.Sprintf("package p\nvar s = %q\n", tc.header+manyEcho+manyEcho+"done\n")
		fLoop, err := parser.ParseFile(fset, tc.name+".go", src, 0)
		if err != nil {
			t.Fatal(err)
		}
		if issues := analyzeFileInlineScripts(fset, tc.name+".go", fLoop, newStringConstScope(nil)); len(issues) == 0 {
			t.Fatalf("expected >80-line script with %s + done to be flagged by gate", tc.name)
		}
	}
}
