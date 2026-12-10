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
}

func newStringConstScope(parent *stringConstScope) *stringConstScope {
	return &stringConstScope{
		parent:   parent,
		raw:      map[string]ast.Expr{},
		resolved: map[string]string{},
		failed:   map[string]bool{},
	}
}

func (s *stringConstScope) addConstDecl(gd *ast.GenDecl) {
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
		}
	}
}

func (s *stringConstScope) lookupOwner(name string) *stringConstScope {
	for cur := s; cur != nil; cur = cur.parent {
		if _, ok := cur.raw[name]; ok {
			return cur
		}
		if _, ok := cur.resolved[name]; ok {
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
				sc.addConstDecl(gd)
			}
		}
	}
	return scopes
}

func isShellSetDirective(line string) bool {
	return strings.HasPrefix(line, "set -e") || strings.HasPrefix(line, "set -u") || strings.HasPrefix(line, "set -o ")
}

func looksLikeInlineScript(body string) bool {
	trimmed := strings.TrimSpace(body)
	if strings.HasPrefix(trimmed, "#!/bin/") || strings.HasPrefix(trimmed, "#!/usr/bin/") {
		return true
	}
	var (
		hasShebang       bool
		hasLeadingSetFlg bool
		hasMidSetFlag    bool
		hasPowerShell    bool
		hasShellFn       bool
		hasShellCtrl     bool
		sawFirstCodeLine bool
	)
	for _, rawLine := range strings.Split(body, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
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
		if strings.HasPrefix(line, "if [") || strings.HasPrefix(line, "for ") || strings.HasPrefix(line, "while ") || strings.HasPrefix(line, "case ") {
			hasShellCtrl = true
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
	}
	return score >= 2
}

func analyzeFileInlineScripts(fset *token.FileSet, relPath string, file *ast.File, pkgScope *stringConstScope) []string {
	var issues []string
	reportedPos := map[token.Pos]bool{}

	checkExpr := func(expr ast.Expr, scope *stringConstScope) {
		if expr == nil {
			return
		}
		visited := map[ast.Node]bool{}
		ast.Inspect(expr, func(n ast.Node) bool {
			if n == nil || visited[n] {
				return false
			}
			if lit, ok := n.(*ast.FuncLit); ok {
				// Walk function literals with their own lexical const scope.
				walkBlockInlineScripts(fset, relPath, lit.Body, newStringConstScope(scope), &issues, reportedPos)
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
						issues = append(issues, fmt.Sprintf("%s:%d: inline script string expression has %d lines (> %d); move it to a standalone file loaded via //go:embed", relPath, pos.Line, lines, maxInlineScriptLines))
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
					issues = append(issues, fmt.Sprintf("%s:%d: inline script string literal has %d lines (> %d); move it to a standalone file loaded via //go:embed", relPath, pos.Line, lines, maxInlineScriptLines))
				}
			}
			return true
		})
	}

	for _, decl := range file.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			if d.Body != nil {
				walkBlockInlineScripts(fset, relPath, d.Body, newStringConstScope(pkgScope), &issues, reportedPos)
			}
		case *ast.GenDecl:
			for _, sp := range d.Specs {
				if vs, ok := sp.(*ast.ValueSpec); ok {
					for _, val := range vs.Values {
						checkExpr(val, pkgScope)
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
	checkExpr := func(expr ast.Expr, sc *stringConstScope) {
		if expr == nil {
			return
		}
		visited := map[ast.Node]bool{}
		ast.Inspect(expr, func(n ast.Node) bool {
			if n == nil || visited[n] {
				return false
			}
			if lit, ok := n.(*ast.FuncLit); ok {
				walkBlockInlineScripts(fset, relPath, lit.Body, newStringConstScope(sc), issues, reportedPos)
				return false
			}
			switch e := n.(type) {
			case *ast.BinaryExpr:
				if e.Op != token.ADD {
					return true
				}
				if body, ok := evalScopedConstString(e, sc, map[string]bool{}); ok {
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

	walkStmt = func(stmt ast.Stmt, sc *stringConstScope) {
		if stmt == nil {
			return
		}
		switch st := stmt.(type) {
		case *ast.DeclStmt:
			if gd, ok := st.Decl.(*ast.GenDecl); ok {
				if gd.Tok == token.CONST {
					sc.addConstDecl(gd)
				}
				for _, sp := range gd.Specs {
					if vs, ok := sp.(*ast.ValueSpec); ok {
						for _, val := range vs.Values {
							checkExpr(val, sc)
						}
					}
				}
			}
		case *ast.LabeledStmt:
			walkStmt(st.Stmt, sc)
		case *ast.BlockStmt:
			walkBlockInlineScripts(fset, relPath, st, newStringConstScope(sc), issues, reportedPos)
		case *ast.AssignStmt:
			for _, rhs := range st.Rhs {
				checkExpr(rhs, sc)
			}
		case *ast.ExprStmt:
			checkExpr(st.X, sc)
		case *ast.ReturnStmt:
			for _, res := range st.Results {
				checkExpr(res, sc)
			}
		case *ast.DeferStmt:
			checkExpr(st.Call, sc)
		case *ast.GoStmt:
			checkExpr(st.Call, sc)
		case *ast.SendStmt:
			checkExpr(st.Chan, sc)
			checkExpr(st.Value, sc)
		case *ast.IfStmt:
			ifSc := newStringConstScope(sc)
			walkStmt(st.Init, ifSc)
			checkExpr(st.Cond, ifSc)
			walkBlockInlineScripts(fset, relPath, st.Body, newStringConstScope(ifSc), issues, reportedPos)
			walkStmt(st.Else, newStringConstScope(ifSc))
		case *ast.ForStmt:
			forSc := newStringConstScope(sc)
			walkStmt(st.Init, forSc)
			checkExpr(st.Cond, forSc)
			walkStmt(st.Post, forSc)
			walkBlockInlineScripts(fset, relPath, st.Body, newStringConstScope(forSc), issues, reportedPos)
		case *ast.RangeStmt:
			checkExpr(st.X, sc)
			walkBlockInlineScripts(fset, relPath, st.Body, newStringConstScope(sc), issues, reportedPos)
		case *ast.SwitchStmt:
			swSc := newStringConstScope(sc)
			walkStmt(st.Init, swSc)
			checkExpr(st.Tag, swSc)
			for _, cl := range st.Body.List {
				if cc, ok := cl.(*ast.CaseClause); ok {
					for _, e := range cc.List {
						checkExpr(e, swSc)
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

	// Enforce the 750-line D1 stop line on standalone embedded scripts in internal/.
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

	localConstSrc := fmt.Sprintf("package p\nfunc f() string {\n\tconst (\n\t\tp1 = %q\n\t\tp2 = %q\n\t)\n\treturn p1 + p2\n}\n", "set -eu\n"+manyEcho, manyEcho)
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "sample.go", localConstSrc, 0)
	if err != nil {
		t.Fatal(err)
	}
	if issues := analyzeFileInlineScripts(fset, "sample.go", f, newStringConstScope(nil)); len(issues) == 0 {
		t.Fatal("expected local const concatenation starting with set -eu to be flagged")
	}

	proseSrc := fmt.Sprintf("package p\nvar doc = %q\n", manyProse+"set -eu\n"+manyProse)
	f2, err := parser.ParseFile(fset, "prose.go", proseSrc, 0)
	if err != nil {
		t.Fatal(err)
	}
	if issues := analyzeFileInlineScripts(fset, "prose.go", f2, newStringConstScope(nil)); len(issues) != 0 {
		t.Fatalf("expected plain prose mentioning set -eu mid-text not to be flagged, got: %v", issues)
	}
}
