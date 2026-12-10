package archtest

import (
	"go/ast"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

const maxInlineScriptLines = 80

func evalConstStringExpr(expr ast.Expr, rawExprs map[string]ast.Expr, resolved map[string]string, failed map[string]bool, visiting map[string]bool) (string, bool) {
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
		if v, ok := resolved[e.Name]; ok {
			return v, true
		}
		if failed[e.Name] || visiting[e.Name] || rawExprs == nil {
			return "", false
		}
		sub, ok := rawExprs[e.Name]
		if !ok {
			return "", false
		}
		visiting[e.Name] = true
		v, ok := evalConstStringExpr(sub, rawExprs, resolved, failed, visiting)
		delete(visiting, e.Name)
		if ok {
			resolved[e.Name] = v
		} else {
			failed[e.Name] = true
		}
		return v, ok
	case *ast.BinaryExpr:
		if e.Op != token.ADD {
			return "", false
		}
		left, ok1 := evalConstStringExpr(e.X, rawExprs, resolved, failed, visiting)
		right, ok2 := evalConstStringExpr(e.Y, rawExprs, resolved, failed, visiting)
		if ok1 && ok2 {
			return left + right, true
		}
		return "", false
	case *ast.ParenExpr:
		return evalConstStringExpr(e.X, rawExprs, resolved, failed, visiting)
	default:
		return "", false
	}
}

func collectPackageStringConsts(all []source) map[string]map[string]string {
	rawExprs := map[string]map[string]ast.Expr{}
	for _, s := range all {
		if s.isTest() || isGeneratedGoSource(s) || strings.HasPrefix(s.rel, "scripts/") {
			continue
		}
		dir := s.dir()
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
					if rawExprs[dir] == nil {
						rawExprs[dir] = map[string]ast.Expr{}
					}
					rawExprs[dir][name.Name] = vals[i]
				}
			}
		}
	}
	resolved := map[string]map[string]string{}
	for dir, exprMap := range rawExprs {
		vals := map[string]string{}
		failed := map[string]bool{}
		for name, ex := range exprMap {
			if _, done := vals[name]; done || failed[name] {
				continue
			}
			if v, ok := evalConstStringExpr(ex, exprMap, vals, failed, map[string]bool{name: true}); ok {
				vals[name] = v
			} else {
				failed[name] = true
			}
		}
		resolved[dir] = vals
	}
	return resolved
}

func looksLikeInlineScript(body string) bool {
	trimmed := strings.TrimSpace(body)
	if strings.HasPrefix(trimmed, "#!/bin/") || strings.HasPrefix(trimmed, "#!/usr/bin/") {
		return true
	}
	var (
		hasShebang    bool
		hasSetFlag    bool
		hasPowerShell bool
		hasShellFn    bool
		hasShellCtrl  bool
	)
	for _, rawLine := range strings.Split(body, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "#!/bin/") || strings.HasPrefix(line, "#!/usr/bin/") {
			hasShebang = true
		}
		if strings.HasPrefix(line, "set -e") || strings.HasPrefix(line, "set -u") || strings.HasPrefix(line, "set -o ") {
			hasSetFlag = true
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
	if hasSetFlag {
		score += 2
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

// TestNoLargeInlineScripts rejects large executable shell/script string
// expressions (> 80 lines, including concatenated literals, named package
// constants, and escaped strings) in production Go files, and enforces the
// 750-line D1 stop line on standalone embedded script files under internal/.
func TestNoLargeInlineScripts(t *testing.T) {
	all := sources(t)
	pkgConsts := collectPackageStringConsts(all)

	for _, s := range all {
		if s.isTest() || isGeneratedGoSource(s) || strings.HasPrefix(s.rel, "scripts/") {
			continue
		}
		consts := pkgConsts[s.dir()]
		visited := map[ast.Node]bool{}
		ast.Inspect(s.file, func(n ast.Node) bool {
			if n == nil || visited[n] {
				return false
			}
			switch e := n.(type) {
			case *ast.BinaryExpr:
				if e.Op != token.ADD {
					return true
				}
				if body, ok := evalConstStringExpr(e, nil, consts, nil, nil); ok {
					ast.Inspect(e, func(sub ast.Node) bool {
						if sub != nil {
							visited[sub] = true
						}
						return true
					})
					lines := strings.Count(body, "\n") + 1
					if lines > maxInlineScriptLines && looksLikeInlineScript(body) {
						pos := fileSet.Position(e.Pos())
						t.Errorf("%s:%d: inline script string expression has %d lines (> %d); move it to a standalone file loaded via //go:embed", s.rel, pos.Line, lines, maxInlineScriptLines)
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
				if lines > maxInlineScriptLines && looksLikeInlineScript(body) {
					pos := fileSet.Position(e.Pos())
					t.Errorf("%s:%d: inline script string literal has %d lines (> %d); move it to a standalone file loaded via //go:embed", s.rel, pos.Line, lines, maxInlineScriptLines)
				}
			}
			return true
		})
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
