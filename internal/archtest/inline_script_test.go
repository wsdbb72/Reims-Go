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

func evalConstStringExpr(expr ast.Expr) (string, bool) {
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
	case *ast.BinaryExpr:
		if e.Op != token.ADD {
			return "", false
		}
		left, ok1 := evalConstStringExpr(e.X)
		right, ok2 := evalConstStringExpr(e.Y)
		if ok1 && ok2 {
			return left + right, true
		}
		return "", false
	case *ast.ParenExpr:
		return evalConstStringExpr(e.X)
	default:
		return "", false
	}
}

func looksLikeInlineScript(body string) bool {
	trimmed := strings.TrimSpace(body)
	if strings.HasPrefix(trimmed, "#!/bin/") || strings.HasPrefix(trimmed, "#!/usr/bin/") {
		return true
	}
	// Distinct script-language indicators (non-overlapping so "set -eu" cannot
	// double-count).
	hasSetFlag := strings.Contains(body, "\nset -e") || strings.Contains(body, "\nset -u") || strings.Contains(body, "\nset -o ")
	hasShebang := strings.Contains(body, "\n#!/bin/") || strings.Contains(body, "\n#!/usr/bin/")
	hasPowerShell := strings.Contains(body, "$ErrorActionPreference") || strings.Contains(body, "param(")
	hasShellFn := strings.Contains(body, "() {\n") || strings.Contains(body, "() (\n")
	hasShellCtrl := strings.Contains(body, "\nif [") || strings.Contains(body, "\nfor ") || strings.Contains(body, "\nwhile ") || strings.Contains(body, "\ncase ")

	score := 0
	if hasShebang {
		score += 2
	}
	if hasSetFlag {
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

// TestNoLargeInlineScripts rejects large executable shell/script string
// expressions (> 80 lines, including concatenated literals and escaped strings)
// in production Go files, and enforces the 750-line D1 stop line on standalone
// embedded script files under internal/.
func TestNoLargeInlineScripts(t *testing.T) {
	for _, s := range sources(t) {
		if s.isTest() || isGeneratedGoSource(s) || strings.HasPrefix(s.rel, "scripts/") {
			continue
		}
		// Track visited sub-expressions so concatenated binary expressions are
		// evaluated once at their outermost node.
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
				if body, ok := evalConstStringExpr(e); ok {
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
