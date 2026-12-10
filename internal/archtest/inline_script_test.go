package archtest

import (
	"go/ast"
	"go/token"
	"strings"
	"testing"
)

const maxInlineScriptLines = 80

func looksLikeInlineScript(lit string) bool {
	trimmed := strings.TrimSpace(lit)
	if strings.HasPrefix(trimmed, "#!/bin/") || strings.HasPrefix(trimmed, "#!/usr/bin/") {
		return true
	}
	// Detect inline POSIX shell / PowerShell / JS script blocks even without a shebang.
	markers := []string{
		"\nset -e",
		"\nset -u",
		"\nset -eu",
		"\n#!/bin/",
		"param(",
		"$ErrorActionPreference",
		"function ",
	}
	hits := 0
	for _, m := range markers {
		if strings.Contains(lit, m) {
			hits++
		}
	}
	if hits >= 2 {
		return true
	}
	return strings.Contains(lit, "() {\n") && (strings.Contains(lit, "\nif [") || strings.Contains(lit, "\nfor ") || strings.Contains(lit, "\nwhile "))
}

// TestNoLargeInlineScripts rejects large executable shell/script raw string
// literals (> 80 lines) in production Go files so guest/installer scripts live
// in standalone files loaded via //go:embed with proper linting and LF control.
func TestNoLargeInlineScripts(t *testing.T) {
	for _, s := range sources(t) {
		if s.isTest() || isGeneratedGoSource(s) || strings.HasPrefix(s.rel, "scripts/") {
			continue
		}
		ast.Inspect(s.file, func(n ast.Node) bool {
			lit, ok := n.(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING || !strings.HasPrefix(lit.Value, "`") {
				return true
			}
			body := lit.Value[1 : len(lit.Value)-1]
			lines := strings.Count(body, "\n") + 1
			if lines <= maxInlineScriptLines {
				return true
			}
			if !looksLikeInlineScript(body) {
				return true
			}
			pos := fileSet.Position(lit.Pos())
			t.Errorf("%s:%d: inline script raw string has %d lines (> %d); move it to a standalone file loaded via //go:embed", s.rel, pos.Line, lines, maxInlineScriptLines)
			return true
		})
	}
}
