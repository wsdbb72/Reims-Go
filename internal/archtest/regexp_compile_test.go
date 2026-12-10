package archtest

import (
	"go/ast"
	"go/token"
	"testing"
)

// TestNoStaticRegexpCompileInLoops forbids calling regexp.MustCompile or
// regexp.Compile with a statically-constant string literal inside a loop in
// production code. Precompile constant patterns at package scope instead.
func TestNoStaticRegexpCompileInLoops(t *testing.T) {
	for _, s := range sources(t) {
		if s.isTest() || isGeneratedGoSource(s) {
			continue
		}
		regexpAlias := findStdImportAlias(s.file, "regexp")
		if regexpAlias == "" {
			continue
		}
		walkStaticRegexpInLoops(t, s.rel, s.file, regexpAlias)
	}
}

func findStdImportAlias(f *ast.File, pkgPath string) string {
	want := `"` + pkgPath + `"`
	for _, imp := range f.Imports {
		if imp.Path == nil || imp.Path.Value != want {
			continue
		}
		if imp.Name != nil {
			if imp.Name.Name == "_" || imp.Name.Name == "." {
				return ""
			}
			return imp.Name.Name
		}
		// Return the final path segment.
		for i := len(pkgPath) - 1; i >= 0; i-- {
			if pkgPath[i] == '/' {
				return pkgPath[i+1:]
			}
		}
		return pkgPath
	}
	return ""
}

func walkStaticRegexpInLoops(t *testing.T, rel string, f *ast.File, alias string) {
	t.Helper()
	loopDepth := 0
	ast.Inspect(f, func(n ast.Node) bool {
		if n == nil {
			return false
		}
		switch node := n.(type) {
		case *ast.ForStmt:
			loopDepth++
			if node.Init != nil {
				inspectNode(t, rel, node.Init, alias, &loopDepth)
			}
			if node.Cond != nil {
				inspectNode(t, rel, node.Cond, alias, &loopDepth)
			}
			if node.Post != nil {
				inspectNode(t, rel, node.Post, alias, &loopDepth)
			}
			if node.Body != nil {
				inspectNode(t, rel, node.Body, alias, &loopDepth)
			}
			loopDepth--
			return false
		case *ast.RangeStmt:
			loopDepth++
			if node.X != nil {
				inspectNode(t, rel, node.X, alias, &loopDepth)
			}
			if node.Body != nil {
				inspectNode(t, rel, node.Body, alias, &loopDepth)
			}
			loopDepth--
			return false
		case *ast.CallExpr:
			if loopDepth > 0 && isStaticRegexpCompile(node, alias) {
				pos := fileSet.Position(node.Pos())
				t.Errorf("%s:%d: constant regexp compile inside a loop; hoist to a package-level var", rel, pos.Line)
			}
		}
		return true
	})
}

func inspectNode(t *testing.T, rel string, root ast.Node, alias string, loopDepth *int) {
	t.Helper()
	ast.Inspect(root, func(n ast.Node) bool {
		if n == nil {
			return false
		}
		switch node := n.(type) {
		case *ast.ForStmt:
			*loopDepth++
			if node.Init != nil {
				inspectNode(t, rel, node.Init, alias, loopDepth)
			}
			if node.Cond != nil {
				inspectNode(t, rel, node.Cond, alias, loopDepth)
			}
			if node.Post != nil {
				inspectNode(t, rel, node.Post, alias, loopDepth)
			}
			if node.Body != nil {
				inspectNode(t, rel, node.Body, alias, loopDepth)
			}
			*loopDepth--
			return false
		case *ast.RangeStmt:
			*loopDepth++
			if node.X != nil {
				inspectNode(t, rel, node.X, alias, loopDepth)
			}
			if node.Body != nil {
				inspectNode(t, rel, node.Body, alias, loopDepth)
			}
			*loopDepth--
			return false
		case *ast.CallExpr:
			if *loopDepth > 0 && isStaticRegexpCompile(node, alias) {
				pos := fileSet.Position(node.Pos())
				t.Errorf("%s:%d: constant regexp compile inside a loop; hoist to a package-level var", rel, pos.Line)
			}
		}
		return true
	})
}

func isStaticRegexpCompile(call *ast.CallExpr, alias string) bool {
	if len(call.Args) != 1 {
		return false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	id, ok := sel.X.(*ast.Ident)
	if !ok || id.Name != alias {
		return false
	}
	switch sel.Sel.Name {
	case "Compile", "MustCompile", "CompilePOSIX", "MustCompilePOSIX":
	default:
		return false
	}
	lit, ok := call.Args[0].(*ast.BasicLit)
	return ok && lit.Kind == token.STRING
}
