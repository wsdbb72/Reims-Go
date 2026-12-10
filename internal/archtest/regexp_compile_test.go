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
		checkStaticRegexpInLoops(t, s.rel, s.file, regexpAlias, 0)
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
		for i := len(pkgPath) - 1; i >= 0; i-- {
			if pkgPath[i] == '/' {
				return pkgPath[i+1:]
			}
		}
		return pkgPath
	}
	return ""
}

func checkStaticRegexpInLoops(t *testing.T, rel string, root ast.Node, alias string, loopDepth int) {
	t.Helper()
	ast.Inspect(root, func(n ast.Node) bool {
		if n == nil {
			return false
		}
		switch node := n.(type) {
		case *ast.ForStmt:
			// Init runs once before the loop begins; Cond, Post, and Body repeat.
			if node.Init != nil {
				checkStaticRegexpInLoops(t, rel, node.Init, alias, loopDepth)
			}
			if node.Cond != nil {
				checkStaticRegexpInLoops(t, rel, node.Cond, alias, loopDepth+1)
			}
			if node.Post != nil {
				checkStaticRegexpInLoops(t, rel, node.Post, alias, loopDepth+1)
			}
			if node.Body != nil {
				checkStaticRegexpInLoops(t, rel, node.Body, alias, loopDepth+1)
			}
			return false
		case *ast.RangeStmt:
			// X is evaluated once before iterating; Key, Value, and Body repeat.
			if node.X != nil {
				checkStaticRegexpInLoops(t, rel, node.X, alias, loopDepth)
			}
			if node.Key != nil {
				checkStaticRegexpInLoops(t, rel, node.Key, alias, loopDepth+1)
			}
			if node.Value != nil {
				checkStaticRegexpInLoops(t, rel, node.Value, alias, loopDepth+1)
			}
			if node.Body != nil {
				checkStaticRegexpInLoops(t, rel, node.Body, alias, loopDepth+1)
			}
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
