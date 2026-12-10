package archtest

import (
	"go/ast"
	"sort"
	"testing"
)

// TestPackageBudgetObservability reports non-test Go file counts for large
// packages (> 25 prod files) and the field count of internal/app.App.
// Kept non-blocking during Batch 1–2 file splits; Batch 3 upgrades these metrics
// to shrink-only ratchets after App decomposition lands.
func TestPackageBudgetObservability(t *testing.T) {
	prodFilesByPkg := map[string]int{}
	appFields := 0
	for _, s := range sources(t) {
		if s.isTest() || isGeneratedGoSource(s) {
			continue
		}
		prodFilesByPkg[s.dir()]++
		if s.rel == "internal/app/app.go" {
			appFields = countStructFields(s.file, "App")
		}
	}
	var pkgs []string
	for dir, n := range prodFilesByPkg {
		if n > 25 {
			pkgs = append(pkgs, dir)
		}
	}
	sort.Strings(pkgs)
	for _, dir := range pkgs {
		t.Logf("observability: package %s has %d non-test Go files (target <= 25 after decomposition)", dir, prodFilesByPkg[dir])
	}
	t.Logf("observability: internal/app.App struct has %d fields (target <= 25 after decomposition)", appFields)
}

func countStructFields(f *ast.File, structName string) int {
	total := 0
	ast.Inspect(f, func(n ast.Node) bool {
		ts, ok := n.(*ast.TypeSpec)
		if !ok || ts.Name == nil || ts.Name.Name != structName {
			return true
		}
		st, ok := ts.Type.(*ast.StructType)
		if !ok || st.Fields == nil {
			return false
		}
		for _, field := range st.Fields.List {
			if len(field.Names) == 0 {
				total++
			} else {
				total += len(field.Names)
			}
		}
		return false
	})
	return total
}
