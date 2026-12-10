package archtest

import (
	"go/ast"
	"strings"
	"testing"
)

// dedicatedTransportAllowlist lists production files outside internal/netproxy
// that intentionally clone http.DefaultTransport for a documented transport
// policy (for example, a direct Apple CDN fallback without proxy).
var dedicatedTransportAllowlist = map[string]string{
	"internal/macos/installer/recovery.go": "direct Apple Internet Recovery CDN fallback intentionally disables proxy",
}

// TestOutboundHTTPClientHygiene rejects implicit http.DefaultClient, package-
// level http.Get/Head/Post/PostForm helpers, and unapproved direct clones of
// http.DefaultTransport in production code so outbound traffic consistently
// routes through internal/netproxy (env + Windows system proxy and timeouts).
func TestOutboundHTTPClientHygiene(t *testing.T) {
	seenTransport := map[string]bool{}
	for _, s := range sources(t) {
		if s.isTest() || isGeneratedGoSource(s) {
			continue
		}
		if s.dir() == "internal/netproxy" || strings.HasPrefix(s.rel, "scripts/") {
			continue
		}
		httpAlias := findStdImportAlias(s.file, "net/http")
		if httpAlias == "" {
			continue
		}
		ast.Inspect(s.file, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			id, ok := sel.X.(*ast.Ident)
			if !ok || id.Name != httpAlias {
				return true
			}
			pos := fileSet.Position(sel.Pos())
			switch sel.Sel.Name {
			case "DefaultClient", "Get", "Head", "Post", "PostForm":
				t.Errorf("%s:%d: avoid %s.%s in production code; use netproxy.NewClient() or an explicit injected *http.Client", s.rel, pos.Line, httpAlias, sel.Sel.Name)
			case "DefaultTransport":
				if _, allowed := dedicatedTransportAllowlist[s.rel]; allowed {
					seenTransport[s.rel] = true
					return true
				}
				t.Errorf("%s:%d: avoid %s.DefaultTransport in production code; use netproxy.NewTransport() or netproxy.SafeTransport()", s.rel, pos.Line, httpAlias)
			}
			return true
		})
	}
	for rel := range dedicatedTransportAllowlist {
		if !seenTransport[rel] {
			t.Errorf("dedicatedTransportAllowlist contains stale entry %s; remove it", rel)
		}
	}
}
