// Package envutil provides platform-aware environment variable merging.
package envutil

import (
	"os"
	"sort"
	"strings"
)

// MergeEnv returns a copy of base with overrides applied (replacing existing
// keys case-insensitively, as required on Windows) and optional pathPrefix
// prepended to PATH (or creating PATH if absent). Overrides are appended in
// deterministic sorted key order.
func MergeEnv(base []string, overrides map[string]string, pathPrefix string) []string {
	out := make([]string, 0, len(base)+len(overrides)+1)
	seenPath := false
	for _, kv := range base {
		idx := strings.IndexByte(kv, '=')
		if idx <= 0 {
			continue
		}
		k := kv[:idx]
		v := kv[idx+1:]
		if pathPrefix != "" && strings.EqualFold(k, "PATH") {
			out = append(out, k+"="+pathPrefix+string(os.PathListSeparator)+v)
			seenPath = true
			continue
		}
		overridden := false
		for ok := range overrides {
			if strings.EqualFold(k, ok) {
				overridden = true
				break
			}
		}
		if !overridden {
			out = append(out, kv)
		}
	}
	if pathPrefix != "" && !seenPath {
		out = append(out, "PATH="+pathPrefix)
	}
	if len(overrides) > 0 {
		keys := make([]string, 0, len(overrides))
		for k := range overrides {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			out = append(out, k+"="+overrides[k])
		}
	}
	return out
}
