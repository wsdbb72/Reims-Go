package envutil

import (
	"os"
	"strings"
	"testing"
)

func TestMergeEnvReplacesCaseInsensitivelyAndPrependsPath(t *testing.T) {
	base := []string{"Path=/usr/bin", "TMP=/old", "KEEP=1"}
	got := MergeEnv(base, map[string]string{"tmp": "/new", "EXTRA": "ok"}, "/opt/bin")

	wantPath := "Path=/opt/bin" + string(os.PathListSeparator) + "/usr/bin"
	found := map[string]string{}
	for _, kv := range got {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			t.Fatalf("malformed env entry %q", kv)
		}
		found[k] = v
	}
	if found["Path"] != strings.TrimPrefix(wantPath, "Path=") {
		t.Fatalf("Path = %q, want %q", found["Path"], wantPath)
	}
	if _, old := found["TMP"]; old {
		t.Fatalf("old TMP should have been replaced, got %v", got)
	}
	if found["tmp"] != "/new" || found["EXTRA"] != "ok" || found["KEEP"] != "1" {
		t.Fatalf("unexpected merged env: %v", got)
	}
}
