package reims

import (
	"context"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/Nwflower/reims-go/internal/host"
	"github.com/Nwflower/reims-go/internal/qmp"
)

// BuildSMBIOSType17Value formats the value token for `-smbios <val>` carrying
// SMBIOS Type 17 memory speed (and optionally memory_type). Returns "" when
// speedMHz is out of QEMU's uint16 range.
func BuildSMBIOSType17Value(speedMHz, memoryType int, includeMemoryType bool) string {
	if speedMHz <= 0 || speedMHz > 65535 {
		return ""
	}
	if includeMemoryType && memoryType > 0 && memoryType <= 255 {
		return fmt.Sprintf("type=17,speed=%d,memory_type=%d", speedMHz, memoryType)
	}
	return fmt.Sprintf("type=17,speed=%d", speedMHz)
}

// HasSMBIOSType17Arg reports whether extraArgs already contains a `-smbios`
// option targeting SMBIOS Type 17.
func HasSMBIOSType17Arg(extraArgs string) bool {
	tokens := qmp.SplitArgs(extraArgs)
	for i := 0; i < len(tokens); i++ {
		tok := tokens[i]
		var val string
		if tok == "-smbios" && i+1 < len(tokens) {
			val = tokens[i+1]
			i++
		} else if rest, ok := strings.CutPrefix(tok, "-smbios="); ok {
			val = rest
		} else {
			continue
		}
		val = strings.Trim(val, `"'`)
		for _, part := range strings.Split(val, ",") {
			if strings.EqualFold(strings.TrimSpace(part), "type=17") {
				return true
			}
		}
	}
	return false
}

// MergeSMBIOSType17Args appends `-smbios type=17,...` to existing extra-args
// unless a Type 17 SMBIOS override is already present.
func MergeSMBIOSType17Args(existing string, speedMHz, memoryType int, includeMemoryType bool) string {
	trimmed := strings.TrimSpace(existing)
	if HasSMBIOSType17Arg(trimmed) {
		return trimmed
	}
	val := BuildSMBIOSType17Value(speedMHz, memoryType, includeMemoryType)
	if val == "" {
		return trimmed
	}
	flag := "-smbios " + val
	if trimmed == "" {
		return flag
	}
	return trimmed + " " + flag
}

type smbiosProbeKey struct {
	path  string
	mtime int64
}

var (
	smbiosProbeMu    sync.Mutex
	smbiosProbeCache = map[smbiosProbeKey]bool{}
)

// ProbeQEMUSupportsSMBIOSMemoryType checks whether qemuPath accepts
// `-smbios type=17,memory_type=26` (supported by reims-vgpu's QEMU fork).
// Results are cached per (binary path, modification time).
func ProbeQEMUSupportsSMBIOSMemoryType(qemuPath string, env []string) bool {
	qemuPath = strings.TrimSpace(qemuPath)
	if qemuPath == "" {
		return false
	}
	var mtime int64
	if st, err := os.Stat(qemuPath); err == nil {
		mtime = st.ModTime().UnixNano()
	} else {
		return false
	}
	key := smbiosProbeKey{path: qemuPath, mtime: mtime}
	smbiosProbeMu.Lock()
	if cached, ok := smbiosProbeCache[key]; ok {
		smbiosProbeMu.Unlock()
		return cached
	}
	smbiosProbeMu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, err := host.RunHidden(ctx, env, qemuPath, "-smbios", "type=17,memory_type=26", "-version")
	ok := err == nil

	smbiosProbeMu.Lock()
	smbiosProbeCache[key] = ok
	smbiosProbeMu.Unlock()
	return ok
}
