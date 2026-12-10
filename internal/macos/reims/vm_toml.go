package reims

import (
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/pelletier/go-toml/v2"
)

// VMTomlDoc holds a loosely-typed read-only representation of upstream
// reims-ctl's vm.toml so an unexpected type in one unrelated section never
// masks valid fields in another section. Reims-Go never writes vm.toml directly.
type VMTomlDoc struct {
	root map[string]any
}

// ParseVMToml decodes a vm.toml payload into a read-only document.
func ParseVMToml(raw []byte) (VMTomlDoc, error) {
	var root map[string]any
	if err := toml.Unmarshal(raw, &root); err != nil {
		return VMTomlDoc{}, err
	}
	return VMTomlDoc{root: root}, nil
}

// ReadVMToml reads and parses <vmDir>/vm.toml in read-only mode.
func ReadVMToml(vmDir string) (VMTomlDoc, error) {
	if strings.TrimSpace(vmDir) == "" {
		return VMTomlDoc{}, os.ErrNotExist
	}
	raw, err := os.ReadFile(filepath.Join(vmDir, "vm.toml"))
	if err != nil {
		return VMTomlDoc{}, err
	}
	return ParseVMToml(raw)
}

// lookupCaseInsensitive looks up name in m deterministically:
// exact key match wins when no conflicting case-variants exist; otherwise a
// unique case-insensitive match is returned. If multiple distinct case-variants
// exist for name, lookup returns (nil, false) to avoid nondeterministic selection.
func lookupCaseInsensitive(m map[string]any, name string) (any, bool) {
	if len(m) == 0 {
		return nil, false
	}
	var matches []string
	for k := range m {
		if strings.EqualFold(k, name) {
			matches = append(matches, k)
		}
	}
	if len(matches) == 0 {
		return nil, false
	}
	if len(matches) > 1 {
		sort.Strings(matches)
		return nil, false
	}
	return m[matches[0]], true
}

func (d VMTomlDoc) section(name string) map[string]any {
	v, ok := lookupCaseInsensitive(d.root, name)
	if !ok {
		return nil
	}
	tbl, _ := v.(map[string]any)
	return tbl
}

// NetworkEnabled returns [network].enabled (case-insensitive section & key
// matching) if present, unambiguous, and boolean.
func (d VMTomlDoc) NetworkEnabled() (bool, bool) {
	v, ok := lookupCaseInsensitive(d.section("network"), "enabled")
	if !ok {
		return false, false
	}
	b, ok := v.(bool)
	return b, ok
}

// NetworkMAC returns [network].mac (case-insensitive section & key matching)
// if present, unambiguous, and a string.
func (d VMTomlDoc) NetworkMAC() (string, bool) {
	v, ok := lookupCaseInsensitive(d.section("network"), "mac")
	if !ok {
		return "", false
	}
	s, ok := v.(string)
	return s, ok
}

// DisplayResolution returns [display].resolution if present and a string.
func (d VMTomlDoc) DisplayResolution() (string, bool) {
	v, ok := lookupCaseInsensitive(d.section("display"), "resolution")
	if !ok {
		return "", false
	}
	s, ok := v.(string)
	return s, ok
}

// ExtraEnv returns [extra_env][key] if present and a string.
func (d VMTomlDoc) ExtraEnv(key string) (string, bool) {
	env := d.section("extra_env")
	if env == nil {
		return "", false
	}
	v, ok := env[key].(string)
	return v, ok
}
