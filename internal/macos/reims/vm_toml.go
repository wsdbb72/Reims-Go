package reims

import (
	"os"
	"path/filepath"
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

func (d VMTomlDoc) section(name string) map[string]any {
	if d.root == nil {
		return nil
	}
	if tbl, ok := d.root[name].(map[string]any); ok {
		return tbl
	}
	for k, v := range d.root {
		if strings.EqualFold(k, name) {
			if tbl, ok := v.(map[string]any); ok {
				return tbl
			}
		}
	}
	return nil
}

// NetworkEnabled returns [network].enabled if present and boolean.
func (d VMTomlDoc) NetworkEnabled() (bool, bool) {
	netSec := d.section("network")
	if netSec == nil {
		return false, false
	}
	v, ok := netSec["enabled"].(bool)
	return v, ok
}

// NetworkMAC returns [network].mac if present and a string.
func (d VMTomlDoc) NetworkMAC() (string, bool) {
	netSec := d.section("network")
	if netSec == nil {
		return "", false
	}
	v, ok := netSec["mac"].(string)
	return v, ok
}

// DisplayResolution returns [display].resolution if present and a string.
func (d VMTomlDoc) DisplayResolution() (string, bool) {
	disp := d.section("display")
	if disp == nil {
		return "", false
	}
	v, ok := disp["resolution"].(string)
	return v, ok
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
