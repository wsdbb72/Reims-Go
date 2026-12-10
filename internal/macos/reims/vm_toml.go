package reims

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/pelletier/go-toml/v2"
)

// VMToml models the read-only subset of upstream reims-ctl's vm.toml that
// Reims-Go inspects without ever mutating vm.toml directly.
type VMToml struct {
	Disk     string            `toml:"disk"`
	ExtraEnv map[string]string `toml:"extra_env"`
	Display  struct {
		Resolution *string `toml:"resolution"`
	} `toml:"display"`
	Network struct {
		Enabled *bool   `toml:"enabled"`
		MAC     *string `toml:"mac"`
	} `toml:"network"`
}

// ParseVMToml decodes a vm.toml payload in read-only mode.
func ParseVMToml(raw []byte) (VMToml, error) {
	var cfg VMToml
	if err := toml.Unmarshal(raw, &cfg); err != nil {
		return VMToml{}, err
	}
	return cfg, nil
}

// ReadVMToml reads and parses <vmDir>/vm.toml in read-only mode.
func ReadVMToml(vmDir string) (VMToml, error) {
	if strings.TrimSpace(vmDir) == "" {
		return VMToml{}, os.ErrNotExist
	}
	raw, err := os.ReadFile(filepath.Join(vmDir, "vm.toml"))
	if err != nil {
		return VMToml{}, err
	}
	return ParseVMToml(raw)
}
