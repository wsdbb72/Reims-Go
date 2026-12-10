package reims

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"

	"github.com/Nwflower/reims-go/internal/config"
	"github.com/Nwflower/reims-go/internal/host"
	rt "github.com/Nwflower/reims-go/internal/runtime"
	"github.com/Nwflower/reims-go/pkg/atomicfile"
	"github.com/pelletier/go-toml/v2"
)

type relocatedVMConfig struct {
	Disk string
	Q35  struct {
		Installer, OpenCore string
		FirmwareCode        string `toml:"firmware_code"`
		FirmwareVars        string `toml:"firmware_vars"`
	}
	VMApple struct{ Aux string }
	GPU     struct {
		DriverFile string `toml:"driver_file"`
	}
	ExtraArgs []string          `toml:"extra_args"`
	ExtraEnv  map[string]string `toml:"extra_env"`
}

type relocationTools struct {
	cfg   *config.Config
	reims *rt.Installed
}

func (tools *relocationTools) activeReims() (*rt.Installed, error) {
	if tools.reims != nil {
		return tools.reims, nil
	}
	active, err := rt.ResolveActive(tools.cfg)
	tools.reims = active
	return active, err
}

// PrepareRelocatedVMs updates the target registry before using it for ctl
// commands. A custom registry or an external VM must never receive writes.
func PrepareRelocatedVMs(ctx context.Context, source string, cfg *config.Config, move func(string) string) error {
	return (&relocationTools{cfg: cfg}).prepareVMs(ctx, source, move)
}

func (tools *relocationTools) prepareVMs(ctx context.Context, source string, move func(string) string) error {
	cfg := tools.cfg
	for _, key := range []string{"REIMS_CTL_CONFIG_DIR", "REIMS_CTL_DATA_DIR"} {
		if os.Getenv(key) != "" {
			return fmt.Errorf("clear %s before moving the data folder", key)
		}
	}
	if _, err := RelocateRegisteredVMs(cfg.DataRoot, source); err != nil {
		return err
	}
	if err := relocateDeferredVMs(filepath.Join(registryDirForDataRoot(cfg.DataRoot), "migrations.toml"), move); err != nil {
		return err
	}
	vms, err := ListRegisteredVMs(cfg.DataRoot)
	if err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, vm := range vms {
		if seen[vm.Name] {
			return fmt.Errorf("duplicate VM registration: %s", vm.Name)
		}
		seen[vm.Name] = true
	}
	for _, vm := range vms {
		rel, copied := config.RelativeDataPath(cfg.DataRoot, vm.Directory)
		oldDir := vm.Directory
		if copied {
			oldDir = filepath.Join(source, rel)
		}
		if err := tools.prepareVM(ctx, vm.Name, oldDir, vm.Directory, copied, move); err != nil {
			return fmt.Errorf("%s: %w", vm.Name, err)
		}
	}
	return nil
}

func relocateDeferredVMs(path string, move func(string) string) error {
	raw, err := readVMMetadata(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var state map[string]any
	if err := toml.Unmarshal(raw, &state); err != nil {
		return err
	}
	dirs, _ := state["deferred"].([]any)
	changed := false
	for i, v := range dirs {
		if dir, ok := v.(string); ok {
			if next := move(dir); next != dir {
				dirs[i], changed = next, true
			}
		}
	}
	if !changed {
		return nil
	}
	raw, err = toml.Marshal(state)
	if err != nil {
		return err
	}
	return atomicfile.Write(path, raw, 0o600)
}

func (tools *relocationTools) prepareVM(ctx context.Context, name, oldDir, dir string, copied bool, move func(string) string) error {
	cfg := tools.cfg
	raw, err := readVMMetadata(filepath.Join(dir, "vm.toml"))
	if err != nil {
		return err
	}
	var vm relocatedVMConfig
	if err := toml.Unmarshal(raw, &vm); err != nil {
		return err
	}
	for _, path := range []string{vm.Disk, vm.Q35.OpenCore, vm.Q35.FirmwareCode, vm.Q35.FirmwareVars, vm.VMApple.Aux} {
		if path == "" || IsWindowsRawDevicePath(path) || (!filepath.IsAbs(path) && filepath.IsLocal(path)) {
			continue
		}
		old, current := resolveVMFile(oldDir, path), resolveVMFile(dir, path)
		if !samePathString(move(old), current) {
			return fmt.Errorf("the runtime cannot relocate this VM's disk or firmware path: %s", path)
		}
	}
	if vm.Disk != "" && !IsWindowsRawDevicePath(vm.Disk) {
		oldDisk, disk := resolveVMFile(oldDir, vm.Disk), resolveVMFile(dir, vm.Disk)
		if err := tools.relocateBackingChain(ctx, oldDisk, disk, move); err != nil {
			return err
		}
	}
	installer := vm.Q35.Installer
	if installer != "" {
		old, current := resolveVMFile(oldDir, installer), resolveVMFile(dir, installer)
		desired := move(old)
		if !samePathString(desired, current) && (filepath.IsAbs(installer) || !filepath.IsLocal(installer)) {
			installer = desired
		}
	}
	opts := vm.relocatedOptions(name, move)
	if !HasCtlSetChanges(opts) && installer == vm.Q35.Installer {
		return nil
	}
	if !copied {
		return fmt.Errorf("this external VM still uses files in the old data folder")
	}
	active, err := tools.activeReims()
	if err != nil {
		return err
	}
	client := NewClient(cfg, *active)
	private, err := os.MkdirTemp(cfg.TempDir(), "relocate-vm-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(private)
	// The ctl normally upgrades every registered VM before running a command.
	// Scope it to this copy and suppress those upgrades in this disposable
	// registry. The real registry keeps its migration version and pending work.
	registry, err := toml.Marshal(registeredVMRegistry{VMs: []registeredVMEntry{{Name: name, Dir: dir}}})
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(private, "vms.toml"), registry, 0o600); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(private, "migrations.toml"), []byte("done = 4294967295\n"), 0o600); err != nil {
		return err
	}
	client.Env = append(client.Env, "REIMS_CTL_CONFIG_DIR="+private, "REIMS_CTL_DATA_DIR="+filepath.Join(cfg.XDGDataDir(), "reims-ctl"))
	if HasCtlSetChanges(opts) {
		if err := client.Set(ctx, opts, io.Discard, io.Discard); err != nil {
			return fmt.Errorf("relocate VM settings: %w", err)
		}
	}
	if installer != vm.Q35.Installer {
		// insert replaces the attached installer in place (reims-vgpu c3f4008, cli.rs:1830-1843).
		return client.Insert(ctx, name, installer, io.Discard, io.Discard)
	}
	return nil
}

func resolveVMFile(dir, path string) string {
	if filepath.IsAbs(path) {
		return filepath.Clean(path)
	}
	return filepath.Join(dir, path)
}

func (vm relocatedVMConfig) relocatedOptions(name string, move func(string) string) SetOpts {
	opts := SetOpts{Name: name}
	if RelocateArgs(vm.ExtraArgs, move) {
		args := JoinShellArgs(vm.ExtraArgs)
		opts.ExtraArgs = &args
	}
	for key, value := range vm.ExtraEnv {
		if path := move(value); path != value {
			opts.Env = append(opts.Env, key+"="+path)
		}
	}
	sort.Strings(opts.Env)
	if path := move(vm.GPU.DriverFile); path != vm.GPU.DriverFile {
		opts.GPU = path
	}
	return opts
}

// RelocateArgs updates paths in decoded QEMU arguments without changing argument boundaries.
func RelocateArgs(args []string, move func(string) string) bool {
	changed := false
	for i, arg := range args {
		if next := relocateArg(arg, move); next != arg {
			args[i] = next
			changed = true
		}
	}
	return changed
}

// RelocateArgToken keeps the ledger's shell quoting valid when a moved path
// gains or loses spaces. vm.toml stores the corresponding unquoted argument.
func RelocateArgToken(arg string, move func(string) string) string {
	word := arg
	if len(arg) >= 2 && (arg[0] == '"' || arg[0] == '\'') && arg[len(arg)-1] == arg[0] {
		word = arg[1 : len(arg)-1]
	}
	if next := relocateArg(word, move); next != word {
		return quoteQEMUArgIfNeeded(next)
	}
	return arg
}

func relocateArg(arg string, move func(string) string) string {
	if next := move(arg); next != arg {
		return filepath.ToSlash(next)
	}
	fields := qemuFields(arg)
	changed := false
	for i, field := range fields {
		prefix, value, ok := strings.Cut(field, "=")
		if ok {
			prefix += "="
		} else if value, ok = strings.CutPrefix(field, "unix:"); ok {
			prefix = "unix:"
		} else {
			continue
		}
		path := strings.ReplaceAll(value, "\x00", ",")
		if next := move(path); next != path {
			fields[i] = prefix + strings.ReplaceAll(filepath.ToSlash(next), ",", "\x00")
			changed = true
		}
	}
	if !changed {
		return arg
	}
	return strings.ReplaceAll(strings.Join(fields, ","), "\x00", ",,")
}

// RelocateBackingChain follows the source chain and rewrites only links on
// verified copies. Rebase changes the header while preserving disk snapshots.
func RelocateBackingChain(ctx context.Context, cfg *config.Config, oldDisk, disk string, move func(string) string) error {
	return (&relocationTools{cfg: cfg}).relocateBackingChain(ctx, oldDisk, disk, move)
}

func (tools *relocationTools) relocateBackingChain(ctx context.Context, oldDisk, disk string, move func(string) string) error {
	seen := map[string]bool{}
	for !seen[oldDisk] {
		seen[oldDisk] = true
		oldBacking, linked, err := host.ReadQCOW2BackingPath(oldDisk)
		if !linked && (errors.Is(err, os.ErrNotExist) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)) {
			return nil
		}
		if err != nil || !linked {
			return err
		}
		backing := move(oldBacking)
		current, _, err := host.ReadQCOW2BackingPath(disk)
		if err != nil {
			return err
		}
		if !samePathString(current, backing) {
			_, copied := config.RelativeDataPath(tools.cfg.DataRoot, disk)
			if !copied || samePathString(oldDisk, disk) || !samePathString(move(oldDisk), disk) {
				return fmt.Errorf("external disk %s uses a backing file in the old data folder", disk)
			}
			if err := tools.changeBackingPath(ctx, disk, backing); err != nil {
				return err
			}
		}
		oldDisk, disk = oldBacking, backing
	}
	return fmt.Errorf("cyclic backing chain at %s", disk)
}

func (tools *relocationTools) changeBackingPath(ctx context.Context, disk, backing string) error {
	cfg := tools.cfg
	active, err := tools.activeReims()
	if err != nil {
		if active, err = rt.ResolveForKind(cfg, rt.StambhaKind); err != nil {
			return err
		}
	}
	run := func(args ...string) ([]byte, error) {
		cmd := exec.CommandContext(ctx, active.QemuImgPath(), args...)
		host.HideConsole(cmd)
		cmd.Env = rt.BuildChildEnv(cfg, *active)
		return cmd.Output()
	}
	raw, err := run("info", "--output=json", backing)
	if err != nil {
		return fmt.Errorf("inspect backing image %s: %w", backing, err)
	}
	var info struct{ Format string }
	if err := json.Unmarshal(raw, &info); err != nil {
		return err
	}
	if _, err := run("rebase", "-u", "-f", "qcow2", "-F", info.Format, "-b", backing, disk); err != nil {
		return fmt.Errorf("relocate backing image for %s: %w", disk, err)
	}
	current, linked, err := host.ReadQCOW2BackingPath(disk)
	if err != nil {
		return err
	}
	if !linked || !samePathString(current, backing) {
		return fmt.Errorf("backing path was not updated for %s", disk)
	}
	return nil
}
