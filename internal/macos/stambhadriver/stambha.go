package stambhadriver

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Nwflower/reims-go/internal/config"
	"github.com/Nwflower/reims-go/internal/driver"
	"github.com/Nwflower/reims-go/internal/filelock"
	"github.com/Nwflower/reims-go/internal/host"
	"github.com/Nwflower/reims-go/internal/i18n"
	"github.com/Nwflower/reims-go/internal/macos/reims"
	"github.com/Nwflower/reims-go/internal/plugin"
	"github.com/Nwflower/reims-go/internal/qmp"
	rt "github.com/Nwflower/reims-go/internal/runtime"
	"github.com/Nwflower/reims-go/internal/vmstart"
)

const (
	StambhaDriverID        = driver.BuiltinStambhaDriverID
	StambhaRuntimeKind     = rt.StambhaKind
	stambhaAPI             = "0.1.0"
	stambhaProfileName     = "stambha.json"
	stambhaHostedReimsBase = "0x300000000"
	stambhaHostedReimsIRQ  = "auto"
	stambhaHostedIRQMode   = "poll"
	stambhaStagedMediaDir  = "boot-media"
	stambhaEnginePath      = "bin/stambha-engine.exe"
	stambhaQEMUPath        = "qemu/bin/qemu-system-x86_64.exe"
	stambhaQEMUImgPath     = "qemu/bin/qemu-img.exe"
	stambhaEFIPath         = "firmware/stambha.efi"
	stambhaFirmwareCode    = "firmware/edk2-code.fd"
	stambhaFirmwareVars    = "firmware/edk2-vars.fd"
)

var (
	stambhaName        = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,62}$`)
	stambhaPCIDeviceID = regexp.MustCompile(`^[0-9a-fA-F]{4}:[0-9a-fA-F]{4}$`)
)

type StambhaDriver struct {
	config func() config.Config
	images driver.ConsoleFrameImages
}

var (
	_ driver.Driver    = (*StambhaDriver)(nil)
	_ driver.LogDriver = (*StambhaDriver)(nil)
)

func StambhaRuntimeFiles() []string {
	return []string{stambhaEnginePath, stambhaQEMUPath, stambhaQEMUImgPath, stambhaEFIPath, stambhaFirmwareCode, stambhaFirmwareVars}
}

type stambhaProfile struct {
	BootVolume string `json:"boot_volume,omitempty"`
	USBImage   string `json:"usb_image,omitempty"`
	Disk       string `json:"raw_disk,omitempty"`
	MemoryMiB  int    `json:"memory_mib"`
	CPUs       int    `json:"cpus"`
	Display    bool   `json:"display"`
	Accel      string `json:"accelerator,omitempty"`
	MediaBus   string `json:"media_bus,omitempty"`
	HostedGPU  bool   `json:"hosted_gpu,omitempty"`
	GPU        string `json:"gpu,omitempty"`
	StelaArgs  string `json:"stela_args,omitempty"`
}

type stambhaPlan struct {
	API    string   `json:"runtime_api"`
	Exe    string   `json:"exe_path"`
	Args   []string `json:"args"`
	Dir    string   `json:"work_dir"`
	Serial string   `json:"serial_log"`
}

func NewStambhaDriver(cfg func() config.Config, images driver.ConsoleFrameImages) *StambhaDriver {
	return &StambhaDriver{config: cfg, images: images}
}
func (*StambhaDriver) ID() string { return StambhaDriverID }
func (*StambhaDriver) DisplayName() plugin.LocalizedText {
	return plugin.LocalizedText{ZhCN: "macOS ARM64（预览）", EnUS: "macOS ARM64 (Preview)"}
}
func (*StambhaDriver) RuntimeKind() string     { return StambhaRuntimeKind }
func (*StambhaDriver) RuntimeAPIRange() string { return stambhaAPI }
func (*StambhaDriver) Capabilities() []string {
	return []string{"guest.arm64", "serial_log", driver.CapAffinity}
}
func (d *StambhaDriver) CreateSchema() *plugin.SettingsSchema {
	minCPUs, maxCPUs := float64(1), float64(64)
	return &plugin.SettingsSchema{Scope: "vm", Order: []string{"boot_volume", "usb_image", "media_bus", "raw_disk", "memory", "cpus", "accelerator", "hosted_gpu", "gpu", "display", "stela_args"},
		Properties: map[string]plugin.SettingProperty{
			"boot_volume": {Type: "string", Title: plugin.LocalizedText{ZhCN: "启动介质目录", EnUS: "Boot media directory"}},
			"usb_image":   {Type: "string", Title: plugin.LocalizedText{ZhCN: "USB 镜像（RAW）", EnUS: "USB image (RAW)"}},
			"media_bus":   {Type: "string", Title: plugin.LocalizedText{ZhCN: "启动镜像总线", EnUS: "Boot image bus"}, Default: "usb", Enum: []string{"usb", "nvme"}},
			"raw_disk":    {Type: "string", Title: plugin.LocalizedText{ZhCN: "可写虚拟磁盘（RAW / QCOW2）", EnUS: "Writable virtual disk (RAW / QCOW2)"}},
			"memory":      {Type: "string", Title: plugin.LocalizedText{ZhCN: "内存", EnUS: "Memory"}, Default: "16G"},
			"cpus":        {Type: "integer", Title: plugin.LocalizedText{ZhCN: "执行核心数", EnUS: "CPU cores"}, Default: 8, Minimum: &minCPUs, Maximum: &maxCPUs},
			"accelerator": {Type: "string", Title: plugin.LocalizedText{ZhCN: "CPU 加速后端", EnUS: "CPU accelerator"}, Default: "whpx", Enum: []string{"tcg", "whpx"}},
			"hosted_gpu":  {Type: "boolean", Title: plugin.LocalizedText{ZhCN: "托管 Reims Metal 显卡加速", EnUS: "Hosted Reims Metal GPU acceleration"}, Default: true},
			"gpu":         {Type: "string", Title: plugin.LocalizedText{ZhCN: "显卡选择器（auto / VID:DID / ICD）", EnUS: "GPU selector (auto / VID:DID / ICD)"}, Default: "auto"},
			"display":     {Type: "boolean", Title: plugin.LocalizedText{ZhCN: "显示窗口", EnUS: "Display window"}, Default: true},
			"stela_args":  {Type: "string", Title: plugin.LocalizedText{ZhCN: "附加 Stambha 启动参数", EnUS: "Extra Stambha boot arguments"}},
		},
	}
}
func (d *StambhaDriver) SettingsSchema() *plugin.SettingsSchema { return d.CreateSchema() }

func stambhaRoot(cfg config.Config) string { return filepath.Join(cfg.XDGDataDir(), "stambha", "vms") }

func (d *StambhaDriver) directory(name string) (string, error) {
	if !stambhaName.MatchString(name) {
		return "", fmt.Errorf("invalid Stambha VM name %q", name)
	}
	return filepath.Abs(filepath.Join(stambhaRoot(d.config()), name))
}

func stambhaOptions(options map[string]any) (stambhaProfile, error) {
	raw, err := json.Marshal(options)
	if err != nil {
		return stambhaProfile{}, err
	}
	input := struct {
		stambhaProfile
		Memory string `json:"memory"`
	}{stambhaProfile: stambhaProfile{CPUs: 8, Display: true, HostedGPU: true}, Memory: "16G"}
	if err := json.Unmarshal(raw, &input); err != nil {
		return stambhaProfile{}, err
	}
	size, ok := reims.ParseSizeGB(input.Memory)
	if !ok || size < 1 || size > 256 || input.CPUs < 1 || input.CPUs > 64 {
		return stambhaProfile{}, errors.New("Stambha requires 1–256 GB of memory and 1–64 cores")
	}
	input.MemoryMiB = int(size * 1024)
	switch input.Accel {
	case "":
		input.Accel = "whpx"
	case "tcg", "whpx":
	default:
		return stambhaProfile{}, fmt.Errorf("unsupported Stambha accelerator %q", input.Accel)
	}
	switch input.MediaBus {
	case "":
		input.MediaBus = "usb"
	case "usb", "nvme":
	default:
		return stambhaProfile{}, fmt.Errorf("unsupported Stambha boot image bus %q", input.MediaBus)
	}
	input.BootVolume = strings.TrimSpace(input.BootVolume)
	input.USBImage = strings.TrimSpace(input.USBImage)
	input.Disk = strings.TrimSpace(input.Disk)
	input.GPU = strings.TrimSpace(input.GPU)
	if input.GPU == "" && input.HostedGPU {
		input.GPU = "auto"
	}
	if err := validateStambhaGPU(input.GPU); err != nil {
		return stambhaProfile{}, err
	}
	input.StelaArgs = strings.TrimSpace(input.StelaArgs)
	if err := validateStambhaArgs(input.StelaArgs, input.BootVolume != "", input.USBImage != ""); err != nil {
		return stambhaProfile{}, err
	}
	return input.stambhaProfile, nil
}

func validateStambhaGPU(gpu string) error {
	if gpu == "" || strings.EqualFold(gpu, "auto") || stambhaPCIDeviceID.MatchString(gpu) {
		return nil
	}
	if strings.HasSuffix(strings.ToLower(gpu), ".json") {
		info, err := os.Stat(gpu)
		if err != nil {
			return fmt.Errorf("invalid Stambha Vulkan ICD %q: %w", gpu, err)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("invalid Stambha Vulkan ICD %q", gpu)
		}
		return nil
	}
	return fmt.Errorf("unsupported Stambha GPU selector %q (expected auto, VID:DID, or Vulkan ICD .json)", gpu)
}

func validateStambhaArgs(args string, hasBootVolume, hasUSBImage bool) error {
	if args == "" {
		return nil
	}
	if strings.ContainsAny(args, "\r\n\x00") {
		return errors.New("Stambha boot arguments must be a single line")
	}
	if !hasBootVolume && hasUSBImage {
		return errors.New("stela_args requires a boot_volume directory")
	}
	return nil
}

func resolveStambhaRuntime(cfg *config.Config) (rt.Installed, error) {
	list, err := rt.ListByKind(cfg, StambhaRuntimeKind)
	if err != nil {
		return rt.Installed{}, err
	}
	var firstError error
	for _, inst := range list {
		if err := rt.CheckCompatibility(StambhaRuntimeKind, stambhaAPI, inst); err != nil {
			if firstError == nil {
				firstError = err
			}
			continue
		}
		valid := true
		for _, rel := range StambhaRuntimeFiles() {
			info, err := os.Stat(filepath.Join(inst.Dir, filepath.FromSlash(rel)))
			if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
				if firstError == nil {
					firstError = fmt.Errorf("Stambha runtime %s is missing %s", inst.Commit, rel)
				}
				valid = false
				break
			}
		}
		if valid {
			return inst, nil
		}
	}
	if firstError != nil {
		return rt.Installed{}, firstError
	}
	return rt.Installed{}, fmt.Errorf("import a Stambha ARM64 runtime before starting this VM: %w", rt.ErrNoActiveRuntime)
}

func (d *StambhaDriver) launchPlan(ctx context.Context, vmDir string, profile stambhaProfile) (stambhaPlan, []string, string, string, error) {
	cfg := d.config()
	inst, err := resolveStambhaRuntime(&cfg)
	if err != nil {
		return stambhaPlan{}, nil, "", "", err
	}
	engine := filepath.Join(inst.Dir, stambhaEnginePath)
	qemu := filepath.Join(inst.Dir, stambhaQEMUPath)
	qemuShareDir := filepath.Join(inst.Dir, "qemu", "share")
	if info, err := os.Stat(filepath.Join(qemuShareDir, "qemu")); err == nil && info.IsDir() {
		qemuShareDir = filepath.Join(qemuShareDir, "qemu")
	}
	qemuBinDir := filepath.Dir(qemu)
	firmware := filepath.Join(inst.Dir, stambhaFirmwareCode)
	vars := filepath.Join(inst.Dir, stambhaFirmwareVars)
	args := []string{"boot-plan", "--qemu", qemu, "--firmware-code", firmware,
		"--firmware-vars", vars, "--vm-dir", vmDir, "--memory-mib", strconv.Itoa(profile.MemoryMiB), "--cpus", strconv.Itoa(profile.CPUs)}
	if (profile.BootVolume == "") == (profile.USBImage == "") {
		return stambhaPlan{}, nil, "", "", errors.New("select one Stambha boot media directory or RAW USB image")
	}
	bootVol := profile.BootVolume
	if bootVol != "" {
		staged, err := stageStambhaBootVolume(bootVol, vmDir, filepath.Join(inst.Dir, stambhaEFIPath), profile)
		if err != nil {
			return stambhaPlan{}, nil, "", "", fmt.Errorf("stage Stambha boot media: %w", err)
		}
		bootVol = staged
	}
	if bootVol != "" {
		args = append(args, "--boot-volume", bootVol)
	}
	if profile.USBImage != "" {
		args = append(args, "--usb-image", profile.USBImage)
	}
	if profile.Disk != "" {
		args = append(args, "--disk", profile.Disk)
	}
	// Under hosted GPU, Reims owns the native Vulkan window and requires QEMU -display none.
	if profile.Display && !profile.HostedGPU {
		args = append(args, "--display")
	}
	env := rt.BuildChildEnv(&cfg, inst)
	cmd := exec.CommandContext(ctx, engine, args...)
	host.HideConsole(cmd)
	cmd.Env = env
	out, err := cmd.Output()
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			err = fmt.Errorf("%w: %s", err, strings.TrimSpace(string(exit.Stderr)))
		}
		return stambhaPlan{}, nil, "", "", fmt.Errorf("prepare Stambha boot: %w", err)
	}
	var plan stambhaPlan
	if err := json.Unmarshal(out, &plan); err != nil {
		return plan, nil, "", "", fmt.Errorf("decode Stambha launch plan: %w", err)
	}
	if plan.API != stambhaAPI || !sameStambhaPath(plan.Exe, qemu) || !sameStambhaPath(plan.Dir, vmDir) ||
		!sameStambhaPath(plan.Serial, filepath.Join(vmDir, "serial.log")) || len(plan.Args) == 0 {
		return plan, nil, "", "", errors.New("invalid Stambha launch plan")
	}
	return plan, env, qemuBinDir, qemuShareDir, nil
}

func sameStambhaPath(a, b string) bool {
	return strings.EqualFold(filepath.Clean(a), filepath.Clean(b))
}

func stambhaValidateMedia(vmDir string, profile *stambhaProfile) error {
	if (profile.BootVolume == "") == (profile.USBImage == "") {
		return errors.New("select one Stambha boot media directory or RAW USB image")
	}
	if profile.Disk == "" {
		return errors.New("select a writable RAW or QCOW2 virtual disk")
	}
	for _, src := range []struct {
		path *string
		dir  bool
	}{
		{&profile.BootVolume, true}, {&profile.USBImage, false}, {&profile.Disk, false},
	} {
		if *src.path == "" {
			continue
		}
		path, err := filepath.Abs(*src.path)
		if err != nil {
			return err
		}
		item, err := os.Stat(path)
		if err != nil {
			return err
		}
		if (src.dir && !item.IsDir()) || (!src.dir && (!item.Mode().IsRegular() || item.Size() == 0)) {
			return fmt.Errorf("invalid Stambha media %q", path)
		}
		if src.dir {
			realPath, err := filepath.EvalSymlinks(path)
			if err != nil && !errors.Is(err, os.ErrPermission) {
				return fmt.Errorf("resolve Stambha boot folder %q: %w", path, err)
			}
			if err == nil {
				path = realPath
			}
		}
		*src.path = path
	}
	if profile.BootVolume != "" {
		path := filepath.Join(profile.BootVolume, "EFI", "stela", "stela.cfg")
		if info, err := os.Stat(path); err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
			return errors.New("the boot folder must contain EFI/stela/stela.cfg")
		}
	}
	if profile.USBImage != "" {
		disk, diskErr := os.Stat(profile.Disk)
		media, mediaErr := os.Stat(profile.USBImage)
		if diskErr != nil || mediaErr != nil {
			return errors.Join(diskErr, mediaErr)
		}
		if os.SameFile(disk, media) {
			return errors.New("the installer image and writable virtual disk must be different files")
		}
	}
	return ensureStambhaMediaOutsideStage(vmDir, *profile)
}

func ensureStambhaMediaOutsideStage(vmDir string, profile stambhaProfile) error {
	stage := filepath.Join(vmDir, stambhaStagedMediaDir)
	paths := []string{profile.BootVolume, profile.USBImage, profile.Disk}
	conflicts := func(root, selected string) bool {
		return selected != "" && stambhaPathWithin(root, selected)
	}
	for _, path := range paths {
		if conflicts(stage, path) {
			return errors.New("select boot media and a virtual disk outside the VM's boot-media folder")
		}
	}
	info, err := os.Lstat(stage)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("the VM's boot-media folder must be a regular directory")
	}
	realStage, err := filepath.EvalSymlinks(stage)
	if err != nil {
		return err
	}
	for _, path := range paths {
		if path == "" {
			continue
		}
		realPath, err := filepath.EvalSymlinks(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if conflicts(realStage, realPath) {
			return errors.New("select boot media and a virtual disk outside the VM's boot-media folder")
		}
	}
	return nil
}

func (d *StambhaDriver) ValidateCreate(_ context.Context, req driver.CreateRequest) []driver.ValidationIssue {
	dir, err := d.directory(req.Name)
	if err != nil {
		return []driver.ValidationIssue{{Field: "name", Message: err.Error()}}
	}
	if req.Dir != "" {
		return []driver.ValidationIssue{{Field: "dir", Message: "Stambha stores its VM profile in the data folder"}}
	}
	profile, err := stambhaOptions(req.Options)
	if err == nil {
		err = stambhaValidateMedia(dir, &profile)
	}
	if err != nil {
		return []driver.ValidationIssue{{Field: "boot_volume", Message: err.Error()}}
	}
	return nil
}

func (d *StambhaDriver) Create(ctx context.Context, req driver.CreateRequest, stdout, _ io.Writer) error {
	if issues := d.ValidateCreate(ctx, req); len(issues) > 0 {
		return errors.New(issues[0].Message)
	}
	profile, _ := stambhaOptions(req.Options)
	dir, _ := d.directory(req.Name)
	if err := stambhaValidateMedia(dir, &profile); err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	release, err := lockStambhaDir(dir)
	if err != nil {
		return err
	}
	defer release()
	if _, err := os.Lstat(filepath.Join(dir, stambhaProfileName)); err == nil {
		return fmt.Errorf("Stambha VM %q already exists", req.Name)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := driver.WriteOwnerDriver(dir, d.ID()); err != nil {
		return err
	}
	if err := driver.WriteVMRecord(dir, stambhaProfileName, profile); err != nil {
		_ = os.Remove(filepath.Join(dir, driver.OwnerMarkerFile))
		return err
	}
	if stdout != nil {
		fmt.Fprintf(stdout, "Created %s\n", req.Name)
	}
	return nil
}

func readStambhaProfile(dir string) (stambhaProfile, error) {
	var profile stambhaProfile
	raw, err := os.ReadFile(filepath.Join(dir, stambhaProfileName))
	if err == nil {
		err = json.Unmarshal(raw, &profile)
	}
	return profile, err
}

// RelocateProfiles updates the host paths in copies of registered Stambha VMs.
// StelaArgs is guest firmware input written to EFI/stela/stela.cfg.
func RelocateProfiles(ctx context.Context, cfg *config.Config, move func(string) string) error {
	root := stambhaRoot(*cfg)
	dirs, err := os.ReadDir(root)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, entry := range dirs {
		dir := filepath.Join(root, entry.Name())
		if !entry.IsDir() || driver.ReadOwnerDriver(dir) != StambhaDriverID {
			continue
		}
		profile, err := readStambhaProfile(dir)
		if err != nil {
			return err
		}
		next := profile
		next.Disk, next.USBImage = move(profile.Disk), move(profile.USBImage)
		next.GPU, next.BootVolume = move(profile.GPU), move(profile.BootVolume)
		if !reims.IsWindowsRawDevicePath(profile.Disk) && profile.Disk != "" {
			if err := reims.RelocateBackingChain(ctx, cfg, profile.Disk, next.Disk, move); err != nil {
				return err
			}
		}
		if next != profile {
			if err := driver.WriteVMRecord(dir, stambhaProfileName, next); err != nil {
				return err
			}
		}
	}
	return nil
}

func (d *StambhaDriver) List(ctx context.Context) ([]driver.VMInfo, error) {
	items, err := os.ReadDir(stambhaRoot(d.config()))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var found []driver.VMInfo
	for _, item := range items {
		if !item.IsDir() {
			continue
		}
		info, err := d.Show(ctx, item.Name())
		if err == nil {
			found = append(found, info)
		}
	}
	return found, nil
}

func (d *StambhaDriver) Show(_ context.Context, name string) (driver.VMInfo, error) {
	dir, err := d.directory(name)
	if err != nil {
		return driver.VMInfo{}, err
	}
	profile, err := readStambhaProfile(dir)
	if err != nil {
		return driver.VMInfo{}, err
	}
	proc, err := stambhaLiveProcess(dir)
	state := "stopped"
	var pid *int
	if err != nil {
		state = "broken"
	} else if proc.PID != 0 {
		state = "running"
		pid = &proc.PID
	}
	return driver.VMInfo{Name: name, DriverID: d.ID(), State: state, PID: pid, CPUs: profile.CPUs,
		Memory: fmt.Sprintf("%dM", profile.MemoryMiB), DiskSummary: profile.Disk, DiskPath: profile.Disk, Directory: dir,
		GuestOS:      &driver.GuestOSInfo{Family: driver.GuestFamilyMacOS, Arch: "arm64"},
		Capabilities: d.Capabilities(), DriverData: map[string]any{
			"boot_volume": profile.BootVolume,
			"usb_image":   profile.USBImage,
			"media_bus":   profile.MediaBus,
			"raw_disk":    profile.Disk,
			"memory":      fmt.Sprintf("%dM", profile.MemoryMiB),
			"cpus":        profile.CPUs,
			"display":     profile.Display,
			"accelerator": profile.Accel,
			"hosted_gpu":  profile.HostedGPU,
			"gpu":         profile.GPU,
			"stela_args":  profile.StelaArgs,
			"serial_log":  filepath.Join(dir, "serial.log"),
		}}, nil
}

func (d *StambhaDriver) ValidateSet(ctx context.Context, req driver.SetRequest) []driver.ValidationIssue {
	info, err := d.Show(ctx, req.Name)
	if err == nil && info.State != "stopped" {
		err = errors.New("stop the Stambha VM before editing it")
	}
	if err == nil {
		_, err = d.updatedProfile(info.Directory, req.Changes)
	}
	if err != nil {
		return []driver.ValidationIssue{{Field: "settings", Message: err.Error()}}
	}
	return nil
}

func (d *StambhaDriver) updatedProfile(dir string, changes map[string]any) (stambhaProfile, error) {
	profile, err := readStambhaProfile(dir)
	if err != nil {
		return profile, err
	}
	options := map[string]any{
		"boot_volume": profile.BootVolume,
		"usb_image":   profile.USBImage,
		"raw_disk":    profile.Disk,
		"memory":      fmt.Sprintf("%dM", profile.MemoryMiB),
		"cpus":        profile.CPUs,
		"display":     profile.Display,
		"accelerator": profile.Accel,
		"media_bus":   profile.MediaBus,
		"hosted_gpu":  profile.HostedGPU,
		"gpu":         profile.GPU,
		"stela_args":  profile.StelaArgs,
	}
	for key, value := range changes {
		if _, ok := options[key]; !ok {
			return profile, fmt.Errorf("unknown Stambha setting %q", key)
		}
		options[key] = value
	}
	profile, err = stambhaOptions(options)
	if err == nil {
		err = stambhaValidateMedia(dir, &profile)
	}
	return profile, err
}

func (d *StambhaDriver) Set(_ context.Context, req driver.SetRequest, _, _ io.Writer) error {
	return d.withVM(req.Name, func(dir string, proc stambhaProcess) error {
		if proc.PID != 0 {
			return errors.New("stop the Stambha VM before editing it")
		}
		profile, err := d.updatedProfile(dir, req.Changes)
		if err != nil {
			return err
		}
		return driver.WriteVMRecord(dir, stambhaProfileName, profile)
	})
}

func (d *StambhaDriver) withVM(name string, fn func(string, stambhaProcess) error) error {
	dir, err := d.directory(name)
	if err != nil {
		return err
	}
	release, err := lockStambhaDir(dir)
	if err != nil {
		return err
	}
	defer release()
	if _, err := os.Stat(filepath.Join(dir, stambhaProfileName)); err != nil {
		return err
	}
	proc, err := stambhaLiveProcess(dir)
	if err != nil {
		return err
	}
	return fn(dir, proc)
}

func lockStambhaDir(dir string) (func(), error) {
	lock, err := os.OpenFile(filepath.Join(dir, ".stambha.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	ok, err := filelock.TryLock(lock)
	if err != nil || !ok {
		_ = lock.Close()
		if err == nil {
			err = errors.New("another Stambha operation is in progress")
		}
		return nil, err
	}
	return func() {
		filelock.Unlock(lock)
		_ = lock.Close()
	}, nil
}

func (d *StambhaDriver) socketPath(dir string) (string, error) {
	cfg := d.config()
	cache, _ := os.UserCacheDir()
	return stambhaSocketPath(dir, cfg.TempDir(), cache)
}

func stambhaSocketPath(vmDir string, fallbackDirs ...string) (string, error) {
	const maxSocketBytes = 103
	if path := qmp.SocketPath(vmDir); len(path) <= maxSocketBytes {
		return path, nil
	}
	hash := sha256.Sum256([]byte(strings.ToLower(filepath.Clean(vmDir))))
	name := fmt.Sprintf("%x.qmp", hash[:8])
	for _, root := range fallbackDirs {
		if root == "" || !filepath.IsAbs(root) {
			continue
		}
		path := filepath.Join(root, "reims-q", name)
		if len(path) <= maxSocketBytes {
			return path, nil
		}
	}
	return "", errors.New("no local folder has a short enough path for the QEMU control socket")
}

func checkStambhaDiskOwners(name, disk string, vms []driver.VMInfo) error {
	current, err := os.Stat(disk)
	if err != nil {
		return err
	}
	for _, vm := range vms {
		if strings.EqualFold(vm.Name, name) || (vm.State != "running" && vm.State != "broken") {
			continue
		}
		if vm.DiskPath == "" {
			continue
		}
		other, err := os.Stat(vm.DiskPath)
		if err == nil && os.SameFile(current, other) {
			return fmt.Errorf("Stambha VM %q may still be using the same writable disk", vm.Name)
		}
		if sameStambhaPath(disk, vm.DiskPath) {
			return fmt.Errorf("Stambha VM %q may still be using the same writable disk", vm.Name)
		}
	}
	return nil
}

func (d *StambhaDriver) Start(ctx context.Context, req driver.StartRequest) (driver.StartResult, error) {
	name, stdout := req.Ref.Name, req.Stdout
	err := d.withVM(name, func(dir string, proc stambhaProcess) error {
		if proc.PID != 0 {
			return fmt.Errorf("%s is already running", name)
		}
		profile, err := readStambhaProfile(dir)
		if err != nil {
			return err
		}
		memoryGB := float64(profile.MemoryMiB) / 1024
		if available, ok := host.CommitAvailGB(); ok && memoryGB+host.StartMarginGB > available {
			cfg := d.config()
			suggested := host.RecommendedMemoryGB(host.Inspect(cfg.DataRoot))
			return errors.New(i18n.T(cfg.Locale, "err.commit_memory", memoryGB, available, suggested))
		}
		if err := stambhaValidateMedia(dir, &profile); err != nil {
			return err
		}
		// Two profiles can refer to one external image. Serialize the disk
		// check and startup across clients before either marks its VM running.
		release, err := filelock.AcquireTimeout(ctx, filepath.Join(filepath.Dir(dir), ".disk-start.lock"), 30*time.Second, 0)
		if err != nil {
			return err
		}
		defer release()
		vms, err := d.List(ctx)
		if err != nil {
			return err
		}
		if err := checkStambhaDiskOwners(name, profile.Disk, vms); err != nil {
			return err
		}
		plan, env, qemuBinDir, qemuShareDir, err := d.launchPlan(ctx, dir, profile)
		if err != nil {
			return err
		}
		sock, err := d.socketPath(dir)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(sock), 0o755); err != nil {
			return err
		}
		if err := os.Remove(sock); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		qemuImg := filepath.Join(qemuBinDir, filepath.Base(stambhaQEMUImgPath))
		diskFormat, err := inspectStambhaImage(ctx, qemuImg, profile.Disk, env)
		if err != nil {
			return err
		}
		if profile.USBImage != "" {
			format, err := inspectStambhaImage(ctx, qemuImg, profile.USBImage, env)
			if err != nil {
				return err
			}
			if format != "raw" {
				return errors.New("the boot image must be RAW")
			}
		}
		args := rewriteStambhaArgs(plan.Args, profile, qemuShareDir, diskFormat == "qcow2", sock)
		cfg := d.config()
		rep := host.Inspect(cfg.DataRoot)
		if profile.Accel == "whpx" && rep.WHPX != host.WHPXReady {
			return errors.New(i18n.T(cfg.Locale, "err.whpx_"+string(rep.WHPX)))
		}
		recommendedICD := ""
		if profile.HostedGPU && (profile.GPU == "" || strings.EqualFold(profile.GPU, "auto")) {
			if rec := rep.RecommendedGPU; rec != nil {
				recommendedICD = rec.VulkanICD
			}
		}
		env = applyStambhaEnv(env, qemuBinDir, profile, recommendedICD)
		cmd := exec.Command(plan.Exe, args...)
		cmd.Dir, cmd.Env = plan.Dir, env
		log, err := os.OpenFile(filepath.Join(dir, "qemu.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if err != nil {
			return err
		}
		defer log.Close()
		cmd.Stdout, cmd.Stderr = log, log
		pid, err := stambhaStartProcess(cmd, dir)
		if err != nil {
			return err
		}
		if line, _ := vmstart.ApplyVMAffinity(cfg.Locale, rep, dir, cfg.AutoPinPCores, pid, profile.CPUs, false); line != "" && stdout != nil {
			fmt.Fprintln(stdout, line)
		}
		if err := waitStambhaQMP(ctx, dir, sock, pid); err != nil {
			if proc, probeErr := stambhaLiveProcess(dir); probeErr == nil && proc.PID == pid {
				_ = proc.kill()
			}
			return fmt.Errorf("Stambha QEMU did not start: %w (see %s)", err, filepath.Join(dir, "qemu.log"))
		}
		if stdout != nil {
			fmt.Fprintf(stdout, "Started %s (PID %d)\n", name, pid)
		}
		return nil
	})
	return driver.StartResult{}, err
}

func waitStambhaQMP(ctx context.Context, dir, socket string, pid int) error {
	wait, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	poll := time.NewTicker(100 * time.Millisecond)
	defer poll.Stop()
	for {
		proc, err := stambhaLiveProcess(dir)
		if err != nil {
			return err
		}
		if proc.PID != pid {
			return errors.New("the QEMU process exited")
		}
		conn, err := qmp.Dial(wait, "unix", socket)
		if err == nil {
			return conn.Close()
		}
		select {
		case <-wait.Done():
			return fmt.Errorf("%w: %v", wait.Err(), err)
		case <-poll.C:
		}
	}
}

func (d *StambhaDriver) Stop(ctx context.Context, name string, force bool, _, _ io.Writer) error {
	return d.withVM(name, func(dir string, proc stambhaProcess) error {
		if proc.PID == 0 {
			return nil
		}
		socket, err := d.socketPath(dir)
		if err != nil {
			return err
		}
		if force {
			if conn, err := qmp.Dial(ctx, "unix", socket); err == nil {
				_ = conn.Execute("quit", nil)
				_ = conn.Close()
				wait, cancel := context.WithTimeout(ctx, 5*time.Second)
				err = host.WaitProcessExit(wait, uint32(proc.PID), "qemu-system-x86_64.exe")
				cancel()
				if err == nil {
					return nil
				}
			}
			return proc.kill()
		}
		conn, err := qmp.Dial(ctx, "unix", socket)
		if err != nil {
			return err
		}
		menuHandled, err := d.requestLoginWindowShutdown(ctx, conn)
		if err == nil && !menuHandled {
			err = requestStambhaShutdown(ctx, conn)
		}
		_ = conn.Close()
		// Stela interprets two power-button pulses within three seconds as a
		// held hardware button. Keep the VM lock across that interval even
		// if the caller cancels or QMP cannot confirm delivery.
		retryAfter := time.Now().Add(4 * time.Second)
		defer func() { time.Sleep(time.Until(retryAfter)) }()
		if err != nil {
			if live, checkErr := stambhaLiveProcess(dir); checkErr == nil && live.PID == 0 {
				return nil
			}
			return err
		}
		wait, cancel := context.WithTimeout(ctx, 90*time.Second)
		defer cancel()
		err = host.WaitProcessExit(wait, uint32(proc.PID), "qemu-system-x86_64.exe")
		if errors.Is(err, context.DeadlineExceeded) {
			return fmt.Errorf("macOS did not finish shutting down. Check the VM for apps that need attention or shut down from the Apple menu (%w)", err)
		}
		return err
	})
}

func requestStambhaShutdown(ctx context.Context, conn qmp.Executor) (err error) {
	if err := ctx.Err(); err != nil {
		return err
	}
	// Stela translates system_powerdown into an SMC power-button pulse.
	// Send the three modifiers in the same input report before the pulse.
	// macOS can then perform an orderly shutdown and prompt to save work.
	keys := []string{"ctrl", "alt", "meta_l"}
	defer func() { err = errors.Join(err, qmp.ReleaseInputs(conn, keys, nil)) }()
	if err := qmp.PressKeys(conn, keys...); err != nil {
		return err
	}
	timer := time.NewTimer(650 * time.Millisecond)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := conn.Execute("system_powerdown", nil); err != nil {
		return err
	}
	// Keep the modifiers down while Stela and the guest handle the pulse.
	time.Sleep(1500 * time.Millisecond)
	return nil
}

func (d *StambhaDriver) Delete(_ context.Context, name string, keepFiles bool, _, _ io.Writer) error {
	return d.withVM(name, func(dir string, proc stambhaProcess) error {
		if proc.PID != 0 {
			return errors.New("stop the Stambha VM before deleting it")
		}
		if keepFiles {
			if err := os.Remove(filepath.Join(dir, driver.OwnerMarkerFile)); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			return os.Remove(filepath.Join(dir, stambhaProfileName))
		}
		profile, err := readStambhaProfile(dir)
		if err != nil {
			return err
		}
		if err := ensureStambhaMediaOutsideStage(dir, profile); err != nil {
			return err
		}
		// Media and disks are references. Deleting a VM removes only its profile and staged boot files.
		if err := os.RemoveAll(filepath.Join(dir, stambhaStagedMediaDir)); err != nil {
			return err
		}
		for _, file := range []string{"serial.log", "qemu.log", "uefi-vars.fd", "stambha-process.json", driver.OwnerMarkerFile} {
			if err := os.Remove(filepath.Join(dir, file)); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
		if sock, err := d.socketPath(dir); err == nil {
			if err := os.Remove(sock); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
		return os.Remove(filepath.Join(dir, stambhaProfileName))
	})
}

func (d *StambhaDriver) ReadLogs(_ context.Context, name string, serial bool) (string, error) {
	dir, err := d.directory(name)
	if err != nil {
		return "", err
	}
	logName := "qemu.log"
	if serial {
		logName = "serial.log"
	}
	f, err := os.Open(filepath.Join(dir, logName))
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return "", err
	}
	const maxBytes = 1024 * 1024
	if info.Size() > maxBytes {
		if _, err := f.Seek(info.Size()-maxBytes, io.SeekStart); err != nil {
			return "", err
		}
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxBytes))
	return string(raw), err
}

func inspectStambhaImage(ctx context.Context, qemuImg, path string, env []string) (string, error) {
	cmd := exec.CommandContext(ctx, qemuImg, "info", "--output=json", path)
	host.HideConsole(cmd)
	cmd.Env = env
	raw, err := cmd.Output()
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) && len(exit.Stderr) > 0 {
			err = fmt.Errorf("%w: %s", err, strings.TrimSpace(string(exit.Stderr)))
		}
		return "", fmt.Errorf("inspect Stambha disk %s: %w", filepath.Base(path), err)
	}
	return parseStambhaImageInfo(raw)
}

func parseStambhaImageInfo(raw []byte) (string, error) {
	var image struct {
		Format string `json:"format"`
		Size   uint64 `json:"virtual-size"`
	}
	if err := json.Unmarshal(raw, &image); err != nil {
		return "", fmt.Errorf("decode QEMU disk information: %w", err)
	}
	if image.Format != "raw" && image.Format != "qcow2" {
		return "", fmt.Errorf("expected a RAW or QCOW2 disk, got %q", image.Format)
	}
	if image.Size == 0 {
		return "", errors.New("the virtual disk is empty")
	}
	return image.Format, nil
}

func rewriteStambhaArgs(rawArgs []string, profile stambhaProfile, qemuShareDir string, diskIsQcow2 bool, qmpSock string) []string {
	out := make([]string, 0, len(rawArgs)+16)
	for i := 0; i < len(rawArgs); i++ {
		flag := rawArgs[i]
		if i+1 < len(rawArgs) {
			val := rawArgs[i+1]
			switch flag {
			case "-machine":
				// Stambha uses HPET for PCI startup delays when the hypervisor
				// supplies no invariant TSC. In hosted GPU mode, back outer RAM with
				// a shareable Windows section so reims-graphics-pci can install the
				// guest DRAM map for zero-copy SURFACE_PAGES / MapViewOfFile3.
				val = strings.Replace(val, ",hpet=off,", ",hpet=on,", 1)
				if profile.HostedGPU && profile.MemoryMiB > 0 && !strings.Contains(val, "memory-backend=") {
					val += ",memory-backend=ram"
				}
				out = append(out, flag, val)
				i++
				continue
			case "-accel":
				if profile.Accel == "whpx" {
					val = "whpx,kernel-irqchip=off"
				}
				out = append(out, flag, val)
				i++
				continue
			case "-cpu":
				if profile.Accel == "whpx" {
					val = "host"
				}
				out = append(out, flag, val)
				i++
				continue
			case "-display":
				if profile.HostedGPU {
					val = "none"
				} else if val == "sdl" {
					val = "gtk"
				}
				out = append(out, flag, val)
				i++
				continue
			case "-drive":
				if diskIsQcow2 && strings.Contains(val, "id=guest,") {
					val = strings.Replace(val, "format=raw,", "format=qcow2,l2-cache-size=16M,", 1)
				}
				out = append(out, flag, val)
				i++
				continue
			case "-device":
				if profile.HostedGPU {
					if strings.HasPrefix(val, "isa-debug-exit,") || val == "VGA" || val == "virtio-keyboard-pci" || val == "virtio-tablet-pci" {
						i++
						continue
					}
				}
				if profile.MediaBus == "nvme" && strings.HasPrefix(val, "usb-storage,drive=volume,") {
					val = "nvme,drive=volume,serial=STELAMEDIA,bootindex=0"
				}
				out = append(out, flag, val)
				i++
				continue
			}
		}
		out = append(out, flag)
	}
	if profile.HostedGPU {
		if profile.MemoryMiB > 0 {
			out = append(out, "-object", fmt.Sprintf("memory-backend-ram,id=ram,size=%dM,share=on", profile.MemoryMiB))
		}
		out = append(out,
			"-device", "VGA,id=stela-console",
			"-device", "virtio-keyboard-pci",
			"-device", "virtio-tablet-pci",
			"-device", "reims-graphics-pci,id=gfx,x-hosted-arm64=on",
		)
	} else if !profile.Display {
		out = append(out, "-device", "VGA")
	}
	if qemuShareDir != "" {
		out = append(out, "-L", qemuShareDir)
	}
	if qmpSock != "" {
		out = append(out, "-qmp", "unix:"+strings.ReplaceAll(qmpSock, ",", ",,")+",server=on,wait=off")
	}
	return out
}

func applyStambhaEnv(baseEnv []string, qemuBinDir string, profile stambhaProfile, recommendedICD string) []string {
	out := make([]string, 0, len(baseEnv)+6)
	hasVulkanOverride := false
	for _, kv := range baseEnv {
		idx := strings.IndexByte(kv, '=')
		if idx <= 0 {
			continue
		}
		k := kv[:idx]
		if strings.EqualFold(k, "VK_ICD_FILENAMES") || strings.EqualFold(k, "VK_DRIVER_FILES") ||
			strings.EqualFold(k, "MESA_VK_DEVICE_SELECT") || strings.EqualFold(k, "VK_LOADER_DEVICE_SELECT") {
			hasVulkanOverride = true
		}
	}

	dropKeys := map[string]bool{}
	setKeys := map[string]string{}
	if profile.HostedGPU {
		if !profile.Display {
			setKeys["REIMS_VGPU_WINDOW"] = "0"
		} else {
			dropKeys["REIMS_VGPU_WINDOW"] = true
		}
		switch {
		case stambhaPCIDeviceID.MatchString(profile.GPU):
			id := strings.ToLower(profile.GPU)
			setKeys["MESA_VK_DEVICE_SELECT"] = id
			setKeys["VK_LOADER_DEVICE_SELECT"] = id
			dropKeys["VK_ICD_FILENAMES"] = true
			dropKeys["VK_DRIVER_FILES"] = true
		case strings.HasSuffix(strings.ToLower(profile.GPU), ".json"):
			setKeys["VK_ICD_FILENAMES"] = profile.GPU
			setKeys["VK_DRIVER_FILES"] = profile.GPU
			dropKeys["MESA_VK_DEVICE_SELECT"] = true
			dropKeys["VK_LOADER_DEVICE_SELECT"] = true
		case recommendedICD != "" && !hasVulkanOverride:
			setKeys["VK_ICD_FILENAMES"] = recommendedICD
			setKeys["VK_DRIVER_FILES"] = recommendedICD
		}
	}

	seenPath := false
	for _, kv := range baseEnv {
		idx := strings.IndexByte(kv, '=')
		if idx <= 0 {
			continue
		}
		k := kv[:idx]
		v := kv[idx+1:]
		if strings.EqualFold(k, "PATH") {
			if qemuBinDir != "" {
				out = append(out, k+"="+qemuBinDir+string(os.PathListSeparator)+v)
			} else {
				out = append(out, kv)
			}
			seenPath = true
			continue
		}
		skip := false
		for dk := range dropKeys {
			if strings.EqualFold(k, dk) {
				skip = true
				break
			}
		}
		for sk := range setKeys {
			if strings.EqualFold(k, sk) {
				skip = true
				break
			}
		}
		if !skip {
			out = append(out, kv)
		}
	}
	if !seenPath && qemuBinDir != "" {
		out = append(out, "PATH="+qemuBinDir)
	}
	for _, k := range []string{"REIMS_VGPU_WINDOW", "MESA_VK_DEVICE_SELECT", "VK_LOADER_DEVICE_SELECT", "VK_ICD_FILENAMES", "VK_DRIVER_FILES"} {
		if v, ok := setKeys[k]; ok {
			out = append(out, k+"="+v)
		}
	}
	return out
}

func stageStambhaBootVolume(srcDir, vmDir, runtimeEFI string, profile stambhaProfile) (string, error) {
	dstDir := filepath.Join(vmDir, stambhaStagedMediaDir)
	profile.BootVolume = srcDir
	if err := ensureStambhaMediaOutsideStage(vmDir, profile); err != nil {
		return "", err
	}
	// A source directory must never contain the staging destination or be inside it.
	if stambhaPathWithin(srcDir, dstDir) || stambhaPathWithin(dstDir, srcDir) {
		return "", errors.New("choose a boot folder outside the VM's staging directory")
	}
	if err := os.RemoveAll(dstDir); err != nil {
		return "", err
	}
	complete := false
	defer func() {
		if !complete {
			_ = os.RemoveAll(dstDir)
		}
	}()
	cfgRel := filepath.Join("EFI", "stela", "stela.cfg")
	efiRel := filepath.Join("EFI", "BOOT", "BOOTX64.EFI")
	err := filepath.WalkDir(srcDir, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(srcDir, path)
		if err != nil {
			return err
		}
		if strings.EqualFold(rel, efiRel) {
			if entry.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		target := filepath.Join(dstDir, rel)
		if entry.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		if !entry.Type().IsRegular() {
			return nil
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		// Never hardlink stela.cfg because we rewrite it below; hardlink read-only EFI payloads when possible.
		if !strings.EqualFold(rel, cfgRel) {
			if linkErr := os.Link(path, target); linkErr == nil {
				return nil
			}
		}
		return copyStambhaFile(path, target)
	})
	if err != nil {
		return "", err
	}
	efiPath := filepath.Join(dstDir, efiRel)
	if err := os.MkdirAll(filepath.Dir(efiPath), 0o755); err != nil {
		return "", err
	}
	if err := copyStambhaFile(runtimeEFI, efiPath); err != nil {
		return "", err
	}
	cfgPath := filepath.Join(dstDir, cfgRel)
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		return "", err
	}
	flags := strings.TrimSpace(string(raw))
	combined := flags + " " + profile.StelaArgs
	var extra []string
	if profile.HostedGPU {
		if !stambhaHasFlag(combined, "--hosted-reims-base") {
			extra = append(extra, "--hosted-reims-base", stambhaHostedReimsBase)
		}
		if !stambhaHasFlag(combined, "--hosted-reims-irq") {
			extra = append(extra, "--hosted-reims-irq", stambhaHostedReimsIRQ)
		}
		if !stambhaHasFlag(combined, "--hosted-reims-irq-mode") {
			extra = append(extra, "--hosted-reims-irq-mode", stambhaHostedIRQMode)
		}
	}
	if profile.StelaArgs != "" {
		extra = append(extra, profile.StelaArgs)
	}
	if len(extra) > 0 {
		if flags != "" {
			flags += " "
		}
		flags += strings.Join(extra, " ")
	}
	if err := os.WriteFile(cfgPath, []byte(flags+"\n"), 0o644); err != nil {
		return "", err
	}
	complete = true
	return dstDir, nil
}

func stambhaHasFlag(args, key string) bool {
	for _, arg := range strings.Fields(args) {
		if arg == key || strings.HasPrefix(arg, key+"=") {
			return true
		}
	}
	return false
}

func stambhaPathWithin(root, path string) bool {
	rel, err := filepath.Rel(root, path)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator))
}

func copyStambhaFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(out, in)
	return errors.Join(copyErr, out.Close())
}
