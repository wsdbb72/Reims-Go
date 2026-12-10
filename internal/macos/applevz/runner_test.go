//go:build darwin && arm64

package applevz

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Nwflower/reims-go/pkg/atomicfile"
	"github.com/Nwflower/reims-go/internal/driver"
)

func TestNativeDriverLifecycle(t *testing.T) {
	d, localRestore := newTestDriver(t)
	ctx := t.Context()
	if err := d.Probe(ctx); err != nil {
		t.Fatal(err)
	}
	if list, err := d.List(ctx); err != nil || len(list) != 0 {
		t.Fatalf("initial inventory = %v, %v", list, err)
	}
	req := driver.CreateRequest{DriverID: ID, Name: "Tahoe", Options: map[string]any{
		"cpus": float64(6), "memory": "12GiB", "disk_size": "128G", "restore_path": localRestore,
	}}
	var output bytes.Buffer
	if err := d.Create(ctx, req, &output, &output); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), "installed from fixture.ipsw") {
		t.Fatalf("unexpected installer output: %q", output.String())
	}
	info, err := d.Show(ctx, "tahoe")
	if err != nil || info.Name != "Tahoe" || info.CPUs != 6 || info.Memory != "12G" || info.State != "stopped" ||
		info.DiskSummary != "128 GiB" || info.GuestOS == nil || info.GuestOS.Arch != "arm64" || info.PID != nil ||
		!driver.HasCapability(info.Capabilities, driver.CapWindow) || !driver.IsHosted(info.Capabilities) {
		t.Fatalf("installed VM: %+v, %v", info, err)
	}
	list, err := d.List(ctx)
	if err != nil || len(list) != 1 || list[0].Name != "Tahoe" {
		t.Fatalf("inventory = %v, %v", list, err)
	}
	if err := d.Create(ctx, driver.CreateRequest{Name: "tahoe", Options: req.Options}, nil, nil); err == nil {
		t.Fatal("case-insensitive duplicate was accepted")
	}
	vm, err := d.find("Tahoe")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(vm.path(machineDirectory, "requirements.json"), []byte(`{"version":1,"minimum_cpu_count":4,"minimum_memory_mib":8192}`), 0o600); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(vm.path(configFile))
	if err != nil {
		t.Fatal(err)
	}
	for _, options := range []map[string]any{{"cpus": 2}, {"cpus": 11}, {"memory": "6G"}, {"memory": "32G"}} {
		if err := d.Set(ctx, driver.SetRequest{Name: "Tahoe", Changes: options}, nil, nil); err == nil {
			t.Fatalf("accepted invalid configuration: %v", options)
		}
	}
	if after, err := os.ReadFile(vm.path(configFile)); err != nil || !bytes.Equal(before, after) {
		t.Fatalf("rejected settings changed disk configuration: %v", err)
	}
	if err := d.Set(ctx, driver.SetRequest{Name: "Tahoe", Changes: map[string]any{"memory": "10240M"}}, nil, nil); err != nil {
		t.Fatal(err)
	}
	start := driver.StartRequest{Ref: driver.NewVMRef(ID, "Tahoe")}
	defer func() { _ = d.Stop(context.Background(), "Tahoe", true, nil, nil) }()
	startCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	if _, err := d.Start(startCtx, start); err != nil {
		t.Fatal(err)
	}
	cancel() // A successful VM launch must outlive its caller's context.
	other := New(d.opts)
	if info, err := other.Show(ctx, "Tahoe"); err != nil || info.State != "running" || info.Memory != "10G" || info.PID != nil {
		t.Fatalf("detached VM: %+v, %v", info, err)
	}
	if err := other.ShowWindow(ctx, "Tahoe"); err != nil {
		t.Fatal(err)
	}
	if _, err := other.Start(ctx, start); err == nil {
		t.Fatal("started the same VM twice")
	}
	if err := other.Delete(ctx, "Tahoe", false, nil, nil); err == nil {
		t.Fatal("deleted a live VM")
	}
	if err := other.Set(ctx, driver.SetRequest{Name: "Tahoe", Changes: map[string]any{"cpus": 2}}, nil, nil); err == nil {
		t.Fatal("changed the settings of a live VM")
	}
	if err := other.Stop(ctx, "Tahoe", false, nil, nil); err != nil {
		t.Fatal(err)
	}
	if info, err := other.Show(ctx, "Tahoe"); err != nil || info.State != "stopped" {
		t.Fatalf("stopped VM: %+v, %v", info, err)
	}
	logs, err := other.ReadLogs(ctx, "Tahoe", false)
	if err != nil || !strings.Contains(logs, "installed") || !strings.Contains(logs, "READY") || !strings.Contains(logs, "viewer shown") {
		t.Fatalf("runner logs = %q, %v", logs, err)
	}
	if err := other.Delete(ctx, "Tahoe", true, nil, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(info.DiskPath); err != nil {
		t.Fatalf("keep-files removed disk: %v", err)
	}
	if list, err := other.List(ctx); err != nil || len(list) != 0 {
		t.Fatalf("unregistered VM in list: %v, %v", list, err)
	}
}

func TestInstallCancellationKeepsInstanceRecoverable(t *testing.T) {
	d, restore := newTestDriver(t)
	t.Setenv("APPLE_VZ_TEST_INSTALL_WAIT", "1")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- d.Create(ctx, driver.CreateRequest{Name: "cancelled", Options: map[string]any{"restore_path": restore}}, nil, nil)
	}()
	until(t, func() bool {
		info, err := d.Show(t.Context(), "cancelled")
		return err == nil && info.Phase == driver.PhaseInstaller
	})
	if err := d.Delete(t.Context(), "cancelled", false, nil, nil); err == nil {
		t.Fatal("deleted a VM while native install was active")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("install cancellation: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("cancelled installer did not exit")
	}
	if info, err := d.Show(t.Context(), "cancelled"); err != nil || info.State != "broken" {
		t.Fatalf("interrupted VM not recoverable: %+v, %v", info, err)
	}
	if _, err := d.Start(t.Context(), driver.StartRequest{Ref: driver.NewVMRef(ID, "cancelled")}); err == nil {
		t.Fatal("ran an uninstalled VM")
	}
	t.Setenv("APPLE_VZ_TEST_INSTALL_WAIT", "0")
	if err := d.Create(t.Context(), driver.CreateRequest{Name: "Cancelled", Options: map[string]any{"restore_path": restore}}, nil, nil); err != nil {
		t.Fatalf("could not retry cleanly cancelled installation: %v", err)
	}
	if info, err := d.Show(t.Context(), "cancelled"); err != nil || info.State != "stopped" || info.Name != "cancelled" {
		t.Fatalf("retry did not preserve registration: %+v, %v", info, err)
	}
}

func TestPublishedInstallWinsRacingCancellation(t *testing.T) {
	d, restore := newTestDriver(t)
	t.Setenv("APPLE_VZ_TEST_INSTALL_WAIT", "1")
	t.Setenv("APPLE_VZ_TEST_COMMIT_ON_CANCEL", "1")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- d.Create(ctx, driver.CreateRequest{Name: "commit", Options: map[string]any{"restore_path": restore}}, nil, nil)
	}()
	until(t, func() bool {
		info, err := d.Show(t.Context(), "commit")
		return err == nil && info.Phase == driver.PhaseInstaller
	})
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("published VM was reported as canceled: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("test installer did not exit")
	}
	if info, err := d.Show(t.Context(), "commit"); err != nil || info.State != "stopped" {
		t.Fatalf("missing published VM: %+v %v", info, err)
	}
}

func TestCancelledStartStopsOnlyItsRunner(t *testing.T) {
	d, restore := newTestDriver(t)
	if err := d.Create(t.Context(), driver.CreateRequest{Name: "slow", Options: map[string]any{"restore_path": restore}}, nil, nil); err != nil {
		t.Fatal(err)
	}
	t.Setenv("APPLE_VZ_TEST_RUN_WAIT", "1")
	defer func() { _ = d.Stop(context.Background(), "slow", true, nil, nil) }()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := d.Start(ctx, driver.StartRequest{Ref: driver.NewVMRef(ID, "slow")})
		done <- err
	}()
	until(t, func() bool {
		vm, err := d.find("slow")
		if err != nil {
			return false
		}
		status, err := vm.status()
		return err == nil && status.PID > 0 && status.State == "starting"
	})
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("start cancellation: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("cancelled startup did not exit")
	}
	if vm, err := d.Show(t.Context(), "slow"); err != nil || vm.State != "stopped" {
		t.Fatalf("cancelled start left running VM: %+v, %v", vm, err)
	}
	if text, err := d.ReadLogs(t.Context(), "slow", false); err != nil || !strings.Contains(text, "stopped expected owner") {
		t.Fatalf("runner did not verify owner: %q, %v", text, err)
	}
}

func TestWaitForStartRecoversFromTransientStatusErrors(t *testing.T) {
	vm := newStartStatusFixture(t)
	const pid = 123
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- waitForStart(ctx, vm, pid, make(chan error)) }()

		for _, data := range []string{
			`{"state":`,
			`{"state":"ready","pid":123}`,
			`{"state":"running","pid":456}`,
			`{"state":"starting","pid":123}`,
		} {
			writeStartStatus(t, vm, data)
			time.Sleep(100 * time.Millisecond)
			synctest.Wait()
			select {
			case err := <-done:
				t.Fatalf("startup ended after status %s: %v", data, err)
			default:
			}
		}
		writeStartStatus(t, vm, `{"state":"running","pid":123}`)
		if err := <-done; err != nil {
			t.Fatalf("startup did not recover: %v", err)
		}
	})
}

func TestWaitForStartReportsLastStatusError(t *testing.T) {
	for _, exitEarly := range []bool{false, true} {
		name := "deadline"
		if exitEarly {
			name = "runner exit"
		}
		t.Run(name, func(t *testing.T) {
			vm := newStartStatusFixture(t)
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), time.Second)
				defer cancel()
				exited, done := make(chan error, 1), make(chan error, 1)
				go func() { done <- waitForStart(ctx, vm, 123, exited) }()

				writeStartStatus(t, vm, `{"state":`)
				time.Sleep(100 * time.Millisecond)
				synctest.Wait()
				writeStartStatus(t, vm, `{"state":"ready","pid":123}`)
				time.Sleep(100 * time.Millisecond)
				synctest.Wait()
				writeStartStatus(t, vm, `{"state":"running","pid":456}`)
				time.Sleep(100 * time.Millisecond)
				synctest.Wait()

				want := context.DeadlineExceeded
				if exitEarly {
					want = errors.New("test runner exited")
					exited <- want
				}
				err := <-done
				if !errors.Is(err, want) || !strings.Contains(err.Error(), "invalid runner status") || strings.Contains(err.Error(), "read runner status") {
					t.Fatalf("want %v and only the most recent status error, got %v", want, err)
				}
			})
		})
	}
}

func newStartStatusFixture(t *testing.T) instance {
	t.Helper()
	vm := instance{dir: t.TempDir()}
	lock, err := acquireLock(vm.path(runnerLock), true)
	if err != nil || lock == nil {
		t.Fatalf("acquire test runner lock: %v", err)
	}
	t.Cleanup(func() {
		if err := lock.Close(); err != nil {
			t.Error(err)
		}
	})
	return vm
}

func writeStartStatus(t *testing.T, vm instance, status string) {
	t.Helper()
	if err := atomicfile.Write(vm.path(statusFile), []byte(status), 0o600); err != nil {
		t.Fatal(err)
	}
}

func newTestDriver(t *testing.T) (*Driver, string) {
	t.Helper()
	dir := t.TempDir()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("APPLE_VZ_TEST_BIN", exe)
	path := filepath.Join(dir, runnerName)
	wrapper := "#!/bin/sh\nexec \"$APPLE_VZ_TEST_BIN\" -test.run '^TestRunnerProcess$' -- \"$@\"\n"
	if err := os.WriteFile(path, []byte(wrapper), 0o700); err != nil {
		t.Fatal(err)
	}
	restore := filepath.Join(dir, "fixture.ipsw")
	if err := os.WriteFile(restore, []byte("not an Apple image"), 0o600); err != nil {
		t.Fatal(err)
	}
	return New(Options{DataRoot: func() string { return filepath.Join(dir, "data") }, RunnerPath: path}), restore
}

func until(t *testing.T, ready func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !ready() {
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for fake runner")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestRunnerProcess is invoked as a standalone process by the fake helper. No
// Virtualization.framework, guest assets, signing or graphical setup is used.
func TestRunnerProcess(t *testing.T) {
	idx := slices.Index(os.Args, "--")
	if idx < 0 {
		return
	}
	if err := runnerFixture(os.Args[idx+1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	os.Exit(0)
}

func runnerFixture(args []string) error {
	if slices.Equal(args, []string{"probe"}) {
		_, err := io.WriteString(os.Stdout, `{"runtime":"nivfold","protocol_version":1,"supported":true,"resources":{"minimum_cpu_count":2,"maximum_cpu_count":10,"minimum_memory_mib":4096,"maximum_memory_mib":24576}}`)
		return err
	}
	if len(args) < 3 || args[1] != "--vm-dir" || !filepath.IsAbs(args[2]) {
		return fmt.Errorf("invalid runner args %q", args)
	}
	vm := instance{dir: args[2], name: filepath.Base(args[2])}
	switch args[0] {
	case "install", "run":
		return runnerOwner(vm, args[0], args[3:])
	case "show":
		status, err := vm.status()
		if err != nil || status.State != "running" {
			return errors.Join(err, errors.New("VM not running"))
		}
		fmt.Println("viewer shown")
		return nil
	case "stop":
		return runnerStop(vm, args[3:])
	default:
		return fmt.Errorf("unknown command %q", args[0])
	}
}

func runnerOwner(vm instance, command string, args []string) error {
	lock, err := acquireLock(vm.path(runnerLock), true)
	if err != nil || lock == nil {
		return errors.Join(err, errors.New("runtime lock unavailable"))
	}
	defer lock.Close()
	defer os.Remove(vm.path(statusFile))
	if _, err := vm.config(); err != nil {
		return err
	}
	var cfg map[string]json.RawMessage
	data, err := os.ReadFile(vm.path(configFile))
	if err != nil {
		return err
	}
	if err := json.Unmarshal(data, &cfg); err != nil || cfg["cpu_count"] == nil || cfg["memory_mib"] == nil || cfg["disk_gib"] == nil {
		return errors.Join(err, errors.New("config is missing runner fields"))
	}
	status := runnerStatus{PID: os.Getpid(), State: "starting"}
	var cancelSignals chan os.Signal
	if command == "install" {
		cancelSignals = make(chan os.Signal, 1)
		signal.Notify(cancelSignals, syscall.SIGTERM)
		defer signal.Stop(cancelSignals)
		status.State = "installing"
	} else if os.Getenv("APPLE_VZ_TEST_RUN_WAIT") != "1" {
		status.State = "running"
		fmt.Println("READY")
	}
	if err := atomicfile.WriteJSON(vm.path(statusFile), status, 0o600); err != nil {
		return err
	}
	if command == "install" {
		return runnerInstall(vm, args, cancelSignals)
	}
	return waitMarker(vm.path("stop.request"), true)
}

func runnerInstall(vm instance, args []string, cancelSignals <-chan os.Signal) error {
	if len(args) != 2 || args[0] != "--ipsw" || !filepath.IsAbs(args[1]) || filepath.Ext(args[1]) != ".ipsw" {
		return fmt.Errorf("invalid install args %q", args)
	}
	if os.Getenv("APPLE_VZ_TEST_INSTALL_WAIT") == "1" {
		select {
		case <-cancelSignals:
			if os.Getenv("APPLE_VZ_TEST_COMMIT_ON_CANCEL") != "1" {
				// Match Nivfold's cooperative SIGTERM exit status.
				if err := os.Remove(vm.path(statusFile)); err != nil {
					return err
				}
				os.Exit(143)
			}
		case <-time.After(5 * time.Second):
			return errors.New("test installer timed out waiting for cancellation")
		}
	}
	if err := os.Mkdir(vm.path(machineDirectory), 0o700); err != nil {
		return err
	}
	for _, name := range []string{"hardware-model", "machine-id", "auxiliary-storage", "disk.img"} {
		if err := os.WriteFile(vm.path(machineDirectory, name), []byte("mock artifact"), 0o600); err != nil {
			return err
		}
	}
	fmt.Printf("installed from %s\n", filepath.Base(args[1]))
	return nil
}

func runnerStop(vm instance, args []string) error {
	status, err := vm.status()
	if err != nil || status.State == "stopped" {
		return err
	}
	if len(args) == 3 && args[0] == "--force" && args[1] == "--expect-pid" && args[2] == fmt.Sprint(status.PID) {
		fmt.Println("stopped expected owner")
	} else if !(len(args) == 0 || slices.Equal(args, []string{"--force"})) {
		return fmt.Errorf("invalid stop args %q for owner %d", args, status.PID)
	}
	if err := os.WriteFile(vm.path("stop.request"), []byte("stop"), 0o600); err != nil {
		return err
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		current, err := vm.status()
		if err != nil || current.State == "stopped" {
			return err
		}
		time.Sleep(10 * time.Millisecond)
	}
	return errors.New("VM did not release its runtime lock")
}

func waitMarker(path string, present bool) error {
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		_, err := os.Stat(path)
		if present && err == nil {
			return os.Remove(path)
		}
		if !present && errors.Is(err, os.ErrNotExist) {
			return nil
		}
		time.Sleep(10 * time.Millisecond)
	}
	return fmt.Errorf("timed out waiting for %s", path)
}
