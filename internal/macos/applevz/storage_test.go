package applevz

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/Nwflower/reims-go/pkg/atomicfile"
	"github.com/Nwflower/reims-go/internal/driver"
)

func TestCreateValidationRejectsExternalAndUnsafeInputs(t *testing.T) {
	d := New(Options{})
	for _, tc := range []struct {
		name, field string
		req         driver.CreateRequest
	}{
		{"traversal", "name", driver.CreateRequest{Name: "../outside"}},
		{"custom directory", "dir", driver.CreateRequest{Name: "tahoe", Dir: t.TempDir()}},
		{"remote source", "restore_path", driver.CreateRequest{Name: "tahoe", Options: map[string]any{"restore_path": "https://example.invalid/image.ipsw"}}},
		{"file URI", "restore_path", driver.CreateRequest{Name: "tahoe", Options: map[string]any{"restore_path": "file:///tmp/image.ipsw"}}},
		{"small memory", "memory", driver.CreateRequest{Name: "tahoe", Options: map[string]any{"memory": "2G"}}},
		{"fractional CPU", "cpus", driver.CreateRequest{Name: "tahoe", Options: map[string]any{"cpus": 2.5}}},
		{"unknown option", "graphics", driver.CreateRequest{Name: "tahoe", Options: map[string]any{"graphics": "wgpu"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			issues := d.ValidateCreate(t.Context(), tc.req)
			if !slices.ContainsFunc(issues, func(issue driver.ValidationIssue) bool { return issue.Field == tc.field }) {
				t.Fatalf("got %v, expected field %q", issues, tc.field)
			}
		})
	}
}

func TestInventoryIgnoresUnknownAndDamagedInstances(t *testing.T) {
	data := t.TempDir()
	d := New(Options{DataRoot: func() string { return data }})
	root, err := d.root(true)
	if err != nil {
		t.Fatal(err)
	}
	vm, err := createInstance(root, defaultConfig("unfinished"))
	if err != nil {
		t.Fatal(err)
	}
	if err := atomicfile.WriteJSON(vm.path(statusFile), runnerStatus{State: "running", PID: os.Getpid()}, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "unknown"), 0o700); err != nil {
		t.Fatal(err)
	}
	linkErr := os.Symlink(vm.dir, filepath.Join(root, "link"))
	if err := os.WriteFile(vm.path(configFile), []byte("not JSON"), 0o600); err != nil {
		t.Fatal(err)
	}
	list, err := d.List(t.Context())
	if err != nil || len(list) != 1 || list[0].State != "broken" || list[0].Name != vm.name || list[0].PID != nil {
		t.Fatalf("inventory = %v, %v", list, err)
	}
	t.Run("linked directory", func(t *testing.T) {
		if linkErr != nil {
			t.Skipf("cannot create a symlink: %v", linkErr)
		}
		if err := d.Delete(t.Context(), "link", false, nil, nil); err == nil {
			t.Fatal("deleted through a linked directory")
		}
	})
	t.Run("held runner lock", func(t *testing.T) {
		lock, err := acquireLock(vm.path(runnerLock), true)
		if err != nil || lock == nil {
			t.Fatalf("acquire test runner lock: %v", err)
		}
		// This cleanup runs before the parent deletes the instance or its TempDir.
		t.Cleanup(func() {
			if err := lock.Close(); err != nil {
				t.Error(err)
			}
		})
		if err := d.Delete(t.Context(), vm.name, false, nil, nil); err == nil {
			t.Fatal("deleted an instance whose runner lock was held")
		}
	})
	if err := d.Delete(t.Context(), vm.name, false, nil, nil); err != nil {
		t.Fatalf("delete broken VM: %v", err)
	}
	if _, err := os.Stat(vm.dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("broken VM not cleaned up: %v", err)
	}
}

func TestInventoryIgnoresStatusWithoutRunnerLock(t *testing.T) {
	data := t.TempDir()
	d := New(Options{DataRoot: func() string { return data }})
	root, err := d.root(true)
	if err != nil {
		t.Fatal(err)
	}
	vm, err := createInstance(root, defaultConfig("interrupted"))
	if err != nil {
		t.Fatal(err)
	}
	if err := atomicfile.WriteJSON(vm.path(statusFile), runnerStatus{State: "running", PID: os.Getpid()}, 0o600); err != nil {
		t.Fatal(err)
	}
	if info, err := d.Show(t.Context(), vm.name); err != nil || info.State != "broken" {
		t.Fatalf("stale process record mattered: %+v, %v", info, err)
	}
}
