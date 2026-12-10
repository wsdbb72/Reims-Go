package applevz

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/Nwflower/reims-go/pkg/atomicfile"
	"github.com/Nwflower/reims-go/internal/driver"
)

func (d *Driver) Create(ctx context.Context, req driver.CreateRequest, stdout, stderr io.Writer) error {
	cfg, restore, issues := d.createConfig(ctx, req)
	if len(issues) > 0 {
		return errors.New(issues[0].Message)
	}
	bounds, err := d.probe(ctx)
	if err != nil {
		return err
	}
	if err := bounds.validate(cfg); err != nil {
		return err
	}
	root, err := d.root(true)
	if err != nil {
		return err
	}
	op, err := lockOperations(root, cfg.Name)
	if err != nil {
		return err
	}
	defer op.Close()
	vm, err := createInstance(root, cfg)
	if err != nil {
		return err
	}
	if err := d.invoke(ctx, vm, stdout, stderr, "install", "--ipsw", restore); err != nil {
		return fmt.Errorf("install macOS into %q (see the VM logs): %w", vm.name, err)
	}
	return vm.installed()
}

func createInstance(root string, cfg vmConfig) (instance, error) {
	if existing, err := namedInstance(root, cfg.Name); err == nil {
		return retryUnpublished(existing, cfg)
	} else if !errors.Is(err, os.ErrNotExist) {
		return instance{}, err
	}
	vm := instance{dir: filepath.Join(root, cfg.Name), name: cfg.Name}
	if err := os.Mkdir(vm.dir, 0o700); err != nil {
		return instance{}, err
	}
	if err := atomicfile.WriteJSON(vm.path(configFile), cfg, 0o600); err != nil {
		return instance{}, errors.Join(err, os.Remove(vm.dir))
	}
	if err := atomicfile.Write(vm.path(driver.OwnerMarkerFile), []byte(ID+"\n"), 0o600); err != nil {
		return instance{}, errors.Join(err, os.Remove(vm.path(configFile)), os.Remove(vm.dir))
	}
	return vm, nil
}

func retryUnpublished(vm instance, cfg vmConfig) (instance, error) {
	if err := requireDirectory(vm.dir); err != nil || !vm.owned() {
		return instance{}, fmt.Errorf("an unmanaged directory already exists for %q", cfg.Name)
	}
	lock, err := acquireLock(vm.path(runnerLock), true)
	if err != nil {
		return instance{}, err
	}
	if lock == nil {
		return instance{}, fmt.Errorf("VM %q is already in use", cfg.Name)
	}
	defer lock.Close()
	for _, name := range []string{machineDirectory, ".applevz-installing"} {
		if _, err := os.Lstat(vm.path(name)); err == nil {
			if name == machineDirectory {
				return instance{}, fmt.Errorf("VM %q already has a published machine", cfg.Name)
			}
			return instance{}, fmt.Errorf("VM %q has interrupted staging data; delete the incomplete VM before retrying", cfg.Name)
		} else if !errors.Is(err, os.ErrNotExist) {
			return instance{}, err
		}
	}
	if _, err := vm.config(); err != nil {
		return instance{}, err
	}
	cfg.Name = vm.name
	return vm, atomicfile.WriteJSON(vm.path(configFile), cfg, 0o600)
}

func (d *Driver) ValidateSet(ctx context.Context, req driver.SetRequest) []driver.ValidationIssue {
	if err := ctx.Err(); err != nil {
		return []driver.ValidationIssue{issue("", err)}
	}
	vm, err := d.find(req.Name)
	if err == nil {
		var cfg vmConfig
		cfg, err = vm.config()
		if err == nil {
			return cfg.apply(req.Changes, false)
		}
	}
	return []driver.ValidationIssue{issue("name", err)}
}

func (d *Driver) Set(ctx context.Context, req driver.SetRequest, _, _ io.Writer) error {
	vm, release, err := d.lockStopped(ctx, req.Name)
	if err != nil {
		return err
	}
	defer release()
	if err := vm.installed(); err != nil {
		return err
	}
	cfg, err := vm.config()
	if err != nil {
		return err
	}
	if issues := cfg.apply(req.Changes, false); len(issues) > 0 {
		return errors.New(issues[0].Message)
	}
	bounds, err := d.probe(ctx)
	if err != nil {
		return err
	}
	bounds, err = vm.applyGuestMinimum(bounds)
	if err != nil {
		return err
	}
	if err := bounds.validate(cfg); err != nil {
		return err
	}
	return atomicfile.WriteJSON(vm.path(configFile), cfg, 0o600)
}

func (d *Driver) Delete(ctx context.Context, name string, keepFiles bool, _, _ io.Writer) error {
	vm, release, err := d.lockStopped(ctx, name)
	if err != nil {
		return err
	}
	defer release()
	if keepFiles {
		return os.Remove(vm.path(driver.OwnerMarkerFile))
	}
	// lockStopped re-resolved the owned, non-symlink child of the driver root.
	return os.RemoveAll(vm.dir)
}

func (d *Driver) lockStopped(ctx context.Context, name string) (instance, func(), error) {
	if err := ctx.Err(); err != nil {
		return instance{}, nil, err
	}
	root, err := d.root(false)
	if err != nil {
		return instance{}, nil, err
	}
	op, err := lockOperations(root, name)
	if err != nil {
		return instance{}, nil, err
	}
	vm, err := ownedInstance(root, name)
	if err == nil {
		var runtime *os.File
		runtime, err = acquireLock(vm.path(runnerLock), true)
		if runtime != nil {
			return vm, func() { runtime.Close(); op.Close() }, nil
		}
		if err == nil {
			err = fmt.Errorf("shut down VM %q before changing or deleting it", name)
		}
	}
	return instance{}, nil, errors.Join(err, op.Close())
}
