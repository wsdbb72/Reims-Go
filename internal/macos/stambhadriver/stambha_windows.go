//go:build windows

package stambhadriver

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"

	"github.com/Nwflower/reims-go/internal/driver"
	"golang.org/x/sys/windows"
)

type stambhaProcess struct {
	PID     int              `json:"pid"`
	Created windows.Filetime `json:"created"`
}

const stambhaProcessRecord = "stambha-process.json"

func stambhaStartProcess(cmd *exec.Cmd, dir string) (int, error) {
	// Use CREATE_NO_WINDOW without HideWindow (STARTF_USESHOWWINDOW/SW_HIDE) so
	// QEMU opens no console window while reims-vgpu's first ShowWindow(SW_SHOW)
	// on its native Vulkan display window is not swallowed by Win32.
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: windows.CREATE_NO_WINDOW | windows.CREATE_NEW_PROCESS_GROUP | windows.CREATE_BREAKAWAY_FROM_JOB,
	}
	active := cmd
	if err := active.Start(); err != nil {
		if !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			return 0, err
		}
		// Parent Job Objects without JOB_OBJECT_LIMIT_BREAKAWAY_OK reject
		// CREATE_BREAKAWAY_FROM_JOB with ERROR_ACCESS_DENIED; retry in-job.
		retry := exec.Command(cmd.Path, cmd.Args[1:]...)
		retry.Dir, retry.Env = cmd.Dir, cmd.Env
		retry.Stdin, retry.Stdout, retry.Stderr = cmd.Stdin, cmd.Stdout, cmd.Stderr
		retry.SysProcAttr = &syscall.SysProcAttr{
			CreationFlags: windows.CREATE_NO_WINDOW | windows.CREATE_NEW_PROCESS_GROUP,
		}
		if err2 := retry.Start(); err2 != nil {
			return 0, err2
		}
		active = retry
	}
	pid := active.Process.Pid
	handle, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	var created windows.Filetime
	if err == nil {
		var exit, kernel, user windows.Filetime
		err = windows.GetProcessTimes(handle, &created, &exit, &kernel, &user)
		windows.CloseHandle(handle)
	}
	if err == nil {
		err = driver.WriteVMRecord(dir, stambhaProcessRecord, stambhaProcess{PID: pid, Created: created})
	}
	if err != nil {
		_ = active.Process.Kill()
		_ = active.Wait()
		return 0, err
	}
	go func() { _ = active.Wait() }()
	return pid, nil
}

func stambhaLiveProcess(dir string) (stambhaProcess, error) {
	raw, err := os.ReadFile(filepath.Join(dir, stambhaProcessRecord))
	if errors.Is(err, os.ErrNotExist) {
		return stambhaProcess{}, nil
	}
	if err != nil {
		return stambhaProcess{}, err
	}
	var proc stambhaProcess
	if err := json.Unmarshal(raw, &proc); err != nil {
		return stambhaProcess{}, err
	}
	handle, err := proc.open(0)
	if handle == 0 || err != nil {
		return stambhaProcess{}, err
	}
	defer windows.CloseHandle(handle)
	return proc, nil
}

func (proc stambhaProcess) open(extra uint32) (windows.Handle, error) {
	if proc.PID <= 0 || proc.Created == (windows.Filetime{}) {
		return 0, nil
	}
	handle, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE|extra, false, uint32(proc.PID))
	if errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	state, err := windows.WaitForSingleObject(handle, 0)
	if err != nil || state == windows.WAIT_OBJECT_0 {
		windows.CloseHandle(handle)
		return 0, err
	}
	var created, exit, kernel, user windows.Filetime
	err = windows.GetProcessTimes(handle, &created, &exit, &kernel, &user)
	if err != nil || created != proc.Created {
		windows.CloseHandle(handle)
		return 0, err
	}
	return handle, nil
}

func (proc stambhaProcess) kill() error {
	handle, err := proc.open(windows.PROCESS_TERMINATE)
	if handle == 0 || err != nil {
		return err
	}
	defer windows.CloseHandle(handle)
	return windows.TerminateProcess(handle, 1)
}
