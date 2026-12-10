//go:build !windows

package stambhadriver

import (
	"errors"
	"os/exec"
)

type stambhaProcess struct{ PID int }

func stambhaStartProcess(*exec.Cmd, string) (int, error) {
	return 0, errors.New("Stambha requires Windows x86-64")
}
func stambhaLiveProcess(string) (stambhaProcess, error) { return stambhaProcess{}, nil }
func (stambhaProcess) kill() error                      { return nil }
