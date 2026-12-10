// Package executil centralizes background subprocess creation and hidden
// console configuration so Windows GUI callers do not duplicate SysProcAttr.
package executil

import (
	"context"
	"os/exec"
)

// CommandHidden creates an *exec.Cmd configured with HideConsole so background
// helper processes do not flash a console window on Windows.
func CommandHidden(ctx context.Context, name string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, name, args...)
	HideConsole(cmd)
	return cmd
}

// RunHidden runs a hidden background command with optional env overrides and
// returns its combined output.
func RunHidden(ctx context.Context, env []string, name string, args ...string) ([]byte, error) {
	cmd := CommandHidden(ctx, name, args...)
	if len(env) > 0 {
		cmd.Env = env
	}
	return cmd.CombinedOutput()
}
