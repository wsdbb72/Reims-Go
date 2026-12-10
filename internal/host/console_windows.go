package host

import (
	"context"
	"os/exec"

	"github.com/Nwflower/reims-go/internal/executil"
)

// HideConsole keeps a console program started by the GUI from opening a window.
func HideConsole(cmd *exec.Cmd) {
	executil.HideConsole(cmd)
}

// RunHidden runs a hidden background command and returns its combined output.
func RunHidden(ctx context.Context, env []string, name string, args ...string) ([]byte, error) {
	return executil.RunHidden(ctx, env, name, args...)
}
