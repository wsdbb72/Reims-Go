//go:build !windows

package archive

import (
	"fmt"
	"os"
)

// openVerifiedRoot opens cleanDir as an *os.Root and verifies kernel (dev, ino)
// identity against os.Lstat(cleanDir) (which never re-opens by path on POSIX).
func openVerifiedRoot(cleanDir string) (*os.Root, error) {
	rootInfo, err := os.Lstat(cleanDir)
	if err != nil {
		return nil, fmt.Errorf("stat verification root: %w", err)
	}
	if rootInfo.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 || !rootInfo.IsDir() {
		return nil, fmt.Errorf("verification root %s is a symlink, reparse point, or non-directory", cleanDir)
	}
	root, err := os.OpenRoot(cleanDir)
	if err != nil {
		return nil, fmt.Errorf("open verification root: %w", err)
	}
	openedInfo, err := root.Stat(".")
	if err != nil {
		_ = root.Close()
		return nil, fmt.Errorf("stat opened verification root: %w", err)
	}
	if !os.SameFile(rootInfo, openedInfo) {
		_ = root.Close()
		return nil, fmt.Errorf("verification root %s changed while opening", cleanDir)
	}
	return root, nil
}
