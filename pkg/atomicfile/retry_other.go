//go:build !windows

package atomicfile

import "os"

func replaceFile(src, dst string) error {
	return os.Rename(src, dst)
}
