//go:build windows

package atomicfile

import (
	"errors"
	"os"
	"time"

	"golang.org/x/sys/windows"
)

// replaceFile retries transient Windows sharing/access/lock conflicts while
// letting persistent errors surface cleanly.
func replaceFile(src, dst string) error {
	err := os.Rename(src, dst)
	for delay := 5 * time.Millisecond; delay <= 80*time.Millisecond; delay *= 2 {
		if !errors.Is(err, windows.ERROR_ACCESS_DENIED) &&
			!errors.Is(err, windows.ERROR_SHARING_VIOLATION) &&
			!errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
			break
		}
		time.Sleep(delay)
		err = os.Rename(src, dst)
	}
	return err
}
