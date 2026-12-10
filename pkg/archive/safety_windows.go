//go:build windows

package archive

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

const winFileFlagOpenReparsePoint = 0x00200000

// winExtendedPath resolves path to an absolute path first (so short relative
// paths inside long working directories are handled too) and applies Windows
// extended-length prefixing (\\?\ or \\?\UNC\) when the resolved path reaches
// the MAX_PATH threshold, matching Go's os.fixLongPath.
func winExtendedPath(path string) (string, error) {
	if strings.HasPrefix(path, `\\?\`) || strings.HasPrefix(path, `\\.\`) {
		return path, nil
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	if len(abs) < 248 {
		return abs, nil
	}
	if strings.HasPrefix(abs, `\\`) {
		return `\\?\UNC\` + strings.TrimPrefix(abs, `\\`), nil
	}
	return `\\?\` + abs, nil
}

// openVerifiedRoot opens cleanDir as an *os.Root while simultaneously holding a
// FILE_FLAG_OPEN_REPARSE_POINT handle to cleanDir and comparing kernel
// (VolumeSerialNumber, FileIndexHigh, FileIndexLow) directly via
// GetFileInformationByHandle—avoiding Windows os.Lstat/os.SameFile lazy path
// re-opening and eliminating TOCTOU between reparse check and root open.
func openVerifiedRoot(cleanDir string) (*os.Root, error) {
	winPath, err := winExtendedPath(cleanDir)
	if err != nil {
		return nil, fmt.Errorf("resolve verification root path: %w", err)
	}
	utf16Path, err := syscall.UTF16PtrFromString(winPath)
	if err != nil {
		return nil, fmt.Errorf("encode verification root path: %w", err)
	}
	h, err := syscall.CreateFile(
		utf16Path,
		0,
		syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE,
		nil,
		syscall.OPEN_EXISTING,
		syscall.FILE_FLAG_BACKUP_SEMANTICS|winFileFlagOpenReparsePoint,
		0,
	)
	if err != nil {
		return nil, fmt.Errorf("open verification root without following reparse points: %w", err)
	}
	defer syscall.CloseHandle(h)

	var lstatInfo syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(h, &lstatInfo); err != nil {
		return nil, fmt.Errorf("inspect verification root handle: %w", err)
	}
	if lstatInfo.FileAttributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT != 0 ||
		lstatInfo.FileAttributes&syscall.FILE_ATTRIBUTE_DIRECTORY == 0 {
		return nil, fmt.Errorf("verification root %s is a symlink, reparse point, or non-directory", cleanDir)
	}

	root, err := os.OpenRoot(cleanDir)
	if err != nil {
		return nil, fmt.Errorf("open verification root: %w", err)
	}
	dotFile, err := root.Open(".")
	if err != nil {
		_ = root.Close()
		return nil, fmt.Errorf("open verification root handle: %w", err)
	}
	var openedInfo syscall.ByHandleFileInformation
	infoErr := syscall.GetFileInformationByHandle(syscall.Handle(dotFile.Fd()), &openedInfo)
	_ = dotFile.Close()
	if infoErr != nil {
		_ = root.Close()
		return nil, fmt.Errorf("inspect opened verification root handle: %w", infoErr)
	}
	if lstatInfo.VolumeSerialNumber != openedInfo.VolumeSerialNumber ||
		lstatInfo.FileIndexHigh != openedInfo.FileIndexHigh ||
		lstatInfo.FileIndexLow != openedInfo.FileIndexLow {
		_ = root.Close()
		return nil, fmt.Errorf("verification root %s changed while opening", cleanDir)
	}
	return root, nil
}
