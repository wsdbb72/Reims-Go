// Package atomicfile replaces small files so that a reader, a concurrent
// writer, or a crash never leaves a partially written file behind (D5).
//
// Platform replacement guarantees:
//   - Data is written to a unique temporary file in the target directory,
//     applied permissions, synced to disk, and closed before replacement.
//   - On Windows, transient sharing/access/lock violations during replacement
//     are retried with bounded exponential backoff; persistent errors surface.
//   - On any failure, the previous target file remains untouched and the
//     temporary file is removed on a best-effort basis (any cleanup error
//     other than os.ErrNotExist is joined onto the returned error).
package atomicfile

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
)

// Write atomically replaces path with data. The parent directory must already
// exist. On failure, any existing target file stays intact and Write attempts
// to remove the temporary file before returning the error.
func Write(path string, data []byte, perm os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	_, err = f.Write(data)
	if err == nil {
		err = f.Chmod(perm)
	}
	if err == nil {
		err = f.Sync()
	}
	err = errors.Join(err, f.Close())
	if err == nil {
		err = replaceFile(tmp, path)
	}
	if err != nil {
		if rmErr := os.Remove(tmp); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
			return errors.Join(err, rmErr)
		}
		return err
	}
	return nil
}

// WriteJSON atomically replaces path with v encoded as indented JSON ending in
// a newline.
func WriteJSON(path string, v any, perm os.FileMode) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return Write(path, append(data, '\n'), perm)
}
