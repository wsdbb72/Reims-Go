// Package atomicfile delegates to pkg/atomicfile (D5) so internal callers
// share the single platform-hardened atomic replacement implementation.
package atomicfile

import (
	"os"

	pkgatomic "github.com/Nwflower/reims-go/pkg/atomicfile"
)

// Write atomically replaces path with data.
func Write(path string, data []byte, perm os.FileMode) error {
	return pkgatomic.Write(path, data, perm)
}

// WriteJSON atomically replaces path with v as indented JSON.
func WriteJSON(path string, v any, perm os.FileMode) error {
	return pkgatomic.WriteJSON(path, v, perm)
}
