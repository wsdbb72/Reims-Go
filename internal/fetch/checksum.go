package fetch

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

// IsSHA256Hex reports whether s is a 64-character hexadecimal SHA-256 string.
func IsSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

// ParseSHA256Digest parses a "sha256:<64-hex>" digest (as returned by GitHub's
// release assets[].digest field) into lowercase 64-hex, or "" if invalid.
func ParseSHA256Digest(raw string) string {
	s := strings.TrimSpace(raw)
	const prefix = "sha256:"
	if len(s) != len(prefix)+64 || !strings.EqualFold(s[:len(prefix)], prefix) {
		return ""
	}
	hexPart := s[len(prefix):]
	if !IsSHA256Hex(hexPart) {
		return ""
	}
	return strings.ToLower(hexPart)
}

// FileSHA256Ctx returns the lowercase hex SHA-256 of the file at path while
// honoring ctx cancellation between chunks.
func FileSHA256Ctx(ctx context.Context, path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	buf := make([]byte, 1<<20)
	for {
		if ctx != nil {
			if err := ctx.Err(); err != nil {
				return "", err
			}
		}
		n, rerr := f.Read(buf)
		if n > 0 {
			_, _ = h.Write(buf[:n])
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return "", rerr
		}
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// FileSHA256 returns the lowercase hex SHA-256 of the file at path.
func FileSHA256(path string) (string, error) {
	return FileSHA256Ctx(context.Background(), path)
}

// ParseChecksumDoc extracts a SHA-256 hex digest from a sha256sum-style
// document ("<hex>  <name>" or "<hex> *<name>"). When name is empty, it also
// accepts a document containing a single bare 64-hex digest line.
func ParseChecksumDoc(r io.Reader, name string) (string, error) {
	sc := bufio.NewScanner(io.LimitReader(r, 1<<20))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) == 0 || !IsSHA256Hex(fields[0]) {
			continue
		}
		switch {
		case len(fields) == 1 && name == "":
			return strings.ToLower(fields[0]), nil
		case len(fields) >= 2 && name != "" && strings.TrimPrefix(fields[1], "*") == name:
			return strings.ToLower(fields[0]), nil
		}
	}
	if err := sc.Err(); err != nil {
		return "", err
	}
	if name == "" {
		return "", errors.New("the checksum document holds no SHA-256")
	}
	return "", fmt.Errorf("the checksum document has no entry for %s", name)
}
