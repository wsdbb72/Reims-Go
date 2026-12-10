package archive

import (
	"archive/tar"
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"
)

const (
	tarBlockSize       = 512
	maxPAXInspectBytes = 1 << 20 // matches Go stdlib archive/tar.maxSpecialFileSize (1 MiB)
)

type tarHeaderState int

const (
	tarStateReadHeader tarHeaderState = iota
	tarStateReadPAXPayload
	tarStateSkipBytes
	tarStateReadGNUSparseExt
)

// tarPhysicalHeaderCounter continuously parses the physical 512-byte tar block
// framing of the underlying stream—counting every physical header including PAX
// (x/g) and GNU long name/link (L/K) metadata headers—without expanding logical
// sparse holes or requiring callers to drain skipped entries.
type tarPhysicalHeaderCounter struct {
	r          io.Reader
	maxEntries int
	count      int
	exceeded   bool

	state          tarHeaderState
	hdrBuf         [tarBlockSize]byte
	hdrFill        int
	skipRem        int64
	paxSize        int64
	paxBuf         []byte
	paxPadRem      int64
	pendingPAXSize int64
	hasPAXSize     bool
	pendingPhys    int64
}

func newTarPhysicalHeaderCounter(r io.Reader, maxEntries int) *tarPhysicalHeaderCounter {
	return &tarPhysicalHeaderCounter{
		r:          r,
		maxEntries: maxEntries,
		state:      tarStateReadHeader,
	}
}

func (c *tarPhysicalHeaderCounter) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	if n > 0 {
		if ferr := c.inspect(p[:n]); ferr != nil {
			return 0, ferr
		}
	}
	return n, err
}

func (c *tarPhysicalHeaderCounter) inspect(data []byte) error {
	for len(data) > 0 {
		switch c.state {
		case tarStateSkipBytes:
			if c.skipRem < 0 {
				return errors.New("invalid tar physical frame length")
			}
			take := int64(len(data))
			if take > c.skipRem {
				take = c.skipRem
			}
			c.skipRem -= take
			data = data[take:]
			if c.skipRem == 0 {
				c.state = tarStateReadHeader
				c.hdrFill = 0
			}
		case tarStateReadPAXPayload:
			remData := c.paxSize - int64(len(c.paxBuf))
			if remData > 0 {
				take := int64(len(data))
				if take > remData {
					take = remData
				}
				c.paxBuf = append(c.paxBuf, data[:take]...)
				data = data[take:]
				if int64(len(c.paxBuf)) < c.paxSize {
					continue
				}
			}
			if sz, ok := extractPAXSizeOverride(c.paxBuf); ok {
				c.pendingPAXSize = sz
				c.hasPAXSize = true
			}
			c.paxBuf = nil
			if c.paxPadRem > 0 {
				c.skipRem = c.paxPadRem
				c.state = tarStateSkipBytes
			} else {
				c.state = tarStateReadHeader
				c.hdrFill = 0
			}
		case tarStateReadGNUSparseExt:
			need := tarBlockSize - c.hdrFill
			take := len(data)
			if take > need {
				take = need
			}
			copy(c.hdrBuf[c.hdrFill:], data[:take])
			c.hdrFill += take
			data = data[take:]
			if c.hdrFill < tarBlockSize {
				continue
			}
			c.hdrFill = 0
			// Byte 504 is the GNU sparse isextended flag.
			if c.hdrBuf[504] != 0 {
				continue
			}
			if c.pendingPhys > 0 {
				padded, err := roundUpTarBlock(c.pendingPhys)
				if err != nil {
					return err
				}
				c.skipRem = padded
				c.state = tarStateSkipBytes
			} else {
				c.state = tarStateReadHeader
			}
		case tarStateReadHeader:
			need := tarBlockSize - c.hdrFill
			take := len(data)
			if take > need {
				take = need
			}
			copy(c.hdrBuf[c.hdrFill:], data[:take])
			c.hdrFill += take
			data = data[take:]
			if c.hdrFill < tarBlockSize {
				continue
			}
			c.hdrFill = 0
			if isAllZeroBlock(c.hdrBuf[:]) {
				continue
			}
			c.count++
			if c.count > c.maxEntries {
				c.exceeded = true
				return fmt.Errorf("tar archive exceeds maximum entry count (%d)", c.maxEntries)
			}
			if err := c.advanceAfterHeader(); err != nil {
				return err
			}
		}
	}
	return nil
}

func (c *tarPhysicalHeaderCounter) advanceAfterHeader() error {
	tf := c.hdrBuf[156]
	rawSize, err := parseTarHeaderSize(c.hdrBuf[124:136])
	if err != nil {
		return err
	}
	switch tf {
	case tar.TypeXHeader:
		// Match archive/tar: each local PAX header replaces any previous pending local PAX map.
		c.hasPAXSize = false
		c.pendingPAXSize = 0
		if rawSize > maxPAXInspectBytes {
			return fmt.Errorf("tar PAX header size %d exceeds %d byte limit", rawSize, maxPAXInspectBytes)
		}
		if rawSize == 0 {
			c.state = tarStateReadHeader
			return nil
		}
		padded, err := roundUpTarBlock(rawSize)
		if err != nil {
			return err
		}
		c.paxSize = rawSize
		c.paxPadRem = padded - rawSize
		c.paxBuf = c.paxBuf[:0]
		c.state = tarStateReadPAXPayload
		return nil
	case tar.TypeXGlobalHeader:
		// Match archive/tar: TypeXGlobalHeader terminates Next() and discards any
		// prior unconsumed local PAX size override.
		c.hasPAXSize = false
		c.pendingPAXSize = 0
		if rawSize > maxPAXInspectBytes {
			return fmt.Errorf("tar metadata header size %d exceeds %d byte limit", rawSize, maxPAXInspectBytes)
		}
		if rawSize > 0 {
			padded, err := roundUpTarBlock(rawSize)
			if err != nil {
				return err
			}
			c.skipRem = padded
			c.state = tarStateSkipBytes
		} else {
			c.state = tarStateReadHeader
		}
		return nil
	case tar.TypeGNULongName, tar.TypeGNULongLink:
		if rawSize > maxPAXInspectBytes {
			return fmt.Errorf("tar metadata header size %d exceeds %d byte limit", rawSize, maxPAXInspectBytes)
		}
		if rawSize > 0 {
			padded, err := roundUpTarBlock(rawSize)
			if err != nil {
				return err
			}
			c.skipRem = padded
			c.state = tarStateSkipBytes
		} else {
			c.state = tarStateReadHeader
		}
		return nil
	case tar.TypeDir, tar.TypeSymlink, tar.TypeLink, tar.TypeChar, tar.TypeBlock, tar.TypeFifo:
		c.hasPAXSize = false
		c.pendingPAXSize = 0
		c.state = tarStateReadHeader
		return nil
	case tar.TypeGNUSparse:
		phys := rawSize
		if c.hasPAXSize {
			phys = c.pendingPAXSize
		}
		c.hasPAXSize = false
		c.pendingPAXSize = 0
		if c.hdrBuf[482] != 0 {
			c.pendingPhys = phys
			c.state = tarStateReadGNUSparseExt
			return nil
		}
		if phys > 0 {
			padded, err := roundUpTarBlock(phys)
			if err != nil {
				return err
			}
			c.skipRem = padded
			c.state = tarStateSkipBytes
		} else {
			c.state = tarStateReadHeader
		}
		return nil
	default:
		phys := rawSize
		if c.hasPAXSize {
			phys = c.pendingPAXSize
		}
		c.hasPAXSize = false
		c.pendingPAXSize = 0
		if phys > 0 {
			padded, err := roundUpTarBlock(phys)
			if err != nil {
				return err
			}
			c.skipRem = padded
			c.state = tarStateSkipBytes
		} else {
			c.state = tarStateReadHeader
		}
		return nil
	}
}

func roundUpTarBlock(n int64) (int64, error) {
	if n < 0 {
		return 0, errors.New("negative tar entry size")
	}
	if n == 0 {
		return 0, nil
	}
	if n > math.MaxInt64-(tarBlockSize-1) {
		return 0, errors.New("tar entry physical size overflow")
	}
	rem := n % tarBlockSize
	if rem == 0 {
		return n, nil
	}
	return n + (tarBlockSize - rem), nil
}

func isAllZeroBlock(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}

// parseTarHeaderSize matches archive/tar's numeric parsing (combined space/NUL
// trim, truncation at first embedded NUL, and GNU base-256 encoding).
func parseTarHeaderSize(field []byte) (int64, error) {
	if len(field) == 0 {
		return 0, nil
	}
	if field[0]&0x80 != 0 {
		if field[0] == 0xff {
			return 0, errors.New("negative tar base-256 size")
		}
		var val uint64
		for i := 1; i < len(field); i++ {
			if val > (1<<55)-1 {
				return 0, errors.New("tar base-256 size overflow")
			}
			val = (val << 8) | uint64(field[i])
		}
		return int64(val), nil
	}
	b := bytes.Trim(field, " \x00")
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	b = bytes.TrimRight(b, " ")
	if len(b) == 0 {
		return 0, nil
	}
	v, err := strconv.ParseInt(string(b), 8, 64)
	if err != nil || v < 0 {
		return 0, fmt.Errorf("invalid tar header size %q", string(b))
	}
	return v, nil
}

// extractPAXSizeOverride scans a PAX extended header body ("<len> <k>=<v>\n")
// for a "size=" override record.
func extractPAXSizeOverride(raw []byte) (int64, bool) {
	s := string(raw)
	var (
		found bool
		val   int64
	)
	for len(s) > 0 {
		sp := strings.IndexByte(s, ' ')
		if sp <= 0 {
			break
		}
		recLen, err := strconv.Atoi(s[:sp])
		if err != nil || recLen <= sp+1 || recLen > len(s) {
			break
		}
		rec := s[sp+1 : recLen]
		s = s[recLen:]
		rec = strings.TrimSuffix(rec, "\n")
		if strings.HasPrefix(rec, "size=") {
			rawVal := rec[5:]
			if rawVal == "" {
				// Per PAX spec and archive/tar, an empty value deletes/clears the key.
				val = 0
				found = false
			} else if n, err := strconv.ParseInt(rawVal, 10, 64); err == nil && n >= 0 {
				val = n
				found = true
			}
		}
	}
	return val, found
}
