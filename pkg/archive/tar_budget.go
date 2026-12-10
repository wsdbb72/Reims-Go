package archive

import (
	"archive/tar"
	"bytes"
	"fmt"
	"io"
	"strconv"
	"strings"
)

const tarBlockSize = 512

type tarHeaderState int

const (
	tarStatePayload tarHeaderState = iota
	tarStateSkipPad
	tarStateReadHeader
	tarStateSkipMetaPayload
)

// tarPhysicalHeaderCounter wraps a tar stream reader to count every physical
// 512-byte tar header block—including PAX extended headers (x/g) and GNU long
// name/link headers (L/K) that archive/tar.Reader consumes internally inside
// Next()—enforcing MaxEntries before unbounded metadata headers can be parsed.
type tarPhysicalHeaderCounter struct {
	r          io.Reader
	maxEntries int
	count      int
	exceeded   bool

	state     tarHeaderState
	totalRead int64
	skipRem   int64
	hdrBuf    [tarBlockSize]byte
	hdrFill   int
}

func newTarPhysicalHeaderCounter(r io.Reader, maxEntries int) *tarPhysicalHeaderCounter {
	return &tarPhysicalHeaderCounter{
		r:          r,
		maxEntries: maxEntries,
		state:      tarStateReadHeader,
	}
}

// armNextHeader prepares the counter before the next tar.Reader.Next() call,
// skipping any 512-byte alignment padding remaining from the previous entry.
func (c *tarPhysicalHeaderCounter) armNextHeader() {
	rem := c.totalRead % tarBlockSize
	if rem != 0 {
		c.skipRem = tarBlockSize - rem
		c.state = tarStateSkipPad
	} else {
		c.skipRem = 0
		c.state = tarStateReadHeader
	}
	c.hdrFill = 0
}

func (c *tarPhysicalHeaderCounter) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	if n > 0 {
		c.totalRead += int64(n)
		if ferr := c.inspect(p[:n]); ferr != nil {
			return 0, ferr
		}
	}
	return n, err
}

func (c *tarPhysicalHeaderCounter) inspect(data []byte) error {
	for len(data) > 0 {
		switch c.state {
		case tarStatePayload:
			return nil
		case tarStateSkipPad, tarStateSkipMetaPayload:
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
				// Tar EOF zero block; stay in header state for the second zero block.
				continue
			}
			c.count++
			if c.count > c.maxEntries {
				c.exceeded = true
				return fmt.Errorf("tar archive exceeds maximum entry count (%d)", c.maxEntries)
			}
			tf := c.hdrBuf[156]
			switch tf {
			case tar.TypeXHeader, tar.TypeXGlobalHeader, tar.TypeGNULongName, tar.TypeGNULongLink:
				metaSize := parseTarHeaderSize(c.hdrBuf[124:136])
				if metaSize > 0 {
					c.skipRem = ((metaSize + tarBlockSize - 1) / tarBlockSize) * tarBlockSize
					c.state = tarStateSkipMetaPayload
				} else {
					c.state = tarStateReadHeader
				}
			default:
				c.state = tarStatePayload
				return nil
			}
		}
	}
	return nil
}

func isAllZeroBlock(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}

func parseTarHeaderSize(field []byte) int64 {
	if len(field) == 0 {
		return 0
	}
	// GNU base-256 binary encoding (high bit set on first byte).
	if field[0]&0x80 != 0 {
		var val uint64
		for i := 1; i < len(field); i++ {
			val = (val << 8) | uint64(field[i])
		}
		if val > 1<<62 {
			return 0
		}
		return int64(val)
	}
	s := strings.TrimSpace(string(bytes.Trim(field, "\x00")))
	if s == "" {
		return 0
	}
	v, err := strconv.ParseInt(s, 8, 64)
	if err != nil || v < 0 {
		return 0
	}
	return v
}
