package archive

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

const (
	zipEOCDSig        = 0x06054b50
	zip64LocatorSig   = 0x07064b50
	zip64EOCDSig      = 0x06064b50
	zipEOCDMinLen     = 22
	zip64LocatorLen   = 20
	zip64EOCDMinLen   = 56
	zipMaxCommentLen  = 65535
	zipMinCDBudget    = 4 << 20
	zipMaxCDBudget    = 64 << 20
	zipBytesPerEntry  = 2048
)

// checkZipCentralDirBudget inspects the ZIP End-of-Central-Directory (and
// optional ZIP64 EOCD) before archive/zip.NewReader parses the Central
// Directory, rejecting archives whose declared entry count or Central Directory
// byte size exceeds budget before memory is allocated for []*zip.File.
func checkZipCentralDirBudget(r io.ReaderAt, size int64, maxEntries int) error {
	if size < zipEOCDMinLen {
		return errors.New("zip archive is truncated")
	}
	searchLen := int64(zipEOCDMinLen + zipMaxCommentLen)
	if searchLen > size {
		searchLen = size
	}
	tailOff := size - searchLen
	tail := make([]byte, searchLen)
	if _, err := r.ReadAt(tail, tailOff); err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("read zip end of central directory: %w", err)
	}

	eocdIdx := -1
	for i := len(tail) - zipEOCDMinLen; i >= 0; i-- {
		if binary.LittleEndian.Uint32(tail[i:i+4]) != zipEOCDSig {
			continue
		}
		commentLen := int(binary.LittleEndian.Uint16(tail[i+20 : i+22]))
		if i+zipEOCDMinLen+commentLen == len(tail) {
			eocdIdx = i
			break
		}
	}
	if eocdIdx < 0 {
		// Let zip.NewReader return its standard invalid-zip error on malformed files.
		return nil
	}

	eocd := tail[eocdIdx:]
	totalEntries := uint64(binary.LittleEndian.Uint16(eocd[10:12]))
	cdSize := uint64(binary.LittleEndian.Uint32(eocd[12:16]))
	eocdPos := tailOff + int64(eocdIdx)

	// Check for ZIP64 EOCD Locator immediately preceding the EOCD record.
	if eocdPos >= zip64LocatorLen {
		var loc [zip64LocatorLen]byte
		if _, err := r.ReadAt(loc[:], eocdPos-zip64LocatorLen); err == nil &&
			binary.LittleEndian.Uint32(loc[0:4]) == zip64LocatorSig {
			zip64Off := binary.LittleEndian.Uint64(loc[8:16])
			if uint64(size) >= zip64EOCDMinLen && zip64Off <= uint64(size)-zip64EOCDMinLen {
				var z64 [zip64EOCDMinLen]byte
				if _, err := r.ReadAt(z64[:], int64(zip64Off)); err == nil &&
					binary.LittleEndian.Uint32(z64[0:4]) == zip64EOCDSig {
					totalEntries = binary.LittleEndian.Uint64(z64[32:40])
					cdSize = binary.LittleEndian.Uint64(z64[40:48])
				}
			}
		}
	}

	if totalEntries > uint64(maxEntries) {
		return fmt.Errorf("zip archive exceeds maximum entry count (%d)", maxEntries)
	}
	maxCDBytes := uint64(maxEntries) * zipBytesPerEntry
	if maxCDBytes < zipMinCDBudget {
		maxCDBytes = zipMinCDBudget
	}
	if maxCDBytes > zipMaxCDBudget {
		maxCDBytes = zipMaxCDBudget
	}
	if cdSize > maxCDBytes {
		return fmt.Errorf("zip central directory exceeds safe size budget (%d > %d bytes)", cdSize, maxCDBytes)
	}
	return nil
}
