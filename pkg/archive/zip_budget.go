package archive

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

const (
	zipEOCDSig       = 0x06054b50
	zipCDHeaderSig   = 0x02014b50
	zip64LocatorSig  = 0x07064b50
	zip64EOCDSig     = 0x06064b50
	zipEOCDMinLen    = 22
	zipCDHeaderLen   = 46
	zip64LocatorLen  = 20
	zip64EOCDMinLen  = 56
	zipMaxCommentLen = 65535
	zipMinCDBudget   = 4 << 20
	zipMaxCDBudget   = 64 << 20
	zipBytesPerEntry = 2048
)

// checkZipCentralDirBudget locates the ZIP EOCD (matching archive/zip's
// trailing-data and ZIP64 rules), enforces Central Directory byte budget
// without integer overflow, and streams the actual Central Directory headers
// on disk (with zero per-entry heap allocation) to reject archives exceeding
// maxEntries BEFORE archive/zip.NewReader allocates []*zip.File.
func checkZipCentralDirBudget(r io.ReaderAt, size int64, maxEntries int) error {
	if size < zipEOCDMinLen {
		return errors.New("zip archive is truncated")
	}
	if maxEntries <= 0 {
		return errors.New("invalid zip maxEntries budget")
	}

	var maxCDBytes uint64
	if uint64(maxEntries) > zipMaxCDBudget/zipBytesPerEntry {
		maxCDBytes = zipMaxCDBudget
	} else {
		maxCDBytes = uint64(maxEntries) * zipBytesPerEntry
		if maxCDBytes < zipMinCDBudget {
			maxCDBytes = zipMinCDBudget
		}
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
		// Match archive/zip: EOCD comment must fit inside the file, allowing
		// trailing bytes after the comment as Go's archive/zip.findDirectoryEnd does.
		if i+zipEOCDMinLen+commentLen <= len(tail) {
			eocdIdx = i
			break
		}
	}
	if eocdIdx < 0 {
		// Let zip.NewReader return its standard invalid-zip error on malformed files.
		return nil
	}

	eocd := tail[eocdIdx:]
	totalEntries16 := binary.LittleEndian.Uint16(eocd[10:12])
	cdSize32 := binary.LittleEndian.Uint32(eocd[12:16])
	cdOff32 := binary.LittleEndian.Uint32(eocd[16:20])

	totalEntries := uint64(totalEntries16)
	cdSize := uint64(cdSize32)
	cdOff := uint64(cdOff32)
	eocdPos := tailOff + int64(eocdIdx)

	// Match archive/zip ZIP64 activation: check ZIP64 EOCD Locator whenever
	// any 32/16-bit sentinel is maxed out or a valid locator immediately precedes EOCD.
	needZip64 := totalEntries16 == 0xffff || cdSize32 == 0xffffffff || cdOff32 == 0xffffffff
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
					cdOff = binary.LittleEndian.Uint64(z64[48:56])
					needZip64 = false
				}
			}
		}
	}
	if needZip64 {
		// Sentinel fields without a readable ZIP64 EOCD: reject if huge or let zip.NewReader error.
		if totalEntries16 == 0xffff && uint64(maxEntries) < 0xffff {
			return fmt.Errorf("zip archive exceeds maximum entry count (%d)", maxEntries)
		}
		if cdSize32 == 0xffffffff {
			return fmt.Errorf("zip central directory exceeds safe size budget (%d > %d bytes)", cdSize, maxCDBytes)
		}
	}

	if totalEntries > uint64(maxEntries) {
		return fmt.Errorf("zip archive exceeds maximum entry count (%d)", maxEntries)
	}
	if cdSize > maxCDBytes {
		return fmt.Errorf("zip central directory exceeds safe size budget (%d > %d bytes)", cdSize, maxCDBytes)
	}

	// Independently walk the actual Central Directory headers on disk so a
	// spoofed EOCD claiming fewer entries cannot trick zip.NewReader into
	// allocating unbounded []*zip.File records.
	if cdSize == 0 || cdOff > uint64(size) {
		return nil
	}
	cdEnd := uint64(size)
	if cdSize <= uint64(size)-cdOff {
		cdEnd = cdOff + cdSize
	}
	// Go's archive/zip handles SFX prefixes by shifting cdOff relative to eocdPos - cdSize.
	if cdOff+cdSize < uint64(eocdPos) {
		// Verify signature at declared cdOff first; if absent, try eocdPos - cdSize.
		var sigBuf [4]byte
		if _, err := r.ReadAt(sigBuf[:], int64(cdOff)); err != nil || binary.LittleEndian.Uint32(sigBuf[:]) != zipCDHeaderSig {
			if uint64(eocdPos) >= cdSize {
				altOff := uint64(eocdPos) - cdSize
				if _, err := r.ReadAt(sigBuf[:], int64(altOff)); err == nil && binary.LittleEndian.Uint32(sigBuf[:]) == zipCDHeaderSig {
					cdOff = altOff
					cdEnd = uint64(eocdPos)
				}
			}
		}
	}

	var hdr [zipCDHeaderLen]byte
	pos := cdOff
	actual := 0
	for pos <= cdEnd && cdEnd-pos >= zipCDHeaderLen {
		if _, err := r.ReadAt(hdr[:], int64(pos)); err != nil {
			break
		}
		if binary.LittleEndian.Uint32(hdr[0:4]) != zipCDHeaderSig {
			break
		}
		actual++
		if actual > maxEntries {
			return fmt.Errorf("zip archive exceeds maximum entry count (%d)", maxEntries)
		}
		nameLen := uint64(binary.LittleEndian.Uint16(hdr[28:30]))
		extraLen := uint64(binary.LittleEndian.Uint16(hdr[30:32]))
		commentLen := uint64(binary.LittleEndian.Uint16(hdr[32:34]))
		step := uint64(zipCDHeaderLen) + nameLen + extraLen + commentLen
		if step > cdEnd-pos {
			break
		}
		pos += step
	}
	return nil
}
