package archive

import (
	"archive/zip"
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
	zipMinCDBudget   = 4 << 20
	zipMaxCDBudget   = 64 << 20
	zipBytesPerEntry = 2048
)

// checkZipCentralDirBudget mirrors Go stdlib archive/zip's EOCD search windows
// (1 KiB, then 65 KiB = 66560 bytes), ZIP64 activation and disk-number rules,
// and Central Directory offset calculation, then streams actual PK\x01\x02
// headers on disk so oversized archives are rejected BEFORE archive/zip.NewReader
// allocates []*zip.File.
func checkZipCentralDirBudget(r io.ReaderAt, size int64, maxEntries int) error {
	if size < zipEOCDMinLen {
		return zip.ErrFormat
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

	// Match Go stdlib archive/zip.readDirectoryEnd exact windows: 1024 and 65*1024.
	eocdPos, eocdBuf, err := findZipEOCD(r, size)
	if err != nil {
		return err
	}
	if eocdPos < 0 {
		return zip.ErrFormat
	}

	totalEntries16 := binary.LittleEndian.Uint16(eocdBuf[10:12])
	cdSize32 := binary.LittleEndian.Uint32(eocdBuf[12:16])
	cdOff32 := binary.LittleEndian.Uint32(eocdBuf[16:20])

	totalEntries := uint64(totalEntries16)
	cdSize := uint64(cdSize32)
	cdOff := uint64(cdOff32)
	dirEndAnchor := eocdPos

	// Match Go stdlib archive/zip.readDirectoryEnd ZIP64 activation across
	// Go 1.26.0 (which included cdSize == 0xffff) and Go 1.27+ (totalEntries/cdSize/cdOff).
	needZip64 := totalEntries16 == 0xffff || cdSize32 == 0xffffffff || cdOff32 == 0xffffffff
	go126Zip64Quirk := !needZip64 && cdSize32 == 0xffff
	var z64Entries, z64Size, z64Off uint64
	var z64Anchor int64
	hasZip64 := false
	if needZip64 || go126Zip64Quirk {
		if zip64Off, ok := findZip64EOCD(r, eocdPos, size); ok {
			var z64 [zip64EOCDMinLen]byte
			if _, err := r.ReadAt(z64[:], zip64Off); err == nil &&
				binary.LittleEndian.Uint32(z64[0:4]) == zip64EOCDSig {
				z64DiskNbr := binary.LittleEndian.Uint32(z64[16:20])
				z64DirDiskNbr := binary.LittleEndian.Uint32(z64[20:24])
				if z64DiskNbr != z64DirDiskNbr {
					return zip.ErrFormat
				}
				hasZip64 = true
				z64Anchor = zip64Off
				z64Entries = binary.LittleEndian.Uint64(z64[32:40])
				z64Size = binary.LittleEndian.Uint64(z64[40:48])
				z64Off = binary.LittleEndian.Uint64(z64[48:56])
			}
		}
	}
	if needZip64 && hasZip64 {
		dirEndAnchor = z64Anchor
		totalEntries = z64Entries
		cdSize = z64Size
		cdOff = z64Off
		needZip64 = false
	}
	if needZip64 {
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
	if go126Zip64Quirk && hasZip64 {
		if z64Entries > uint64(maxEntries) {
			return fmt.Errorf("zip archive exceeds maximum entry count (%d)", maxEntries)
		}
		if z64Size > maxCDBytes {
			return fmt.Errorf("zip central directory exceeds safe size budget (%d > %d bytes)", z64Size, maxCDBytes)
		}
	}

	// Walk actual PK\x01\x02 Central Directory headers from every start offset
	// Go's archive/zip.NewReader could select (without clamping by self-reported cdSize).
	seenStart := map[int64]bool{}
	addCandidate := func(off int64) {
		if off >= 0 && off < size {
			seenStart[off] = true
		}
	}
	if cdSize <= uint64(dirEndAnchor) {
		addCandidate(dirEndAnchor - int64(cdSize))
	}
	if cdOff < uint64(size) {
		addCandidate(int64(cdOff))
	}
	if go126Zip64Quirk && hasZip64 {
		if z64Size <= uint64(z64Anchor) {
			addCandidate(z64Anchor - int64(z64Size))
		}
		if z64Off < uint64(size) {
			addCandidate(int64(z64Off))
		}
	}
	for startOff := range seenStart {
		if err := walkZipCentralDirHeaders(r, startOff, size, maxEntries, maxCDBytes); err != nil {
			return err
		}
	}
	return nil
}

func findZipEOCD(r io.ReaderAt, size int64) (int64, []byte, error) {
	for _, win := range []int64{1024, 65 * 1024} {
		searchLen := win
		if searchLen > size {
			searchLen = size
		}
		tailOff := size - searchLen
		tail := make([]byte, searchLen)
		if _, err := r.ReadAt(tail, tailOff); err != nil && !errors.Is(err, io.EOF) {
			return -1, nil, fmt.Errorf("read zip end of central directory: %w", err)
		}
		for i := len(tail) - zipEOCDMinLen; i >= 0; i-- {
			if binary.LittleEndian.Uint32(tail[i:i+4]) != zipEOCDSig {
				continue
			}
			commentLen := int(binary.LittleEndian.Uint16(tail[i+20 : i+22]))
			if i+zipEOCDMinLen+commentLen <= len(tail) {
				return tailOff + int64(i), tail[i : i+zipEOCDMinLen], nil
			}
		}
		if searchLen == size {
			break
		}
	}
	return -1, nil, nil
}

func findZip64EOCD(r io.ReaderAt, eocdPos, size int64) (int64, bool) {
	if eocdPos < zip64LocatorLen {
		return 0, false
	}
	var loc [zip64LocatorLen]byte
	if _, err := r.ReadAt(loc[:], eocdPos-zip64LocatorLen); err != nil {
		return 0, false
	}
	if binary.LittleEndian.Uint32(loc[0:4]) != zip64LocatorSig {
		return 0, false
	}
	diskWithZip64 := binary.LittleEndian.Uint32(loc[4:8])
	totalDisks := binary.LittleEndian.Uint32(loc[16:20])
	if diskWithZip64 != 0 || totalDisks != 1 {
		return 0, false
	}
	zip64Off := binary.LittleEndian.Uint64(loc[8:16])
	if uint64(size) < zip64EOCDMinLen || zip64Off > uint64(size)-zip64EOCDMinLen {
		return 0, false
	}
	return int64(zip64Off), true
}

func walkZipCentralDirHeaders(r io.ReaderAt, startOff, size int64, maxEntries int, maxCDBytes uint64) error {
	var hdr [zipCDHeaderLen]byte
	pos := uint64(startOff)
	fileSize := uint64(size)
	var scannedBytes uint64
	actual := 0
	for pos <= fileSize && fileSize-pos >= zipCDHeaderLen {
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
		if step > fileSize-pos {
			break
		}
		scannedBytes += step
		if scannedBytes > maxCDBytes {
			return fmt.Errorf("zip central directory exceeds safe size budget (%d > %d bytes)", scannedBytes, maxCDBytes)
		}
		pos += step
	}
	return nil
}
