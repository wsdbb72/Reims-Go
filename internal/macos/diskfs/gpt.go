// Package diskfs provides shared GPT partition table and FAT32 filesystem
// helpers used by macOS OpenCore EFI and Recovery image inspection.
package diskfs

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
)

const SectorSize = 512

// ESPTypeGUID is the canonical GPT partition type GUID for an EFI System Partition.
var ESPTypeGUID = [16]byte{
	0x28, 0x73, 0x2a, 0xc1, 0x1f, 0xf8, 0xd2, 0x11,
	0xba, 0x4b, 0x00, 0xa0, 0xc9, 0x3e, 0xc9, 0x3b,
}

// BlockReader provides random-access reads over a disk image.
type BlockReader interface {
	ReadAt(off uint64, buf []byte) error
}

// BlockDevice extends BlockReader with random-access writes.
type BlockDevice interface {
	BlockReader
	WriteAt(off uint64, data []byte) error
}

// FileReader adapts an *os.File to BlockReader.
type FileReader struct {
	f *os.File
}

// NewFileReader wraps f as a read-only BlockReader.
func NewFileReader(f *os.File) FileReader {
	return FileReader{f: f}
}

func (r FileReader) ReadAt(off uint64, buf []byte) error {
	_, err := r.f.ReadAt(buf, int64(off))
	return err
}

// GPTPartition describes one entry from a GPT partition table.
type GPTPartition struct {
	TypeGUID [16]byte
	FirstLBA uint64
	LastLBA  uint64
}

// ByteOffset returns the partition start byte offset (FirstLBA * SectorSize).
func (p GPTPartition) ByteOffset() uint64 {
	return p.FirstLBA * SectorSize
}

// ReadGPTPartitions parses the primary GPT header at LBA 1 and returns up to
// 128 partition entries.
func ReadGPTPartitions(d BlockReader) ([]GPTPartition, error) {
	var hdr [SectorSize]byte
	if err := d.ReadAt(SectorSize, hdr[:]); err != nil {
		return nil, err
	}
	if string(hdr[:8]) != "EFI PART" {
		return nil, fmt.Errorf("image has no GPT header")
	}
	partLBA := binary.LittleEndian.Uint64(hdr[72:80])
	partCount := binary.LittleEndian.Uint32(hdr[80:84])
	entrySize := binary.LittleEndian.Uint32(hdr[84:88])
	if entrySize < 128 || entrySize > 4096 {
		return nil, fmt.Errorf("invalid GPT entry size %d", entrySize)
	}
	if partCount > 128 {
		partCount = 128
	}
	table := make([]byte, uint64(partCount)*uint64(entrySize))
	if err := d.ReadAt(partLBA*SectorSize, table); err != nil {
		return nil, err
	}
	out := make([]GPTPartition, partCount)
	for i := uint32(0); i < partCount; i++ {
		e := table[uint64(i)*uint64(entrySize) : uint64(i+1)*uint64(entrySize)]
		var guid [16]byte
		copy(guid[:], e[:16])
		out[i] = GPTPartition{
			TypeGUID: guid,
			FirstLBA: binary.LittleEndian.Uint64(e[32:40]),
			LastLBA:  binary.LittleEndian.Uint64(e[40:48]),
		}
	}
	return out, nil
}

// FindGPTPartitionByType locates the first GPT partition whose TypeGUID matches.
func FindGPTPartitionByType(d BlockReader, typeGUID [16]byte) (GPTPartition, error) {
	parts, err := ReadGPTPartitions(d)
	if err != nil {
		return GPTPartition{}, err
	}
	for _, p := range parts {
		if bytes.Equal(p.TypeGUID[:], typeGUID[:]) {
			return p, nil
		}
	}
	return GPTPartition{}, fmt.Errorf("GPT has no matching partition")
}
