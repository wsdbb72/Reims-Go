package diskfs

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"unicode/utf16"
)

const (
	// MaxFAT32DataCluster is the highest valid FAT32 data cluster index
	// (0x0ffffff0..0x0ffffff6 are reserved, 0x0ffffff7 is bad cluster, >=0x0ffffff8 is EOC).
	MaxFAT32DataCluster = uint32(0x0fffffef)
	// FATEOC is the minimum FAT32 end-of-cluster-chain sentinel.
	FATEOC = uint32(0x0ffffff8)
	// MaxDefaultReadBytes caps cluster-chain reads when maxBytes <= 0.
	MaxDefaultReadBytes = 16 << 20
)

// FAT32 provides read (and when backed by a BlockDevice, write) access to a
// FAT32 partition starting at a known byte offset.
type FAT32 struct {
	reader         BlockReader
	writer         BlockDevice
	BytesPerSector uint64
	FatOffset      uint64
	NumFATs        uint64
	FatBytes       uint64
	DataOffset     uint64
	ClusterSize    uint64
	RootCluster    uint32
	MaxCluster     uint32
}

// DirEntry represents one decoded FAT32 directory entry.
type DirEntry struct {
	Name         string
	ShortName    string
	Attr         byte
	FirstCluster uint32
	Size         uint32
	DirEntryOff  uint64
}

// OpenFAT32 parses the FAT32 BPB at partOffset on d.
func OpenFAT32(d BlockReader, partOffset uint64) (*FAT32, error) {
	var bpb [SectorSize]byte
	if err := d.ReadAt(partOffset, bpb[:]); err != nil {
		return nil, err
	}
	bps := uint64(binary.LittleEndian.Uint16(bpb[11:13]))
	spc := uint64(bpb[13])
	reserved := uint64(binary.LittleEndian.Uint16(bpb[14:16]))
	numFATs := uint64(bpb[16])
	fat16Sectors := binary.LittleEndian.Uint16(bpb[22:24])
	fat32Sectors := uint64(binary.LittleEndian.Uint32(bpb[36:40]))
	totalSectors := uint64(binary.LittleEndian.Uint32(bpb[32:36]))
	if totalSectors == 0 {
		totalSectors = uint64(binary.LittleEndian.Uint16(bpb[19:21]))
	}
	if bpb[510] != 0x55 || bpb[511] != 0xaa || fat16Sectors != 0 || fat32Sectors == 0 {
		return nil, fmt.Errorf("partition is not FAT32")
	}
	if bps < 512 || (bps&(bps-1)) != 0 || bps > 4096 || spc == 0 || numFATs == 0 {
		return nil, fmt.Errorf("invalid FAT32 geometry")
	}
	rootClus := binary.LittleEndian.Uint32(bpb[44:48])
	if rootClus < 2 {
		return nil, fmt.Errorf("invalid FAT32 root cluster %d", rootClus)
	}
	metaSectors := reserved + numFATs*fat32Sectors
	if totalSectors <= metaSectors {
		return nil, fmt.Errorf("invalid FAT32 sector layout")
	}
	dataSectors := totalSectors - metaSectors
	clusterCount := dataSectors / spc
	if clusterCount == 0 {
		return nil, fmt.Errorf("FAT32 partition has no data clusters")
	}
	fatEntries := (fat32Sectors * bps) / 4
	if fatEntries <= 2 {
		return nil, fmt.Errorf("FAT32 table too small (%d entries)", fatEntries)
	}
	maxClus64 := uint64(2) + clusterCount - 1
	if maxClus64 >= fatEntries {
		maxClus64 = fatEntries - 1
	}
	if maxClus64 > uint64(MaxFAT32DataCluster) {
		maxClus64 = uint64(MaxFAT32DataCluster)
	}
	if maxClus64 < 2 {
		return nil, fmt.Errorf("FAT32 partition has no valid data clusters")
	}
	maxCluster := uint32(maxClus64)
	if rootClus > maxCluster {
		return nil, fmt.Errorf("FAT32 root cluster %d exceeds max cluster %d", rootClus, maxCluster)
	}
	w, _ := d.(BlockDevice)
	return &FAT32{
		reader:         d,
		writer:         w,
		BytesPerSector: bps,
		FatOffset:      partOffset + reserved*bps,
		NumFATs:        numFATs,
		FatBytes:       fat32Sectors * bps,
		DataOffset:     partOffset + metaSectors*bps,
		ClusterSize:    spc * bps,
		RootCluster:    rootClus,
		MaxCluster:     maxCluster,
	}, nil
}

func (f *FAT32) validCluster(c uint32) bool {
	return c >= 2 && c <= f.MaxCluster && c <= MaxFAT32DataCluster
}

// ClusterOffset returns the byte offset of cluster c relative to the reader.
func (f *FAT32) ClusterOffset(c uint32) uint64 {
	return f.DataOffset + uint64(c-2)*f.ClusterSize
}

// ReadCluster reads a single validated cluster c into buf (len(buf) == ClusterSize).
func (f *FAT32) ReadCluster(c uint32, buf []byte) error {
	if !f.validCluster(c) {
		return fmt.Errorf("FAT32 cluster %d out of range [2..%d]", c, f.MaxCluster)
	}
	return f.reader.ReadAt(f.ClusterOffset(c), buf)
}

// ReadFAT returns the next-cluster entry for validated cluster c.
func (f *FAT32) ReadFAT(c uint32) (uint32, error) {
	if !f.validCluster(c) {
		return 0, fmt.Errorf("FAT32 cluster %d out of range [2..%d]", c, f.MaxCluster)
	}
	var b [4]byte
	if err := f.reader.ReadAt(f.FatOffset+uint64(c)*4, b[:]); err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint32(b[:]) & 0x0fffffff, nil
}

// WriteFAT updates validated cluster c across all FAT copies while preserving
// the top 4 reserved bits of the FAT32 entry.
func (f *FAT32) WriteFAT(c uint32, val uint32) error {
	if f.writer == nil {
		return errors.New("FAT32 image is read-only")
	}
	if !f.validCluster(c) {
		return fmt.Errorf("FAT32 cluster %d out of range [2..%d]", c, f.MaxCluster)
	}
	var cur [4]byte
	if err := f.reader.ReadAt(f.FatOffset+uint64(c)*4, cur[:]); err != nil {
		return err
	}
	preservedTop := binary.LittleEndian.Uint32(cur[:]) & 0xf0000000
	var out [4]byte
	binary.LittleEndian.PutUint32(out[:], preservedTop|(val&0x0fffffff))
	for i := uint64(0); i < f.NumFATs; i++ {
		if err := f.writer.WriteAt(f.FatOffset+i*f.FatBytes+uint64(c)*4, out[:]); err != nil {
			return err
		}
	}
	return nil
}

// ClusterChain follows the FAT32 cluster chain starting at first, rejecting
// invalid/out-of-range clusters, reserved/bad/EOC starts, cycles, and chains
// exceeding maxBytes without reaching EOC.
func (f *FAT32) ClusterChain(first uint32, maxBytes uint64) ([]uint32, error) {
	if !f.validCluster(first) {
		return nil, fmt.Errorf("FAT32 start cluster %d out of range [2..%d]", first, min(f.MaxCluster, MaxFAT32DataCluster))
	}
	if maxBytes == 0 {
		maxBytes = MaxDefaultReadBytes
	}
	var chain []uint32
	seen := make(map[uint32]bool)
	c := first
	maxClusters := maxBytes/f.ClusterSize + 2
	if limit := uint64(min(f.MaxCluster, MaxFAT32DataCluster) - 1); maxClusters > limit {
		maxClusters = limit
	}
	for uint64(len(chain)) < maxClusters {
		if c >= FATEOC {
			return chain, nil
		}
		if !f.validCluster(c) {
			return nil, fmt.Errorf("FAT32 cluster %d out of range [2..%d]", c, min(f.MaxCluster, MaxFAT32DataCluster))
		}
		if seen[c] {
			return nil, fmt.Errorf("FAT32 cluster loop at %d", c)
		}
		seen[c] = true
		chain = append(chain, c)
		next, err := f.ReadFAT(c)
		if err != nil {
			return nil, err
		}
		c = next
	}
	if c >= FATEOC {
		return chain, nil
	}
	if !f.validCluster(c) {
		return nil, fmt.Errorf("FAT32 cluster %d out of range [2..%d]", c, min(f.MaxCluster, MaxFAT32DataCluster))
	}
	if seen[c] {
		return nil, fmt.Errorf("FAT32 cluster loop at %d", c)
	}
	return nil, fmt.Errorf("FAT32 cluster chain exceeds limit (%d clusters)", maxClusters)
}

// ReadChain reads up to exactBytes (or the whole chain if exactBytes <= 0)
// starting at cluster start.
func (f *FAT32) ReadChain(start uint32, exactBytes int64) ([]byte, error) {
	maxBytes := uint64(MaxDefaultReadBytes)
	if exactBytes > 0 && uint64(exactBytes) > maxBytes {
		maxBytes = uint64(exactBytes)
	}
	chain, err := f.ClusterChain(start, maxBytes)
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	buf := make([]byte, f.ClusterSize)
	for _, c := range chain {
		if err := f.ReadCluster(c, buf); err != nil {
			return nil, err
		}
		out.Write(buf)
		if exactBytes > 0 && int64(out.Len()) >= exactBytes {
			return out.Bytes()[:exactBytes], nil
		}
	}
	if exactBytes > 0 && int64(out.Len()) < exactBytes {
		return nil, fmt.Errorf("FAT32 chain truncated (%d < %d)", out.Len(), exactBytes)
	}
	return out.Bytes(), nil
}

// IsContiguous reports whether a file of byteSize starting at first occupies
// consecutive valid clusters with no fragmentation and terminates cleanly at EOC.
func (f *FAT32) IsContiguous(first uint32, byteSize int64) bool {
	if !f.validCluster(first) || byteSize <= 0 {
		return false
	}
	needClusters := (byteSize + int64(f.ClusterSize) - 1) / int64(f.ClusterSize)
	maxValid := min(f.MaxCluster, MaxFAT32DataCluster)
	if uint64(first)+uint64(needClusters)-1 > uint64(maxValid) {
		return false
	}
	cur := first
	for i := int64(0); i < needClusters; i++ {
		if cur != first+uint32(i) || !f.validCluster(cur) {
			return false
		}
		next, err := f.ReadFAT(cur)
		if err != nil {
			return false
		}
		if i+1 < needClusters {
			if next != cur+1 || !f.validCluster(next) {
				return false
			}
		} else {
			// The final required cluster must terminate cleanly at EOC; reject
			// free (0), reserved (1, 0x0ffffff0..6), bad (0x0ffffff7), or looping tails.
			if next < FATEOC {
				return false
			}
		}
		cur = next
	}
	return true
}

func decodeLFNPart(entry []byte) []uint16 {
	u := make([]uint16, 0, 13)
	for _, off := range []int{1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30} {
		v := binary.LittleEndian.Uint16(entry[off : off+2])
		if v == 0x0000 || v == 0xffff {
			break
		}
		u = append(u, v)
	}
	return u
}

func decodeShortName(entry []byte) string {
	base := strings.TrimRight(string(entry[0:8]), " ")
	ext := strings.TrimRight(string(entry[8:11]), " ")
	if ext != "" {
		return base + "." + ext
	}
	return base
}

// ReadDir decodes all active entries (with LFN support) in the directory
// starting at dirCluster.
func (f *FAT32) ReadDir(dirCluster uint32) ([]DirEntry, error) {
	chain, err := f.ClusterChain(dirCluster, 0)
	if err != nil {
		return nil, err
	}
	buf := make([]byte, f.ClusterSize)
	var (
		out      []DirEntry
		lfnParts [][]uint16
	)
	for _, c := range chain {
		cOff := f.ClusterOffset(c)
		if err := f.ReadCluster(c, buf); err != nil {
			return nil, err
		}
		for pos := 0; pos+32 <= len(buf); pos += 32 {
			e := buf[pos : pos+32]
			if e[0] == 0x00 {
				return out, nil
			}
			if e[0] == 0xe5 {
				lfnParts = nil
				continue
			}
			attr := e[11]
			if attr == 0x0f {
				lfnParts = append(lfnParts, decodeLFNPart(e))
				continue
			}
			if attr&0x08 != 0 { // volume label
				lfnParts = nil
				continue
			}
			shortName := decodeShortName(e)
			longName := ""
			if len(lfnParts) > 0 {
				var all []uint16
				for i := len(lfnParts) - 1; i >= 0; i-- {
					all = append(all, lfnParts[i]...)
				}
				longName = string(utf16.Decode(all))
				lfnParts = nil
			}
			name := longName
			if name == "" {
				name = shortName
			}
			cl := (uint32(binary.LittleEndian.Uint16(e[20:22])) << 16) | uint32(binary.LittleEndian.Uint16(e[26:28]))
			sz := binary.LittleEndian.Uint32(e[28:32])
			out = append(out, DirEntry{
				Name:         name,
				ShortName:    shortName,
				Attr:         attr,
				FirstCluster: cl,
				Size:         sz,
				DirEntryOff:  cOff + uint64(pos),
			})
		}
	}
	return out, nil
}

// FindInDir locates an entry matching want (case-insensitively on either long
// or 8.3 short name) in dirCluster.
func (f *FAT32) FindInDir(dirCluster uint32, want string) (*DirEntry, error) {
	entries, err := f.ReadDir(dirCluster)
	if err != nil {
		return nil, err
	}
	for i := range entries {
		if strings.EqualFold(entries[i].Name, want) || strings.EqualFold(entries[i].ShortName, want) {
			return &entries[i], nil
		}
	}
	return nil, nil
}
