package installer

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode/utf16"
)

// HFSFile describes one root-level file placed into a minimal GPT + HFS Plus
// disk image (compatible with macOS Recovery 11–26 auto-mount).
type HFSFile struct {
	Name string
	Mode uint16 // POSIX mode, e.g. 0o100644 or 0o100755
	Size int64
	Open func() (io.ReadCloser, error)
}

const (
	hfsSector          = 512
	hfsBlock           = 4096
	hfsNode            = 4096
	hfsCatalogNode     = 2 * hfsNode
	hfsCatalogNodes    = 64
	hfsExtentsNodes    = 128
	hfsAttributesNodes = 64
	hfsFirstLBA        = 2048
	hfsEpoch1904       = 2082844800
)

// BuildHFSPlusDiskImage creates a single-partition GPT + HFS Plus disk image
// containing files in its root directory (Apple TN1150 layout, matching
// reims-util's src/image/hfsplus.rs & gpt.rs).
func BuildHFSPlusDiskImage(destPath, label string, files []HFSFile) error {
	if len(files) == 0 {
		return fmt.Errorf("HFS+ image requires at least one file")
	}
	if err := os.MkdirAll(filepath.Dir(destPath), 0o755); err != nil {
		return err
	}

	// Calculate required HFS+ blocks:
	// block 0 (header), allocation bitmap, extents, attributes, catalog, files, last block (alt header).
	var fileBlocks uint64
	for _, f := range files {
		if f.Size > 0 {
			fileBlocks += uint64((f.Size + hfsBlock - 1) / hfsBlock)
		}
	}
	metaBlocks := uint64(1 + 4 + hfsExtentsNodes + 2*hfsAttributesNodes + 2*hfsCatalogNodes + 1)
	// Add 16 MiB headroom and align partition size to 1 MiB.
	partBytes := (metaBlocks + fileBlocks) * hfsBlock
	partBytes += 16 << 20
	const oneMiB = 1 << 20
	partBytes = ((partBytes + oneMiB - 1) / oneMiB) * oneMiB
	if partBytes < 8<<20 {
		partBytes = 8 << 20
	}
	totalBlocks := uint32(partBytes / hfsBlock)

	partSectors := partBytes / hfsSector
	// GPT needs backup entries (32 sectors) + backup header (1 sector) at disk end; align to 1 MiB.
	totalSectors := hfsFirstLBA + partSectors + 33
	totalSectors = ((totalSectors + 2047) / 2048) * 2048
	diskBytes := int64(totalSectors * hfsSector)

	tmpPath := destPath + ".tmp"
	out, err := os.Create(tmpPath)
	if err != nil {
		return err
	}
	cleanup := func() {
		_ = out.Close()
		_ = os.Remove(tmpPath)
	}
	if err := out.Truncate(diskBytes); err != nil {
		cleanup()
		return err
	}

	// Deterministic GUIDs derived from label + file names/sizes.
	h := sha256.New()
	_, _ = h.Write([]byte(label))
	for _, f := range files {
		_, _ = fmt.Fprintf(h, "|%s:%d", f.Name, f.Size)
	}
	seed := h.Sum(nil)
	var diskGUID, partGUID [16]byte
	copy(diskGUID[:], seed[0:16])
	copy(partGUID[:], seed[16:32])
	diskGUID[7] = (diskGUID[7] & 0x0f) | 0x40
	diskGUID[8] = (diskGUID[8] & 0x3f) | 0x80
	partGUID[7] = (partGUID[7] & 0x0f) | 0x40
	partGUID[8] = (partGUID[8] & 0x3f) | 0x80

	if err := writeGPT(out, totalSectors, diskGUID, partGUID, hfsFirstLBA, hfsFirstLBA+partSectors-1, label); err != nil {
		cleanup()
		return err
	}

	partOffset := int64(hfsFirstLBA * hfsSector)
	var volID [8]byte
	copy(volID[:], seed[0:8])
	if err := writeHFSPlusVolume(out, partOffset, totalBlocks, label, volID, files); err != nil {
		cleanup()
		return err
	}
	if err := out.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	_ = os.Remove(destPath)
	if err := os.Rename(tmpPath, destPath); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}

func writeGPT(out *os.File, sectors uint64, diskGUID, partGUID [16]byte, firstLBA, lastLBA uint64, name string) error {
	last := sectors - 1
	const entrySectors = 32
	lastUsable := sectors - 1 - entrySectors - 1

	var mbr [hfsSector]byte
	e := mbr[446:462]
	copy(e[1:4], []byte{0x00, 0x02, 0x00})
	e[4] = 0xee
	copy(e[5:8], []byte{0xff, 0xff, 0xff})
	binary.LittleEndian.PutUint32(e[8:12], 1)
	mbrSize := sectors - 1
	if mbrSize > 0xffffffff {
		mbrSize = 0xffffffff
	}
	binary.LittleEndian.PutUint32(e[12:16], uint32(mbrSize))
	mbr[510], mbr[511] = 0x55, 0xaa
	if _, err := out.WriteAt(mbr[:], 0); err != nil {
		return err
	}

	entries := make([]byte, 128*128)
	copy(entries[0:16], appleHFSPlusGUID[:])
	copy(entries[16:32], partGUID[:])
	binary.LittleEndian.PutUint64(entries[32:40], firstLBA)
	binary.LittleEndian.PutUint64(entries[40:48], lastLBA)
	u16 := utf16.Encode([]rune(name))
	if len(u16) > 36 {
		u16 = u16[:36]
	}
	for i, c := range u16 {
		binary.LittleEndian.PutUint16(entries[56+2*i:58+2*i], c)
	}
	entriesCRC := crc32.ChecksumIEEE(entries)

	makeHdr := func(myLBA, altLBA, entriesLBA uint64) [hfsSector]byte {
		var hdr [hfsSector]byte
		copy(hdr[0:8], "EFI PART")
		binary.LittleEndian.PutUint32(hdr[8:12], 0x00010000)
		binary.LittleEndian.PutUint32(hdr[12:16], 92)
		binary.LittleEndian.PutUint64(hdr[24:32], myLBA)
		binary.LittleEndian.PutUint64(hdr[32:40], altLBA)
		binary.LittleEndian.PutUint64(hdr[40:48], 2+entrySectors)
		binary.LittleEndian.PutUint64(hdr[48:56], lastUsable)
		copy(hdr[56:72], diskGUID[:])
		binary.LittleEndian.PutUint64(hdr[72:80], entriesLBA)
		binary.LittleEndian.PutUint32(hdr[80:84], 128)
		binary.LittleEndian.PutUint32(hdr[84:88], 128)
		binary.LittleEndian.PutUint32(hdr[88:92], entriesCRC)
		crc := crc32.ChecksumIEEE(hdr[:92])
		binary.LittleEndian.PutUint32(hdr[16:20], crc)
		return hdr
	}

	priHdr := makeHdr(1, last, 2)
	backupEntriesLBA := last - entrySectors
	bakHdr := makeHdr(last, 1, backupEntriesLBA)

	if _, err := out.WriteAt(priHdr[:], hfsSector); err != nil {
		return err
	}
	if _, err := out.WriteAt(entries, 2*hfsSector); err != nil {
		return err
	}
	if _, err := out.WriteAt(entries, int64(backupEntriesLBA*hfsSector)); err != nil {
		return err
	}
	if _, err := out.WriteAt(bakHdr[:], int64(last*hfsSector)); err != nil {
		return err
	}
	return nil
}

type hfsFork struct {
	length uint64
	first  uint32
	blocks uint32
}

func encodeHFSFork(f hfsFork, clump uint32) [80]byte {
	var d [80]byte
	binary.BigEndian.PutUint64(d[0:8], f.length)
	binary.BigEndian.PutUint32(d[8:12], clump)
	binary.BigEndian.PutUint32(d[12:16], f.blocks)
	if f.blocks > 0 {
		binary.BigEndian.PutUint32(d[16:20], f.first)
		binary.BigEndian.PutUint32(d[20:24], f.blocks)
	}
	return d
}

func writeHFSPlusVolume(out *os.File, partOff int64, totalBlocks uint32, label string, volID [8]byte, files []HFSFile) error {
	date := uint32(time.Now().Unix() + hfsEpoch1904)
	nextBlock := uint32(1)
	alloc := func(bytesLen uint64) (hfsFork, error) {
		n := uint32((bytesLen + hfsBlock - 1) / hfsBlock)
		first := nextBlock
		if uint64(first)+uint64(n) >= uint64(totalBlocks) {
			return hfsFork{}, fmt.Errorf("HFS+ volume out of space")
		}
		nextBlock += n
		return hfsFork{length: bytesLen, first: first, blocks: n}, nil
	}

	bitmapBytes := ((uint64(totalBlocks)+7)/8 + hfsBlock - 1) / hfsBlock * hfsBlock
	allocFork, err := alloc(bitmapBytes)
	if err != nil {
		return err
	}
	extentsFork, err := alloc(uint64(hfsExtentsNodes) * hfsNode)
	if err != nil {
		return err
	}
	attrsFork, err := alloc(uint64(hfsAttributesNodes) * 2 * hfsNode)
	if err != nil {
		return err
	}
	catalogFork, err := alloc(uint64(hfsCatalogNodes) * hfsCatalogNode)
	if err != nil {
		return err
	}

	type fileEntry struct {
		id   uint32
		name []uint16
		fold string
		mode uint16
		fork hfsFork
	}
	entries := make([]fileEntry, 0, len(files))
	for i, f := range files {
		var fk hfsFork
		if f.Size > 0 {
			fk, err = alloc(uint64(f.Size))
			if err != nil {
				return err
			}
			rc, err := f.Open()
			if err != nil {
				return err
			}
			writeOff := partOff + int64(fk.first)*hfsBlock
			buf := make([]byte, 256*1024)
			var written int64
			for {
				n, rerr := rc.Read(buf)
				if n > 0 {
					if _, werr := out.WriteAt(buf[:n], writeOff+written); werr != nil {
						_ = rc.Close()
						return werr
					}
					written += int64(n)
				}
				if rerr == io.EOF {
					break
				}
				if rerr != nil {
					_ = rc.Close()
					return rerr
				}
			}
			_ = rc.Close()
			if written != f.Size {
				return fmt.Errorf("HFS+ file %s size mismatch: wrote %d, expected %d", f.Name, written, f.Size)
			}
		}
		mode := f.Mode
		if mode == 0 {
			mode = 0o100644
		}
		entries = append(entries, fileEntry{
			id:   uint32(16 + i),
			name: utf16.Encode([]rune(f.Name)),
			fold: strings.ToLower(f.Name),
			mode: mode,
			fork: fk,
		})
	}
	usedBlocks := nextBlock + 1

	labelU16 := utf16.Encode([]rune(label))
	var recs [][]byte
	recs = append(recs, append(hfsKey(1, labelU16), hfsFolderRecord(uint32(len(files)), date)...))
	recs = append(recs, append(hfsKey(2, nil), hfsThreadRecord(3, 1, labelU16)...))

	byName := append([]fileEntry(nil), entries...)
	sort.Slice(byName, func(i, j int) bool { return byName[i].fold < byName[j].fold })
	for _, e := range byName {
		recs = append(recs, append(hfsKey(2, e.name), hfsFileRecord(e.id, date, e.mode, e.fork)...))
	}
	for _, e := range entries {
		recs = append(recs, append(hfsKey(e.id, nil), hfsThreadRecord(4, 2, e.name)...))
	}

	leaf, err := hfsLeafNode(hfsCatalogNode, recs)
	if err != nil {
		return err
	}
	catHdr := hfsHeaderNode(hfsCatalogNode, hfsCatalogNodes, 516, 2|4, 0xcf, uint32(len(recs)))
	if _, err := out.WriteAt(catHdr, partOff+int64(catalogFork.first)*hfsBlock); err != nil {
		return err
	}
	if _, err := out.WriteAt(leaf, partOff+int64(catalogFork.first)*hfsBlock+hfsCatalogNode); err != nil {
		return err
	}

	extHdr := hfsHeaderNode(hfsNode, hfsExtentsNodes, 10, 2, 0, 0)
	if _, err := out.WriteAt(extHdr, partOff+int64(extentsFork.first)*hfsBlock); err != nil {
		return err
	}
	attrHdr := hfsHeaderNode(2*hfsNode, hfsAttributesNodes, 266, 2|4, 0, 0)
	if _, err := out.WriteAt(attrHdr, partOff+int64(attrsFork.first)*hfsBlock); err != nil {
		return err
	}

	bitmap := make([]byte, bitmapBytes)
	for b := uint32(0); b < nextBlock; b++ {
		bitmap[b/8] |= 0x80 >> (b % 8)
	}
	lastBlk := totalBlocks - 1
	bitmap[lastBlk/8] |= 0x80 >> (lastBlk % 8)
	if _, err := out.WriteAt(bitmap, partOff+int64(allocFork.first)*hfsBlock); err != nil {
		return err
	}

	var vh [512]byte
	copy(vh[0:2], "H+")
	binary.BigEndian.PutUint16(vh[2:4], 4)
	binary.BigEndian.PutUint32(vh[4:8], (1<<8)|(1<<31))
	copy(vh[8:12], "10.0")
	binary.BigEndian.PutUint32(vh[16:20], date)
	binary.BigEndian.PutUint32(vh[20:24], date)
	binary.BigEndian.PutUint32(vh[28:32], date)
	binary.BigEndian.PutUint32(vh[32:36], uint32(len(files)))
	binary.BigEndian.PutUint32(vh[40:44], hfsBlock)
	binary.BigEndian.PutUint32(vh[44:48], totalBlocks)
	binary.BigEndian.PutUint32(vh[48:52], totalBlocks-usedBlocks)
	binary.BigEndian.PutUint32(vh[52:56], nextBlock)
	binary.BigEndian.PutUint32(vh[56:60], 65536)
	binary.BigEndian.PutUint32(vh[60:64], 65536)
	binary.BigEndian.PutUint32(vh[64:68], uint32(16+len(files)))
	binary.BigEndian.PutUint32(vh[68:72], 1)
	binary.BigEndian.PutUint64(vh[72:80], 1)
	copy(vh[104:112], volID[:])

	af := encodeHFSFork(allocFork, hfsBlock)
	ef := encodeHFSFork(extentsFork, uint32(extentsFork.length))
	cf := encodeHFSFork(catalogFork, uint32(catalogFork.length))
	atf := encodeHFSFork(attrsFork, uint32(attrsFork.length))
	copy(vh[112:192], af[:])
	copy(vh[192:272], ef[:])
	copy(vh[272:352], cf[:])
	copy(vh[352:432], atf[:])

	if _, err := out.WriteAt(vh[:], partOff+1024); err != nil {
		return err
	}
	partEnd := partOff + int64(totalBlocks)*hfsBlock
	if _, err := out.WriteAt(vh[:], partEnd-1024); err != nil {
		return err
	}
	return nil
}

func hfsHeaderNode(nodeSize int, nodes uint32, maxKey uint16, attrs uint32, compare byte, leafRecs uint32) []byte {
	n := make([]byte, nodeSize)
	n[8] = 1 // kBTHeaderNode
	binary.BigEndian.PutUint16(n[10:12], 3)
	used := uint32(1)
	if leafRecs > 0 {
		used = 2
		binary.BigEndian.PutUint16(n[14:16], 1)
		binary.BigEndian.PutUint32(n[16:20], 1)
		binary.BigEndian.PutUint32(n[20:24], leafRecs)
		binary.BigEndian.PutUint32(n[24:28], 1)
		binary.BigEndian.PutUint32(n[28:32], 1)
		n[248] = 0xc0
	} else {
		n[248] = 0x80
	}
	binary.BigEndian.PutUint16(n[32:34], uint16(nodeSize))
	binary.BigEndian.PutUint16(n[34:36], maxKey)
	binary.BigEndian.PutUint32(n[36:40], nodes)
	binary.BigEndian.PutUint32(n[40:44], nodes-used)
	binary.BigEndian.PutUint32(n[46:50], nodes*uint32(nodeSize))
	n[51] = compare
	binary.BigEndian.PutUint32(n[52:56], attrs)
	for i, off := range []uint16{14, 120, 248, uint16(nodeSize - 8)} {
		binary.BigEndian.PutUint16(n[nodeSize-2-2*i:nodeSize-2*i], off)
	}
	return n
}

func hfsLeafNode(nodeSize int, recs [][]byte) ([]byte, error) {
	n := make([]byte, nodeSize)
	n[8] = 0xff // kBTLeafNode
	n[9] = 1
	binary.BigEndian.PutUint16(n[10:12], uint16(len(recs)))
	offsets := make([]uint16, 0, len(recs)+1)
	at := 14
	for _, r := range recs {
		if at+len(r)+2*(len(recs)+1) > nodeSize {
			return nil, fmt.Errorf("HFS+ catalog records exceed one leaf node")
		}
		offsets = append(offsets, uint16(at))
		copy(n[at:], r)
		at += len(r)
	}
	offsets = append(offsets, uint16(at))
	for i, off := range offsets {
		binary.BigEndian.PutUint16(n[nodeSize-2-2*i:nodeSize-2*i], off)
	}
	return n, nil
}

func hfsKey(parent uint32, name []uint16) []byte {
	k := make([]byte, 8+2*len(name))
	binary.BigEndian.PutUint16(k[0:2], uint16(6+2*len(name)))
	binary.BigEndian.PutUint32(k[2:6], parent)
	binary.BigEndian.PutUint16(k[6:8], uint16(len(name)))
	for i, c := range name {
		binary.BigEndian.PutUint16(k[8+2*i:10+2*i], c)
	}
	return k
}

func hfsFolderRecord(valence, date uint32) []byte {
	r := make([]byte, 88)
	binary.BigEndian.PutUint16(r[0:2], 1)
	binary.BigEndian.PutUint32(r[4:8], valence)
	binary.BigEndian.PutUint32(r[8:12], 2)
	for i := 0; i < 4; i++ {
		binary.BigEndian.PutUint32(r[12+4*i:16+4*i], date)
	}
	binary.BigEndian.PutUint32(r[32:36], 99)
	binary.BigEndian.PutUint32(r[36:40], 99)
	binary.BigEndian.PutUint16(r[42:44], 0o40755)
	binary.BigEndian.PutUint32(r[44:48], 1)
	return r
}

func hfsFileRecord(id, date uint32, mode uint16, fork hfsFork) []byte {
	r := make([]byte, 248)
	binary.BigEndian.PutUint16(r[0:2], 2)
	binary.BigEndian.PutUint16(r[2:4], 2) // kHFSThreadExistsMask
	binary.BigEndian.PutUint32(r[8:12], id)
	for i := 0; i < 4; i++ {
		binary.BigEndian.PutUint32(r[12+4*i:16+4*i], date)
	}
	binary.BigEndian.PutUint32(r[32:36], 99)
	binary.BigEndian.PutUint32(r[36:40], 99)
	binary.BigEndian.PutUint16(r[42:44], mode)
	binary.BigEndian.PutUint32(r[44:48], 1)
	fd := encodeHFSFork(fork, 0)
	copy(r[88:168], fd[:])
	return r
}

func hfsThreadRecord(kind uint16, parent uint32, name []uint16) []byte {
	r := make([]byte, 10+2*len(name))
	binary.BigEndian.PutUint16(r[0:2], kind)
	binary.BigEndian.PutUint32(r[4:8], parent)
	binary.BigEndian.PutUint16(r[8:10], uint16(len(name)))
	for i, c := range name {
		binary.BigEndian.PutUint16(r[10+2*i:12+2*i], c)
	}
	return r
}
