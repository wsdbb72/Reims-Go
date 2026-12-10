package diskfs

import (
	"encoding/binary"
	"fmt"
	"testing"
)

type memDisk []byte

func (m memDisk) ReadAt(off uint64, buf []byte) error {
	if off+uint64(len(buf)) > uint64(len(m)) {
		return fmt.Errorf("out of bounds read")
	}
	copy(buf, m[off:off+uint64(len(buf))])
	return nil
}

func (m memDisk) WriteAt(off uint64, data []byte) error {
	if off+uint64(len(data)) > uint64(len(m)) {
		return fmt.Errorf("out of bounds write")
	}
	copy(m[off:], data)
	return nil
}

func TestGPTAndFAT32RoundTrip(t *testing.T) {
	// Build a minimal 64 KiB raw disk with GPT + 1 ESP FAT32 partition.
	disk := make(memDisk, 64*1024)
	// GPT header at LBA 1 (offset 512)
	copy(disk[512:], "EFI PART")
	binary.LittleEndian.PutUint64(disk[512+72:], 2)   // partition table LBA
	binary.LittleEndian.PutUint32(disk[512+80:], 4)   // partition count
	binary.LittleEndian.PutUint32(disk[512+84:], 128) // entry size
	// Partition 0 = ESP starting at LBA 34 (offset 17408)
	part0 := disk[1024 : 1024+128]
	copy(part0[:16], ESPTypeGUID[:])
	binary.LittleEndian.PutUint64(part0[32:40], 34)
	binary.LittleEndian.PutUint64(part0[40:48], 120)

	// FAT32 BPB at LBA 34 (offset 34*512 = 17408)
	partOff := uint64(34 * 512)
	bpb := disk[partOff : partOff+512]
	binary.LittleEndian.PutUint16(bpb[11:13], 512) // bytes per sector
	bpb[13] = 1                                    // sectors per cluster
	binary.LittleEndian.PutUint16(bpb[14:16], 2)   // reserved sectors
	bpb[16] = 1                                    // num FATs
	binary.LittleEndian.PutUint32(bpb[32:36], 86)  // total sectors
	binary.LittleEndian.PutUint32(bpb[36:40], 4)   // fat32 sectors
	binary.LittleEndian.PutUint32(bpb[44:48], 2)   // root cluster
	bpb[510], bpb[511] = 0x55, 0xaa

	// FAT entries: cluster 2 (root) = EOC, cluster 3 (file) = EOC
	fatOff := partOff + 2*512
	binary.LittleEndian.PutUint32(disk[fatOff+2*4:], 0x0fffffff)
	binary.LittleEndian.PutUint32(disk[fatOff+3*4:], 0x0fffffff)

	// Root dir at dataOff (cluster 2)
	dataOff := partOff + (2+1*4)*512
	copy(disk[dataOff:dataOff+8], "HELLO   ")
	copy(disk[dataOff+8:dataOff+11], "TXT")
	disk[dataOff+11] = 0x20
	binary.LittleEndian.PutUint16(disk[dataOff+26:dataOff+28], 3) // first cluster = 3
	binary.LittleEndian.PutUint32(disk[dataOff+28:dataOff+32], 5) // size = 5
	copy(disk[dataOff+512:], "world")

	esp, err := FindGPTPartitionByType(disk, ESPTypeGUID)
	if err != nil {
		t.Fatalf("FindGPTPartitionByType: %v", err)
	}
	if esp.ByteOffset() != partOff {
		t.Fatalf("ESP offset = %d, want %d", esp.ByteOffset(), partOff)
	}

	fs, err := OpenFAT32(disk, esp.ByteOffset())
	if err != nil {
		t.Fatalf("OpenFAT32: %v", err)
	}
	ent, err := fs.FindInDir(fs.RootCluster, "hello.txt")
	if err != nil || ent == nil {
		t.Fatalf("FindInDir(hello.txt) = (%v, %v)", ent, err)
	}
	if !fs.IsContiguous(ent.FirstCluster, int64(ent.Size)) {
		t.Fatal("expected single-cluster file to be contiguous")
	}
	data, err := fs.ReadChain(ent.FirstCluster, int64(ent.Size))
	if err != nil || string(data) != "world" {
		t.Fatalf("ReadChain = (%q, %v), want %q", string(data), err, "world")
	}

	// ClusterChain must reject invalid starting clusters and corrupt next-cluster entries.
	for _, badStart := range []uint32{0, 1, fs.MaxCluster + 1, 0x0ffffff0, 0x0ffffff7, 0x0ffffff8} {
		if _, err := fs.ClusterChain(badStart, 4); err == nil {
			t.Fatalf("ClusterChain(%#x) unexpectedly succeeded", badStart)
		}
	}
	// Even if MaxCluster were corrupted past MaxFAT32DataCluster, reserved/bad/EOC starts must fail.
	tampered := *fs
	tampered.MaxCluster = 0x0fffffff
	for _, badStart := range []uint32{0x0ffffff0, 0x0ffffff7, 0x0ffffff8} {
		if _, err := tampered.ClusterChain(badStart, 4); err == nil {
			t.Fatalf("tampered ClusterChain(%#x) unexpectedly succeeded", badStart)
		}
	}
	// Point cluster 3 -> 4 -> 5 (valid chain of 3 clusters) and test traversal cap:
	// with maxBytes=1, maxClusters=2, hitting the limit before EOC must fail cleanly.
	binary.LittleEndian.PutUint32(disk[fatOff+3*4:], 4)
	binary.LittleEndian.PutUint32(disk[fatOff+4*4:], 5)
	binary.LittleEndian.PutUint32(disk[fatOff+5*4:], 0x0fffffff)
	if _, err := fs.ClusterChain(3, 1); err == nil {
		t.Fatal("ClusterChain should fail when chain exceeds maxBytes traversal limit")
	}
	// Point cluster 4 to invalid cluster 1 right at the 2-cluster limit and verify error.
	binary.LittleEndian.PutUint32(disk[fatOff+4*4:], 1)
	if _, err := fs.ClusterChain(3, 1); err == nil {
		t.Fatal("ClusterChain should fail when tail cluster at traversal limit is invalid")
	}
	// Point cluster 3 to bad cluster 1 (not EOC, out of range) and verify error.
	binary.LittleEndian.PutUint32(disk[fatOff+3*4:], 1)
	if _, err := fs.ClusterChain(3, 4); err == nil {
		t.Fatal("ClusterChain should fail when FAT entry points to invalid cluster 1")
	}

	// IsContiguous must inspect the tail cluster and reject free, bad, or looping tails.
	binary.LittleEndian.PutUint32(disk[fatOff+3*4:], 4)
	binary.LittleEndian.PutUint32(disk[fatOff+4*4:], 0x0fffffff)
	if !fs.IsContiguous(3, 2*512) {
		t.Fatal("expected valid 2-cluster EOC-terminated chain to be contiguous")
	}
	for _, badTail := range []uint32{0, 1, 3, 4, 0x0ffffff7} {
		binary.LittleEndian.PutUint32(disk[fatOff+4*4:], badTail)
		if fs.IsContiguous(3, 2*512) {
			t.Fatalf("IsContiguous unexpectedly accepted corrupt tail %#x", badTail)
		}
	}
}
