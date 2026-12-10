package installer

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"crypto/sha1"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"path/filepath"
	"strings"
	"time"
)

// buildDistributionPkg constructs a pure-Go Apple XAR v1 payload-free
// Distribution flat package compatible with `installer` / `startosinstall --installpackage`.
func buildDistributionPkg(postinstall string, guestTools []ProvisionGuestToolFile) ([]byte, error) {
	// 1. Build gzipped POSIX odc CPIO Scripts archive containing ./postinstall and ./guest-tools/*.
	var cpioEntries []cpioEntry
	cpioEntries = append(cpioEntries, cpioEntry{
		name: "./postinstall",
		mode: 0o100755,
		data: []byte(postinstall),
	})
	hasGT := false
	for _, gt := range guestTools {
		if strings.TrimSpace(gt.Name) != "" && len(gt.Data) > 0 {
			hasGT = true
			break
		}
	}
	if hasGT {
		cpioEntries = append(cpioEntries, cpioEntry{
			name: "./guest-tools",
			mode: 0o040755,
		})
		for _, gt := range guestTools {
			if strings.TrimSpace(gt.Name) == "" || len(gt.Data) == 0 {
				continue
			}
			mode := gt.Mode
			if mode == 0 {
				mode = 0o100644
			}
			cpioEntries = append(cpioEntries, cpioEntry{
				name: "./guest-tools/" + filepath.Base(gt.Name),
				mode: mode,
				data: gt.Data,
			})
		}
	}
	scriptsGZ, err := buildGzippedODCCPIO(cpioEntries)
	if err != nil {
		return nil, err
	}

	distributionXML := []byte(`<?xml version="1.0" encoding="utf-8"?>
<installer-gui-script minSpecVersion="2">
    <options customize="never" require-scripts="false" hostArchitectures="x86_64,arm64"/>
    <choices-outline>
        <line choice="default">
            <line choice="org.reimsgo.provision"/>
        </line>
    </choices-outline>
    <choice id="default"/>
    <choice id="org.reimsgo.provision" visible="false">
        <pkg-ref id="org.reimsgo.provision"/>
    </choice>
    <pkg-ref id="org.reimsgo.provision" version="1.0.0" onConclusion="none">#reims-provision.pkg</pkg-ref>
</installer-gui-script>
`)

	packageInfoXML := []byte(`<?xml version="1.0" encoding="utf-8"?>
<pkg-info format-version="2" identifier="org.reimsgo.provision" version="1.0.0" install-location="/" auth="root">
    <scripts>
        <postinstall file="./postinstall"/>
    </scripts>
</pkg-info>
`)

	return buildXARArchive(distributionXML, packageInfoXML, scriptsGZ)
}

type cpioEntry struct {
	name string
	mode uint32
	data []byte
}

// buildGzippedODCCPIO packs entries into a gzip-compressed POSIX.1-1988 odc
// ("070707") CPIO archive, matching Apple pkgbuild's Scripts/Payload format.
func buildGzippedODCCPIO(entries []cpioEntry) ([]byte, error) {
	var raw bytes.Buffer
	now := uint64(time.Now().UTC().Unix())
	writeEntry := func(ino uint32, mode uint32, nlink uint32, name string, data []byte) {
		nameBytes := append([]byte(name), 0)
		// 76-byte ASCII octal odc header:
		// magic(6) dev(6) ino(6) mode(6) uid(6) gid(6) nlink(6) rdev(6) mtime(11) namesize(6) filesize(11)
		fmt.Fprintf(&raw, "070707%06o%06o%06o%06o%06o%06o%06o%011o%06o%011o",
			0, ino, mode, 0, 0, nlink, 0, now, len(nameBytes), len(data))
		raw.Write(nameBytes)
		raw.Write(data)
	}
	for i, e := range entries {
		nlink := uint32(1)
		if (e.mode & 0o170000) == 0o040000 {
			nlink = 2
		}
		writeEntry(uint32(i+1), e.mode, nlink, e.name, e.data)
	}
	writeEntry(0, 0, 1, "TRAILER!!!", nil)

	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	if _, err := gw.Write(raw.Bytes()); err != nil {
		return nil, err
	}
	if err := gw.Close(); err != nil {
		return nil, err
	}
	return gzBuf.Bytes(), nil
}

// buildXARArchive writes a valid XAR v1 flat package with SHA-1 TOC & file checksums.
func buildXARArchive(distributionXML, packageInfoXML, scriptsGZ []byte) ([]byte, error) {
	// Heap layout:
	// [0..20): SHA-1 checksum of compressed TOC (filled after TOC compression)
	// [20..):  Distribution, PackageInfo, Scripts stored verbatim (octet-stream)
	const cksumSize = 20
	var heap bytes.Buffer
	heap.Write(make([]byte, cksumSize))

	type storedFile struct {
		offset int
		size   int
		sha1   string
	}
	appendHeap := func(data []byte) storedFile {
		off := heap.Len()
		heap.Write(data)
		sum := sha1.Sum(data)
		return storedFile{
			offset: off,
			size:   len(data),
			sha1:   hex.EncodeToString(sum[:]),
		}
	}

	distF := appendHeap(distributionXML)
	pkgInfoF := appendHeap(packageInfoXML)
	scriptsF := appendHeap(scriptsGZ)

	nowStr := time.Now().UTC().Format("2006-01-02T15:04:05Z")
	fileEntryXML := func(id int, name string, f storedFile) string {
		return fmt.Sprintf(`<file id="%d"><name>%s</name><type>file</type><mode>0644</mode><uid>0</uid><gid>0</gid><user>root</user><group>wheel</group><ctime>%s</ctime><mtime>%s</mtime><atime>%s</atime><data><length>%d</length><offset>%d</offset><size>%d</size><encoding style="application/octet-stream"/><extracted-checksum style="sha1">%s</extracted-checksum><archived-checksum style="sha1">%s</archived-checksum></data></file>`,
			id, name, nowStr, nowStr, nowStr, f.size, f.offset, f.size, f.sha1, f.sha1)
	}

	tocXML := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<xar><toc><creation-time>%s</creation-time><checksum style="sha1"><offset>0</offset><size>%d</size></checksum>%s<file id="2"><name>reims-provision.pkg</name><type>directory</type><mode>0755</mode><uid>0</uid><gid>0</gid><user>root</user><group>wheel</group><ctime>%s</ctime><mtime>%s</mtime><atime>%s</atime>%s%s</file></toc></xar>`,
		nowStr, cksumSize,
		fileEntryXML(1, "Distribution", distF),
		nowStr, nowStr, nowStr,
		fileEntryXML(3, "PackageInfo", pkgInfoF),
		fileEntryXML(4, "Scripts", scriptsF),
	)

	var compTOC bytes.Buffer
	zw := zlib.NewWriter(&compTOC)
	if _, err := zw.Write([]byte(tocXML)); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}

	tocSum := sha1.Sum(compTOC.Bytes())
	heapBytes := heap.Bytes()
	copy(heapBytes[0:cksumSize], tocSum[:])

	var out bytes.Buffer
	var hdr [28]byte
	copy(hdr[0:4], "xar!")
	binary.BigEndian.PutUint16(hdr[4:6], 28)
	binary.BigEndian.PutUint16(hdr[6:8], 1)
	binary.BigEndian.PutUint64(hdr[8:16], uint64(compTOC.Len()))
	binary.BigEndian.PutUint64(hdr[16:24], uint64(len(tocXML)))
	binary.BigEndian.PutUint32(hdr[24:28], 1) // SHA-1
	out.Write(hdr[:])
	out.Write(compTOC.Bytes())
	out.Write(heapBytes)
	return out.Bytes(), nil
}
