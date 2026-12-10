package installer

import (
	"bytes"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha512"
	"encoding/binary"
	"fmt"
	"strings"
)

// deriveMacOSShadowHashBPlist derives Apple's SALTED-SHA512-PBKDF2 ShadowHashData
// binary property list (bplist00). Plaintext password is only used in memory.
func deriveMacOSShadowHashBPlist(password string, iterations int) ([]byte, error) {
	salt := make([]byte, provisionPBKDF2SaltLen)
	if _, err := rand.Read(salt); err != nil {
		return nil, fmt.Errorf("generate PBKDF2 salt: %w", err)
	}
	entropy, err := pbkdf2.Key(sha512.New, password, salt, iterations, provisionPBKDF2KeyLen)
	if err != nil {
		return nil, fmt.Errorf("derive PBKDF2-SHA512 key: %w", err)
	}
	return encodeShadowHashBPlist(entropy, salt, iterations)
}

// encodeShadowHashBPlist encodes the exact Apple bplist00 binary property list
// for {"SALTED-SHA512-PBKDF2": {"entropy": <data>, "iterations": <int>, "salt": <data>}}.
func encodeShadowHashBPlist(entropy, salt []byte, iterations int) ([]byte, error) {
	if len(entropy) != provisionPBKDF2KeyLen {
		return nil, fmt.Errorf("invalid entropy length %d (want %d)", len(entropy), provisionPBKDF2KeyLen)
	}
	if len(salt) != provisionPBKDF2SaltLen {
		return nil, fmt.Errorf("invalid salt length %d (want %d)", len(salt), provisionPBKDF2SaltLen)
	}
	if iterations <= 0 || iterations > 0x7fffffff {
		return nil, fmt.Errorf("invalid PBKDF2 iterations %d", iterations)
	}

	var buf bytes.Buffer
	buf.WriteString("bplist00")

	var offsets [9]uint16
	record := func(idx int) {
		offsets[idx] = uint16(buf.Len())
	}
	writeCounted := func(base byte, n int) {
		if n < 15 {
			buf.WriteByte(base | byte(n))
			return
		}
		buf.WriteByte(base | 0x0F)
		switch {
		case n <= 0xFF:
			buf.WriteByte(0x10)
			buf.WriteByte(byte(n))
		case n <= 0xFFFF:
			buf.WriteByte(0x11)
			var b [2]byte
			binary.BigEndian.PutUint16(b[:], uint16(n))
			buf.Write(b[:])
		default:
			buf.WriteByte(0x12)
			var b [4]byte
			binary.BigEndian.PutUint32(b[:], uint32(n))
			buf.Write(b[:])
		}
	}
	writeASCII := func(idx int, s string) {
		record(idx)
		writeCounted(0x50, len(s))
		buf.WriteString(s)
	}
	writeData := func(idx int, d []byte) {
		record(idx)
		writeCounted(0x40, len(d))
		buf.Write(d)
	}

	// Object 0: root dict { obj[1]: obj[2] }
	record(0)
	buf.Write([]byte{0xD1, 1, 2})

	// Object 1: "SALTED-SHA512-PBKDF2"
	writeASCII(1, "SALTED-SHA512-PBKDF2")

	// Object 2: inner dict { obj[3]: obj[4], obj[5]: obj[6], obj[7]: obj[8] }
	record(2)
	buf.Write([]byte{0xD3, 3, 5, 7, 4, 6, 8})

	// Object 3 & 4: "entropy" -> 128-byte data
	writeASCII(3, "entropy")
	writeData(4, entropy)

	// Object 5 & 6: "iterations" -> 4-byte unsigned big-endian int
	writeASCII(5, "iterations")
	record(6)
	buf.WriteByte(0x12)
	var iterBuf [4]byte
	binary.BigEndian.PutUint32(iterBuf[:], uint32(iterations))
	buf.Write(iterBuf[:])

	// Object 7 & 8: "salt" -> 32-byte data
	writeASCII(7, "salt")
	writeData(8, salt)

	offsetTableOffset := uint64(buf.Len())
	for _, off := range offsets {
		var ob [2]byte
		binary.BigEndian.PutUint16(ob[:], off)
		buf.Write(ob[:])
	}

	// 32-byte bplist00 trailer
	var trailer [32]byte
	trailer[6] = 2 // offsetIntSize = 2 bytes
	trailer[7] = 1 // objectRefSize = 1 byte
	binary.BigEndian.PutUint64(trailer[8:16], uint64(len(offsets)))
	binary.BigEndian.PutUint64(trailer[16:24], 0) // topObject = 0
	binary.BigEndian.PutUint64(trailer[24:32], offsetTableOffset)
	buf.Write(trailer[:])
	return buf.Bytes(), nil
}

func newUpperUUIDv4() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return strings.ToUpper(fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])), nil
}
