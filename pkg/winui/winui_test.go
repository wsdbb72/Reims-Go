package winui

import (
	"math"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestScaleAndClampAndColorRef(t *testing.T) {
	if got := ScaleInt(144, 10); got != 15 {
		t.Fatalf("ScaleInt(144, 10) = %d, want 15", got)
	}
	if got := ScaleFloat(192, 12.5); math.Abs(got-25.0) > 1e-9 {
		t.Fatalf("ScaleFloat(192, 12.5) = %v, want 25", got)
	}
	if got := ClampByte(-5); got != 0 {
		t.Fatalf("ClampByte(-5) = %d", got)
	}
	if got := ClampByte(300); got != 255 {
		t.Fatalf("ClampByte(300) = %d", got)
	}
	if got := (Color{R: 0x12, G: 0x34, B: 0x56}).ColorRef(); got != 0x00563412 {
		t.Fatalf("ColorRef = 0x%x, want 0x563412", got)
	}
}

func TestSDFPrimitives(t *testing.T) {
	// Center of 20x10 rounded box (hw=10, hh=5, r=2) has distance -5.
	if got := RoundedBoxSDF(0, 0, 0, 0, 10, 5, 2); math.Abs(got-(-5)) > 1e-6 {
		t.Fatalf("RoundedBoxSDF center = %v, want -5", got)
	}
	// Point 3 units above horizontal segment (0,0)-(10,0).
	if got := SegmentSDF(5, 3, 0, 0, 10, 0); math.Abs(got-3) > 1e-6 {
		t.Fatalf("SegmentSDF = %v, want 3", got)
	}
}

func TestWrapUTF16Rules(t *testing.T) {
	// Fixed-width mock: 10px per UTF-16 code unit.
	fit10 := func(u16 []uint16, maxW int32) int {
		return int(maxW / 10)
	}
	lines := wrapUTF16("hello world test", 80, WrapOptions{MaxLines: 2, Ellipsis: "…"}, fit10)
	if len(lines) != 2 || lines[0] != "hello" || lines[1] != "world…" {
		t.Fatalf("Latin wrap = %#v", lines)
	}

	// KeepRemainderOnLastLine preserves remaining text for DrawTextW ellipsis.
	remLines := wrapUTF16("hello world test", 80, WrapOptions{MaxLines: 2, KeepRemainderOnLastLine: true}, fit10)
	if len(remLines) != 2 || remLines[0] != "hello" || remLines[1] != "world test" {
		t.Fatalf("KeepRemainder wrap = %#v", remLines)
	}

	// CJK closing punctuation avoids landing at line start.
	cjk := wrapUTF16("测试文本。", 40, WrapOptions{AvoidOpeningPunctAtEnd: true}, fit10)
	if len(cjk) != 2 || cjk[0] != "测试文" || cjk[1] != "本。" {
		t.Fatalf("CJK kinsoku wrap = %#v", cjk)
	}

	// Multiple short paragraphs must still honor MaxLines and append Ellipsis
	// without overflowing maxW when the last visible paragraph fills maxW exactly.
	multi := wrapUTF16("12345\n67890\nabcde", 50, WrapOptions{MaxLines: 2, Ellipsis: "…"}, fit10)
	if len(multi) != 2 || multi[0] != "12345" || multi[1] != "6789…" {
		t.Fatalf("multi-paragraph exact-fit MaxLines wrap = %#v", multi)
	}

	// Custom ellipsis wider than maxW must itself be clamped to fit maxW.
	narrow := wrapUTF16("abcd\nefgh\nijkl", 20, WrapOptions{MaxLines: 2, Ellipsis: "..."}, fit10)
	if len(narrow) != 2 || narrow[0] != "ab" || narrow[1] != ".." {
		t.Fatalf("narrow-column ellipsis wrap = %#v", narrow)
	}

	// Custom ellipsis starting with a surrogate pair must not overflow when maxW
	// only fits 1 UTF-16 code unit (must step down to "" instead of bumping to 2).
	surrogateEll := wrapUTF16("a\nb\nc", 10, WrapOptions{MaxLines: 2, Ellipsis: "😀"}, fit10)
	if len(surrogateEll) != 2 || surrogateEll[0] != "a" || surrogateEll[1] != "" {
		t.Fatalf("surrogate-ellipsis 1-unit wrap = %#v", surrogateEll)
	}

	// Closing punctuation pullback after a supplementary-plane emoji (UTF-16
	// surrogate pair) must never split the surrogate pair into U+FFFD.
	surrogate := wrapUTF16("A😀）", 30, WrapOptions{}, fit10)
	for _, line := range surrogate {
		if strings.ContainsRune(line, utf8.RuneError) {
			t.Fatalf("surrogate pair was split into U+FFFD in %#v", surrogate)
		}
	}
	if len(surrogate) != 2 || surrogate[0] != "A" || surrogate[1] != "😀）" {
		t.Fatalf("surrogate + closing punct wrap = %#v", surrogate)
	}
}
