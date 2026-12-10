// Package winui provides low-level DPI scaling, SDF geometry, GDI UTF-16 text
// measurement/wrapping, and premultiplied BGRA DIB surface primitives.
// Product palettes, font preference lists, window discovery, and UI thread
// ownership intentionally remain in callers.
package winui

import (
	"math"
	"strings"
	"unicode/utf16"
)

// Color represents an 8-bit sRGB color without product-specific semantics.
type Color struct {
	R, G, B uint8
}

// ColorRef converts c into a Win32 COLORREF (0x00BBGGRR).
func (c Color) ColorRef() uintptr {
	return uintptr(c.R) | uintptr(c.G)<<8 | uintptr(c.B)<<16
}

// ScaleInt converts logical pixels at 96 DPI into rounded physical pixels.
func ScaleInt(dpi, px int32) int32 {
	if dpi <= 0 {
		dpi = 96
	}
	return (px*dpi + 48) / 96
}

// ScaleFloat converts logical pixels at 96 DPI into physical pixels.
func ScaleFloat(dpi int32, px float64) float64 {
	if dpi <= 0 {
		dpi = 96
	}
	return px * float64(dpi) / 96.0
}

// ClampByte rounds and clamps v into [0, 255].
func ClampByte(v float64) uint8 {
	if v <= 0 {
		return 0
	}
	if v >= 255 {
		return 255
	}
	return uint8(v + 0.5)
}

// Clamp01 clamps v into [0, 1].
func Clamp01(v float64) float64 {
	if v <= 0 {
		return 0
	}
	if v >= 1 {
		return 1
	}
	return v
}

// RoundedBoxSDF evaluates the signed distance from (px, py) to an axis-aligned
// rounded rectangle centered at (cx, cy) with half-extents (hw, hh) and corner radius r.
func RoundedBoxSDF(px, py, cx, cy, hw, hh, r float64) float64 {
	dx := math.Abs(px-cx) - (hw - r)
	dy := math.Abs(py-cy) - (hh - r)
	qx := math.Max(dx, 0)
	qy := math.Max(dy, 0)
	return math.Hypot(qx, qy) + math.Min(math.Max(dx, dy), 0) - r
}

// SegmentSDF evaluates the unsigned Euclidean distance from (px, py) to the
// line segment connecting (ax, ay) and (bx, by).
func SegmentSDF(px, py, ax, ay, bx, by float64) float64 {
	pax, pay := px-ax, py-ay
	bax, bay := bx-ax, by-ay
	denom := bax*bax + bay*bay
	h := 0.0
	if denom > 1e-6 {
		h = Clamp01((pax*bax + pay*bay) / denom)
	}
	return math.Hypot(pax-bax*h, pay-bay*h)
}

// WrapOptions configures line-wrapping truncation and punctuation rules.
type WrapOptions struct {
	MaxLines                int
	KeepRemainderOnLastLine bool
	Ellipsis                string
	AvoidOpeningPunctAtEnd  bool
}

func isASCIIWordU16(u uint16) bool {
	return (u >= 'a' && u <= 'z') || (u >= 'A' && u <= 'Z') || (u >= '0' && u <= '9') || u == '_' || u == '\'' || u == '’'
}

func isClosingPunctU16(u uint16) bool {
	switch u {
	case '.', ',', ';', ':', '?', '!', ')', ']', '}',
		'。', '，', '、', '；', '：', '？', '！', '）', '」', '』', '》', '”', '…',
		// Japanese kinsoku shori (行頭禁則文字)
		'ー', '・', '々', 'ゝ', 'ゞ', 'ヽ', 'ヾ',
		'ぁ', 'ぃ', 'ぅ', 'ぇ', 'ぉ', 'っ', 'ゃ', 'ゅ', 'ょ', 'ゎ',
		'ァ', 'ィ', 'ゥ', 'ェ', 'ォ', 'ッ', 'ャ', 'ュ', 'ョ', 'ヮ':
		return true
	}
	return false
}

func isOpeningPunctU16(u uint16) bool {
	switch u {
	case '(', '[', '{', '（', '「', '『', '《', '“':
		return true
	}
	return false
}

func isHighSurrogate(u uint16) bool {
	return u >= 0xD800 && u <= 0xDBFF
}

func avoidSurrogateSplit(u16 []uint16, cut int) int {
	if cut > 0 && cut < len(u16) && isHighSurrogate(u16[cut-1]) {
		if cut > 1 {
			return cut - 1
		}
		if cut+1 <= len(u16) {
			return cut + 1
		}
	}
	return cut
}

func appendEllipsisWithinWidth(u16 []uint16, ellipsis string, maxW int32, fitFn func(u16 []uint16, maxW int32) int) string {
	for len(u16) > 0 && u16[len(u16)-1] == ' ' {
		u16 = u16[:len(u16)-1]
	}
	if ellipsis == "" {
		return string(utf16.Decode(u16))
	}
	ellU16 := utf16.Encode([]rune(ellipsis))
	combined := make([]uint16, 0, len(u16)+len(ellU16))
	combined = append(combined, u16...)
	combined = append(combined, ellU16...)
	if fitFn(combined, maxW) >= len(combined) {
		return string(utf16.Decode(combined))
	}
	// Trim trailing units from u16 until u16[:k] + ellipsis fits inside maxW
	// without splitting a UTF-16 surrogate pair.
	k := len(u16)
	for k > 0 {
		k--
		if k > 0 && isHighSurrogate(u16[k-1]) {
			k--
		}
		trimmed := u16[:k]
		for len(trimmed) > 0 && trimmed[len(trimmed)-1] == ' ' {
			trimmed = trimmed[:len(trimmed)-1]
		}
		cand := make([]uint16, 0, len(trimmed)+len(ellU16))
		cand = append(cand, trimmed...)
		cand = append(cand, ellU16...)
		if fitFn(cand, maxW) >= len(cand) {
			return string(utf16.Decode(cand))
		}
	}
	fitEll := fitFn(ellU16, maxW)
	if fitEll <= 0 {
		return ""
	}
	if fitEll < len(ellU16) {
		// Step strictly downward on a trailing high surrogate so we never exceed maxW.
		if isHighSurrogate(ellU16[fitEll-1]) {
			fitEll--
		}
		if fitEll <= 0 {
			return ""
		}
		return string(utf16.Decode(ellU16[:fitEll]))
	}
	return ellipsis
}

// wrapUTF16 splits text into visual lines using fitFn (returning how many
// UTF-16 code units fit inside maxW) while respecting MaxLines across all
// paragraphs, surrogate pairs, Latin word boundaries, and CJK punctuation rules.
func wrapUTF16(text string, maxW int32, opts WrapOptions, fitFn func(u16 []uint16, maxW int32) int) []string {
	if text == "" || maxW <= 0 || fitFn == nil {
		return nil
	}
	var paras []string
	for _, raw := range strings.Split(text, "\n") {
		if trimmed := strings.TrimSpace(raw); trimmed != "" {
			paras = append(paras, trimmed)
		}
	}
	var out []string
	for pIdx, para := range paras {
		u16 := utf16.Encode([]rune(para))
		hasMoreParas := pIdx+1 < len(paras)
		for len(u16) > 0 {
			fit := fitFn(u16, maxW)
			if fit >= len(u16) {
				line := string(utf16.Decode(u16))
				if opts.MaxLines > 0 && len(out)+1 >= opts.MaxLines {
					if hasMoreParas {
						if opts.KeepRemainderOnLastLine {
							line = line + " " + strings.Join(paras[pIdx+1:], " ")
						} else if opts.Ellipsis != "" {
							line = appendEllipsisWithinWidth(u16, opts.Ellipsis, maxW, fitFn)
						}
					}
					out = append(out, line)
					return out
				}
				out = append(out, line)
				break
			}
			cut := fit
			if cut <= 0 {
				cut = 1
			}
			cut = avoidSurrogateSplit(u16, cut)
			if cut < len(u16) && u16[cut] != ' ' {
				if (isASCIIWordU16(u16[cut-1]) && isASCIIWordU16(u16[cut])) ||
					(isClosingPunctU16(u16[cut]) && isASCIIWordU16(u16[cut-1])) {
					for i := cut - 1; i > 0; i-- {
						c := u16[i]
						if c == ' ' {
							cut = i
							break
						}
						if c == '/' || c == '\\' || c == '-' || c == '·' || c == '›' || (c > 0x7f && !isHighSurrogate(c)) {
							cut = i + 1
							break
						}
					}
				} else if cut > 1 && isClosingPunctU16(u16[cut]) && (!opts.AvoidOpeningPunctAtEnd || !isOpeningPunctU16(u16[cut-1])) {
					cut--
				} else if opts.AvoidOpeningPunctAtEnd && cut > 1 && isOpeningPunctU16(u16[cut-1]) {
					cut--
				}
			}
			// Re-verify surrogate pair integrity after punctuation/word boundary adjustments.
			cut = avoidSurrogateSplit(u16, cut)
			if opts.MaxLines > 0 && opts.KeepRemainderOnLastLine && len(out)+1 >= opts.MaxLines {
				rem := string(utf16.Decode(u16))
				if hasMoreParas {
					rem = rem + " " + strings.Join(paras[pIdx+1:], " ")
				}
				out = append(out, rem)
				return out
			}
			lineU16 := u16[:cut]
			u16 = u16[cut:]
			for len(u16) > 0 && u16[0] == ' ' {
				u16 = u16[1:]
			}
			if opts.MaxLines > 0 && len(out)+1 >= opts.MaxLines && (len(u16) > 0 || hasMoreParas) {
				out = append(out, appendEllipsisWithinWidth(lineU16, opts.Ellipsis, maxW, fitFn))
				return out
			}
			line := strings.TrimRight(string(utf16.Decode(lineU16)), " ")
			out = append(out, line)
		}
	}
	return out
}
