//go:build windows

package winui

import (
	"math"
	"sync"
	"syscall"
	"unicode/utf16"
	"unsafe"
)

const (
	// FontQualityAntialiased requests GDI ANTIALIASED_QUALITY (4) for grayscale
	// glyph coverage onto premultiplied layered windows.
	FontQualityAntialiased byte = 4
	// FontQualityClearType requests GDI CLEARTYPE_QUALITY (5) for opaque dialogs.
	FontQualityClearType byte = 5
)

type logFontW struct {
	height, width, escapement, orientation, weight int32
	italic, underline, strikeOut, charSet          byte
	outPrecision, clipPrecision, quality, pitchFam byte
	face                                           [32]uint16
}

type gdiSize struct{ cx, cy int32 }

var (
	fontEnumMu   sync.Mutex
	fontProbeHit bool
	fontEnumProc = syscall.NewCallback(func(lpelfe, lpntme, fontType, lparam uintptr) uintptr {
		fontProbeHit = true
		return 0
	})
)

func setLogFontFace(lf *logFontW, name string) {
	for i := range lf.face {
		lf.face[i] = 0
	}
	for i, ch := range name {
		if i >= len(lf.face)-1 {
			break
		}
		lf.face[i] = uint16(ch)
	}
}

// HasFontFamily reports whether name is installed on the system using dc
// (or the desktop DC when dc == 0).
func HasFontFamily(dc uintptr, name string) bool {
	if name == "" {
		return false
	}
	releaseDC := false
	if dc == 0 {
		dc, _, _ = procGetDC.Call(0)
		if dc == 0 {
			return false
		}
		releaseDC = true
	}
	if releaseDC {
		defer procReleaseDC.Call(0, dc)
	}
	fontEnumMu.Lock()
	defer fontEnumMu.Unlock()
	var lf logFontW
	lf.charSet = 1 // DEFAULT_CHARSET
	setLogFontFace(&lf, name)
	fontProbeHit = false
	_, _, _ = procEnumFontFamiliesExW.Call(dc, uintptr(unsafe.Pointer(&lf)), fontEnumProc, 0, 0)
	return fontProbeHit
}

// PickFontFamily returns the first installed family from candidates, or
// fallback if none match.
func PickFontFamily(dc uintptr, candidates []string, fallback string) string {
	for _, f := range candidates {
		if HasFontFamily(dc, f) {
			return f
		}
	}
	return fallback
}

// CreateFont creates a Win32 HFONT for face scaled to dpi with the given
// weight and GDI quality flag.
func CreateFont(face string, px float64, dpi, weight int32, quality byte) uintptr {
	if dpi <= 0 {
		dpi = 96
	}
	var lf logFontW
	lf.height = -max(int32(1), int32(math.Round(px*float64(dpi)/96.0)))
	lf.weight = weight
	lf.charSet = 1 // DEFAULT_CHARSET
	lf.quality = quality
	setLogFontFace(&lf, face)
	h, _, _ := procCreateFontIndirectW.Call(uintptr(unsafe.Pointer(&lf)))
	return h
}

// MeasureTextWidth returns the pixel advance width of text rendered with font
// in dc using GetTextExtentExPointW.
func MeasureTextWidth(dc, font uintptr, text string) int32 {
	if text == "" || dc == 0 || font == 0 {
		return 0
	}
	old, _, _ := procSelectObject.Call(dc, font)
	defer procSelectObject.Call(dc, old)
	u16 := utf16.Encode([]rune(text))
	if len(u16) == 0 {
		return 0
	}
	var sz gdiSize
	var fit int32
	_, _, _ = procGetTextExtentExPointW.Call(
		dc,
		uintptr(unsafe.Pointer(&u16[0])),
		uintptr(len(u16)),
		0x7fffffff,
		uintptr(unsafe.Pointer(&fit)),
		0,
		uintptr(unsafe.Pointer(&sz)),
	)
	return sz.cx
}

// WrapLines splits text into visual lines fitting within maxW pixels using GDI
// font metrics on dc.
func WrapLines(dc, font uintptr, text string, maxW int32, opts WrapOptions) []string {
	if text == "" || maxW <= 0 || dc == 0 || font == 0 {
		return nil
	}
	old, _, _ := procSelectObject.Call(dc, font)
	defer procSelectObject.Call(dc, old)
	return wrapUTF16(text, maxW, opts, func(u16 []uint16, limit int32) int {
		var fit int32
		var sz gdiSize
		_, _, _ = procGetTextExtentExPointW.Call(
			dc,
			uintptr(unsafe.Pointer(&u16[0])),
			uintptr(len(u16)),
			uintptr(limit),
			uintptr(unsafe.Pointer(&fit)),
			0,
			uintptr(unsafe.Pointer(&sz)),
		)
		return int(fit)
	})
}
