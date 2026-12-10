//go:build windows

package winui

import "unsafe"

type bitmapInfoHeader struct {
	size          uint32
	width         int32
	height        int32
	planes        uint16
	bitCount      uint16
	compression   uint32
	sizeImage     uint32
	xPelsPerMeter int32
	yPelsPerMeter int32
	clrUsed       uint32
	clrImportant  uint32
}

// DIBSurface owns a reusable top-down 32-bit premultiplied BGRA GDI DIB section
// for layered-window compositing or grayscale text scratchpads.
type DIBSurface struct {
	hdc  uintptr
	hbmp uintptr
	old  uintptr
	bits []byte
	w, h int32
}

func (s *DIBSurface) HDC() uintptr  { return s.hdc }
func (s *DIBSurface) Width() int32  { return s.w }
func (s *DIBSurface) Height() int32 { return s.h }
func (s *DIBSurface) Bits() []byte  { return s.bits }

// Ensure allocates or reuses a top-down w x h 32-bit BGRA DIB section.
func (s *DIBSurface) Ensure(screenDC uintptr, w, h int32) bool {
	if w <= 0 || h <= 0 {
		return false
	}
	if s.hdc != 0 && s.w == w && s.h == h && len(s.bits) == int(w)*int(h)*4 {
		return true
	}
	s.Release()
	memDC, _, _ := procCreateCompatibleDC.Call(screenDC)
	if memDC == 0 {
		return false
	}
	bmi := bitmapInfoHeader{
		size:     uint32(unsafe.Sizeof(bitmapInfoHeader{})),
		width:    w,
		height:   -h, // top-down DIB
		planes:   1,
		bitCount: 32,
	}
	var ptr unsafe.Pointer
	hbmp, _, _ := procCreateDIBSection.Call(memDC, uintptr(unsafe.Pointer(&bmi)), 0, uintptr(unsafe.Pointer(&ptr)), 0, 0)
	if hbmp == 0 || ptr == nil {
		_, _, _ = procDeleteDC.Call(memDC)
		return false
	}
	old, _, _ := procSelectObject.Call(memDC, hbmp)
	if old == 0 || old == ^uintptr(0) {
		_, _, _ = procDeleteObject.Call(hbmp)
		_, _, _ = procDeleteDC.Call(memDC)
		return false
	}
	s.hdc = memDC
	s.hbmp = hbmp
	s.old = old
	s.w = w
	s.h = h
	s.bits = unsafe.Slice((*byte)(ptr), int(w)*int(h)*4)
	return true
}

// Clear zeroes all pixels in the DIB backing buffer.
func (s *DIBSurface) Clear() {
	clear(s.bits)
}

// Release frees the GDI bitmap and compatible DC owned by s.
func (s *DIBSurface) Release() {
	if s.hdc != 0 {
		if s.old != 0 {
			_, _, _ = procSelectObject.Call(s.hdc, s.old)
		}
		if s.hbmp != 0 {
			_, _, _ = procDeleteObject.Call(s.hbmp)
		}
		_, _, _ = procDeleteDC.Call(s.hdc)
	}
	s.hdc = 0
	s.hbmp = 0
	s.old = 0
	s.bits = nil
	s.w = 0
	s.h = 0
}

// BlendPixel composites straight (c, alpha) over the premultiplied BGRA pixel at (x, y).
func (s *DIBSurface) BlendPixel(x, y int, c Color, alpha float64) {
	if x < 0 || y < 0 || x >= int(s.w) || y >= int(s.h) || alpha <= 0.001 {
		return
	}
	if alpha > 1 {
		alpha = 1
	}
	i := (y*int(s.w) + x) * 4
	inv := 1.0 - alpha
	sb := float64(c.B) * alpha
	sg := float64(c.G) * alpha
	sr := float64(c.R) * alpha
	sa := 255.0 * alpha

	db := float64(s.bits[i])
	dg := float64(s.bits[i+1])
	dr := float64(s.bits[i+2])
	da := float64(s.bits[i+3])

	aOut := ClampByte(sa + da*inv)
	bOut := ClampByte(sb + db*inv)
	gOut := ClampByte(sg + dg*inv)
	rOut := ClampByte(sr + dr*inv)
	if bOut > aOut {
		bOut = aOut
	}
	if gOut > aOut {
		gOut = aOut
	}
	if rOut > aOut {
		rOut = aOut
	}
	s.bits[i] = bOut
	s.bits[i+1] = gOut
	s.bits[i+2] = rOut
	s.bits[i+3] = aOut
}
