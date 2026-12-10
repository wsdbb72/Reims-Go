//go:build !windows

package winui

const (
	FontQualityAntialiased byte = 4
	FontQualityClearType   byte = 5
)

func WindowDPI(uintptr) int32                                         { return 96 }
func HasFontFamily(uintptr, string) bool                              { return false }
func PickFontFamily(_ uintptr, _ []string, fallback string) string    { return fallback }
func CreateFont(string, float64, int32, int32, byte) uintptr          { return 0 }
func MeasureTextWidth(uintptr, uintptr, string) int32                 { return 0 }
func WrapLines(uintptr, uintptr, string, int32, WrapOptions) []string { return nil }

type DIBSurface struct{}

func (*DIBSurface) HDC() uintptr                     { return 0 }
func (*DIBSurface) Width() int32                     { return 0 }
func (*DIBSurface) Height() int32                    { return 0 }
func (*DIBSurface) Bits() []byte                     { return nil }
func (*DIBSurface) Ensure(uintptr, int32, int32) bool { return false }
func (*DIBSurface) Clear()                           {}
func (*DIBSurface) Release()                         {}
func (*DIBSurface) BlendPixel(int, int, Color, float64) {}
