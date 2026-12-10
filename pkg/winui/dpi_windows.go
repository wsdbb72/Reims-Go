//go:build windows

package winui

import "syscall"

var (
	user32 = syscall.NewLazyDLL("user32.dll")
	gdi32  = syscall.NewLazyDLL("gdi32.dll")

	procGetDpiForWindow       = user32.NewProc("GetDpiForWindow")
	procGetDC                 = user32.NewProc("GetDC")
	procReleaseDC             = user32.NewProc("ReleaseDC")
	procSelectObject          = gdi32.NewProc("SelectObject")
	procDeleteObject          = gdi32.NewProc("DeleteObject")
	procDeleteDC              = gdi32.NewProc("DeleteDC")
	procCreateCompatibleDC    = gdi32.NewProc("CreateCompatibleDC")
	procCreateDIBSection      = gdi32.NewProc("CreateDIBSection")
	procCreateFontIndirectW   = gdi32.NewProc("CreateFontIndirectW")
	procEnumFontFamiliesExW   = gdi32.NewProc("EnumFontFamiliesExW")
	procGetTextExtentExPointW = gdi32.NewProc("GetTextExtentExPointW")
)

// WindowDPI returns the DPI of hwnd, falling back to 96 when unavailable.
func WindowDPI(hwnd uintptr) int32 {
	if hwnd != 0 && procGetDpiForWindow.Find() == nil {
		if d, _, _ := procGetDpiForWindow.Call(hwnd); d >= 96 {
			return int32(d)
		}
	}
	return 96
}
