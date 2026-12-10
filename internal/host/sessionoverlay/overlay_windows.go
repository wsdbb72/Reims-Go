//go:build windows

package sessionoverlay

import (
	"fmt"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"github.com/Nwflower/reims-go/internal/host"
)

const (
	wmDestroy        = 0x0002
	wmQuit           = 0x0012
	pmRemove         = 0x0001
	wmPaint          = 0x000F
	wmClose          = 0x0010
	wmEraseBkgnd     = 0x0014
	wmSetCursor      = 0x0020
	wmMouseAct       = 0x0021
	wmTimer          = 0x0113
	wmMouseMove      = 0x0200
	wmLButtonDown    = 0x0201
	wmLButtonUp      = 0x0202
	wmRButtonDown    = 0x0204
	wmRButtonUp      = 0x0205
	wmMButtonDown    = 0x0207
	wmMButtonUp      = 0x0208
	wmMouseWheel     = 0x020A
	wmXButtonDown    = 0x020B
	wmXButtonUp      = 0x020C
	wmMouseHWheel    = 0x020E
	wmCaptureChanged = 0x0215
	wmMouseLeave     = 0x02A3
	wmDPIChanged     = 0x02E0

	wmSyncState   = 0x8003
	wmLockedClick = 0x8004
	wmOwnerEvent  = 0x8005

	maNoActivate = 3
	idcArrow     = 32512
	idcHand      = 32649

	wsPopup         = 0x80000000
	wsClipSibs      = 0x04000000
	wsExTopmost     = 0x00000008
	wsExTransparent = 0x00000020
	wsExToolWin     = 0x00000080
	wsExLayered     = 0x00080000
	wsExNoAct       = 0x08000000

	gwHwndPrev    = 3
	gwOwner       = 4
	hwndTopmost   = ^uintptr(0)
	hwndNoTopmost = ^uintptr(1)

	lwaAlpha      = 0x00000002
	ulwAlpha      = 0x00000002
	acSrcOver     = 0x00
	acSrcAlpha    = 0x01
	swpNoSize     = 0x0001
	swpNoMove     = 0x0002
	swpNoZOrder   = 0x0004
	swpNoActivate = 0x0010
	swpShowWindow = 0x0040
	swpNoOwnerZ   = 0x0200
	swHide        = 0
	tmeLeave      = 0x00000002

	dtLeft        = 0x00000000
	dtCenter      = 0x00000001
	dtVCenter     = 0x00000004
	dtSingleLine  = 0x00000020
	dtNoPrefix    = 0x00000800
	dtEndEllipsis = 0x00008000
	transparent   = 1

	spiGetClientAreaAnimation = 0x1042

	eventSystemForeground    = 0x0003
	eventSystemMoveSizeEnd   = 0x000B
	eventSystemMinimizeStart = 0x0016
	eventSystemMinimizeEnd   = 0x0017
	eventObjectShow          = 0x8002
	eventObjectLocation      = 0x800B

	timerSyncID     = 1
	timerFastMs     = 16
	timerDiscoverMs = 40
	timerBreathMs   = 100
	timerIdleMs     = 120
	tooltipHoverDur = 260 * time.Millisecond
)

var (
	user32   = syscall.NewLazyDLL("user32.dll")
	gdi32    = syscall.NewLazyDLL("gdi32.dll")
	kernel32 = syscall.NewLazyDLL("kernel32.dll")

	procRegisterClassExW      = user32.NewProc("RegisterClassExW")
	procCreateWindowExW       = user32.NewProc("CreateWindowExW")
	procDestroyWindow         = user32.NewProc("DestroyWindow")
	procDefWindowProcW        = user32.NewProc("DefWindowProcW")
	procGetMessageW           = user32.NewProc("GetMessageW")
	procPeekMessageW          = user32.NewProc("PeekMessageW")
	procTranslateMessage      = user32.NewProc("TranslateMessage")
	procDispatchMessageW      = user32.NewProc("DispatchMessageW")
	procPostMessageW          = user32.NewProc("PostMessageW")
	procPostQuitMessage       = user32.NewProc("PostQuitMessage")
	procBeginPaint            = user32.NewProc("BeginPaint")
	procEndPaint              = user32.NewProc("EndPaint")
	procDrawTextW             = user32.NewProc("DrawTextW")
	procSetTimer              = user32.NewProc("SetTimer")
	procKillTimer             = user32.NewProc("KillTimer")
	procShowWindow            = user32.NewProc("ShowWindow")
	procSetWindowPos          = user32.NewProc("SetWindowPos")
	procSetLayeredAttr        = user32.NewProc("SetLayeredWindowAttributes")
	procUpdateLayeredWindow   = user32.NewProc("UpdateLayeredWindow")
	procIsWindow              = user32.NewProc("IsWindow")
	procIsWindowVisible       = user32.NewProc("IsWindowVisible")
	procIsIconic              = user32.NewProc("IsIconic")
	procGetClientRect         = user32.NewProc("GetClientRect")
	procClientToScreen        = user32.NewProc("ClientToScreen")
	procGetCursorPos          = user32.NewProc("GetCursorPos")
	procEnumWindows           = user32.NewProc("EnumWindows")
	procGetForegroundWindow   = user32.NewProc("GetForegroundWindow")
	procGetWindow             = user32.NewProc("GetWindow")
	procGetWindowPID          = user32.NewProc("GetWindowThreadProcessId")
	procGetClassNameW         = user32.NewProc("GetClassNameW")
	procGetWindowLongPtr      = user32.NewProc("GetWindowLongPtrW")
	procSetWindowLongPtr      = user32.NewProc("SetWindowLongPtrW")
	procGetDpiForWindow       = user32.NewProc("GetDpiForWindow")
	procLoadCursorW           = user32.NewProc("LoadCursorW")
	procSetCursor             = user32.NewProc("SetCursor")
	procSetCapture            = user32.NewProc("SetCapture")
	procReleaseCapture        = user32.NewProc("ReleaseCapture")
	procTrackMouseEvent       = user32.NewProc("TrackMouseEvent")
	procGetDC                 = user32.NewProc("GetDC")
	procReleaseDC             = user32.NewProc("ReleaseDC")
	procSystemParametersInfoW = user32.NewProc("SystemParametersInfoW")
	procSetWinEventHook       = user32.NewProc("SetWinEventHook")
	procUnhookWinEvent        = user32.NewProc("UnhookWinEvent")

	procGetModuleHandleW = kernel32.NewProc("GetModuleHandleW")

	procCreateCompatibleDC    = gdi32.NewProc("CreateCompatibleDC")
	procDeleteDC              = gdi32.NewProc("DeleteDC")
	procCreateDIBSection      = gdi32.NewProc("CreateDIBSection")
	procCreateFontIndirectW   = gdi32.NewProc("CreateFontIndirectW")
	procEnumFontFamiliesExW   = gdi32.NewProc("EnumFontFamiliesExW")
	procGetTextExtentExPointW = gdi32.NewProc("GetTextExtentExPointW")
	procSelectObject          = gdi32.NewProc("SelectObject")
	procDeleteObject          = gdi32.NewProc("DeleteObject")
	procSetBkMode             = gdi32.NewProc("SetBkMode")
	procSetTextColor          = gdi32.NewProc("SetTextColor")
	procGdiFlush              = gdi32.NewProc("GdiFlush")

	classOnce       sync.Once
	className       string
	tipClassName    string
	shieldClassName string
	classSeq        atomic.Uint64

	hwndMapMu     sync.RWMutex
	hwndToEnt     = map[uintptr]*entry{}
	shieldToEnt   = map[uintptr]*entry{}
	winEventMu    sync.Mutex
	winEventHooks = map[uintptr]func(event uint32, hwnd uintptr, idObject, idChild int32){}

	wndProcCB       = syscall.NewCallback(overlayWndProc)
	passiveWndCB    = syscall.NewCallback(passiveWndProc)
	shieldWndProcCB = syscall.NewCallback(shieldWndProc)
	winEventCB      = syscall.NewCallback(winEventHookProc)
)

type winPoint struct{ X, Y int32 }
type winSize struct{ CX, CY int32 }
type winRect struct{ Left, Top, Right, Bottom int32 }

type blendFunction struct {
	BlendOp             byte
	BlendFlags          byte
	SourceConstantAlpha byte
	AlphaFormat         byte
}

type trackMouseStruct struct {
	CbSize      uint32
	DwFlags     uint32
	HwndTrack   uintptr
	DwHoverTime uint32
}

type wndClassExW struct {
	CbSize        uint32
	Style         uint32
	LpfnWndProc   uintptr
	CbClsExtra    int32
	CbWndExtra    int32
	HInstance     uintptr
	HIcon         uintptr
	HCursor       uintptr
	HbrBackground uintptr
	LpszMenuName  *uint16
	LpszClassName *uint16
	HIconSm       uintptr
}

type paintStruct struct {
	HDC         uintptr
	FErase      int32
	RcPaint     winRect
	FRestore    int32
	FIncUpdate  int32
	RgbReserved [32]byte
}

type winMsg struct {
	HWnd    uintptr
	Message uint32
	WParam  uintptr
	LParam  uintptr
	Time    uint32
	Pt      winPoint
	Private uint32
}

type entry struct {
	mgr *Manager

	mu     sync.Mutex
	state  State
	hwnd   uintptr
	closed bool
	done   chan struct{}

	// UI-thread-only fields (accessed exclusively on entry.run()'s OS thread).
	hwndSelf      uintptr
	tipHwnd       uintptr
	shieldHwnd    uintptr
	owner         uintptr
	hookPID       uint32
	unhookEvents  func()
	unhookFG      func()
	visible       bool
	tipVisible    bool
	tipText       string
	tipTargetZone hitZone
	tipHoverSince time.Time
	shieldVisible bool
	shieldRect    winRect

	clientOrigin winPoint
	clientW      int32
	clientH      int32
	dpi          int32
	layout       islandLayout
	pillScreenX  int32
	pillScreenY  int32
	lastWinX     int32
	lastWinY     int32
	lastCanvasW  int32
	lastCanvasH  int32
	statusLines  []string

	ctrl              *islandController
	dw                dwriteEngine
	canvas            dibSurface
	baseCache         islandBaseCache
	scratch           dibSurface
	tipCanvas         dibSurface
	measureValid      bool
	measureState      State
	measureDPI        int32
	measureClientW    int32
	cachedTitleW      int32
	cachedStatusCnt   int
	cachedStatusLines []string
	trackingMouse     bool
	timerMs           uint32
	lastPrefCheck     time.Time
	ownerEvtPost      atomic.Bool
}

func (e *entry) isDone() bool {
	select {
	case <-e.done:
		return true
	default:
		return false
	}
}

func (m *Manager) upsertPlatform(state State) {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	e, ok := m.items[state.VMKey]
	if ok && !e.isDone() {
		e.mu.Lock()
		e.state = state
		hwnd := e.hwnd
		e.mu.Unlock()
		m.mu.Unlock()
		if hwnd != 0 {
			_, _, _ = procPostMessageW.Call(hwnd, wmSyncState, 0, 0)
		}
		return
	}
	if ok {
		delete(m.items, state.VMKey)
	}
	e = &entry{mgr: m, state: state, done: make(chan struct{})}
	m.items[state.VMKey] = e
	m.mu.Unlock()
	go e.run()
}

func (m *Manager) removePlatform(vmKey string) {
	m.mu.Lock()
	e, ok := m.items[vmKey]
	delete(m.items, vmKey)
	m.mu.Unlock()
	if ok {
		e.close()
	}
}

func (m *Manager) closePlatform() {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	m.closed = true
	list := make([]*entry, 0, len(m.items))
	for _, e := range m.items {
		list = append(list, e)
	}
	m.items = map[string]*entry{}
	m.mu.Unlock()
	for _, e := range list {
		e.close()
	}
}

func (e *entry) close() {
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return
	}
	e.closed = true
	hwnd := e.hwnd
	e.mu.Unlock()
	if hwnd != 0 {
		_, _, _ = procPostMessageW.Call(hwnd, wmClose, 0, 0)
	}
	<-e.done
}

func ensureOverlayClass() (string, string, string, uintptr) {
	hInst, _, _ := procGetModuleHandleW.Call(0)
	classOnce.Do(func() {
		seq := classSeq.Add(1)
		hArrow, _, _ := procLoadCursorW.Call(0, idcArrow)

		reg := func(name string, proc uintptr) {
			ptr, _ := syscall.UTF16PtrFromString(name)
			wc := wndClassExW{
				LpfnWndProc:   proc,
				HInstance:     hInst,
				HCursor:       hArrow,
				LpszClassName: ptr,
			}
			wc.CbSize = uint32(unsafe.Sizeof(wc))
			_, _, _ = procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))
		}

		className = fmt.Sprintf("ReimsGoAgentSessionIsland_%d", seq)
		tipClassName = fmt.Sprintf("ReimsGoAgentSessionTip_%d", seq)
		shieldClassName = fmt.Sprintf("ReimsGoAgentInputShield_%d", seq)

		reg(className, wndProcCB)
		reg(tipClassName, passiveWndCB)
		reg(shieldClassName, shieldWndProcCB)
	})
	return className, tipClassName, shieldClassName, hInst
}

func windowsReducedMotion() bool {
	var anim int32 = 1
	ok, _, _ := procSystemParametersInfoW.Call(spiGetClientAreaAnimation, 0, uintptr(unsafe.Pointer(&anim)), 0)
	return ok != 0 && anim == 0
}

func queryWindowDPI(hwnd uintptr) int32 {
	if hwnd != 0 && procGetDpiForWindow.Find() == nil {
		if d, _, _ := procGetDpiForWindow.Call(hwnd); d >= 96 {
			return int32(d)
		}
	}
	return 96
}

func winEventHookProc(hook, event, hwnd, idObject, idChild, thread, ms uintptr) uintptr {
	winEventMu.Lock()
	fn := winEventHooks[hook]
	winEventMu.Unlock()
	if fn != nil {
		fn(uint32(event), hwnd, int32(idObject), int32(idChild))
	}
	return 0
}

func registerWinEventHook(minEvent, maxEvent, pid uint32, fn func(event uint32, hwnd uintptr, idObject, idChild int32)) func() {
	h, _, _ := procSetWinEventHook.Call(
		uintptr(minEvent),
		uintptr(maxEvent),
		0,
		winEventCB,
		uintptr(pid),
		0,
		0, // WINEVENT_OUTOFCONTEXT
	)
	if h == 0 {
		return func() {}
	}
	winEventMu.Lock()
	winEventHooks[h] = fn
	winEventMu.Unlock()
	return func() {
		_, _, _ = procUnhookWinEvent.Call(h)
		winEventMu.Lock()
		delete(winEventHooks, h)
		winEventMu.Unlock()
	}
}

func (e *entry) run() {
	defer close(e.done)
	defer func() {
		// Remove this entry if its window thread exited early (for example if
		// CreateWindowExW returned 0) so a subsequent Upsert can recreate it.
		if e.mgr == nil {
			return
		}
		e.mu.Lock()
		vmKey := e.state.VMKey
		e.mu.Unlock()
		if vmKey == "" {
			return
		}
		e.mgr.mu.Lock()
		if e.mgr.items[vmKey] == e {
			delete(e.mgr.items, vmKey)
		}
		e.mgr.mu.Unlock()
	}()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	cls, tipCls, shieldCls, hInst := ensureOverlayClass()
	clsPtr, _ := syscall.UTF16PtrFromString(cls)
	titlePtr, _ := syscall.UTF16PtrFromString("Reims-Go Agent Session")

	hwnd, _, _ := procCreateWindowExW.Call(
		wsExLayered|wsExToolWin|wsExNoAct,
		uintptr(unsafe.Pointer(clsPtr)),
		uintptr(unsafe.Pointer(titlePtr)),
		wsPopup|wsClipSibs,
		0, 0, 1, 1,
		0, 0, hInst, 0,
	)
	if hwnd == 0 {
		return
	}

	// Mini matte-obsidian tooltip window for compact quick-action buttons.
	tClsPtr, _ := syscall.UTF16PtrFromString(tipCls)
	tTitlePtr, _ := syscall.UTF16PtrFromString("Reims-Go Session Tip")
	tipHwnd, _, _ := procCreateWindowExW.Call(
		wsExLayered|wsExTransparent|wsExToolWin|wsExNoAct,
		uintptr(unsafe.Pointer(tClsPtr)),
		uintptr(unsafe.Pointer(tTitlePtr)),
		wsPopup|wsClipSibs,
		0, 0, 1, 1,
		0, 0, hInst, 0,
	)

	// Transparent client-area mouse shield (1/255 alpha: visually invisible,
	// hit-testable by DWM so QEMU receives zero mouse move/click/wheel while
	// the Windows host cursor stays free to move and click the HUD above it).
	sClsPtr, _ := syscall.UTF16PtrFromString(shieldCls)
	sTitlePtr, _ := syscall.UTF16PtrFromString("Reims-Go Input Shield")
	shieldHwnd, _, _ := procCreateWindowExW.Call(
		wsExLayered|wsExToolWin|wsExNoAct,
		uintptr(unsafe.Pointer(sClsPtr)),
		uintptr(unsafe.Pointer(sTitlePtr)),
		wsPopup|wsClipSibs,
		0, 0, 1, 1,
		0, 0, hInst, 0,
	)
	if shieldHwnd != 0 {
		_, _, _ = procSetLayeredAttr.Call(shieldHwnd, 0, 1, lwaAlpha)
	}

	now := time.Now()
	e.hwndSelf = hwnd
	e.tipHwnd = tipHwnd
	e.shieldHwnd = shieldHwnd
	e.dpi = 96
	e.ctrl = newIslandController(now, windowsReducedMotion())
	e.lastPrefCheck = now
	e.unhookFG = registerWinEventHook(eventSystemForeground, eventSystemForeground, 0,
		func(event uint32, targetHwnd uintptr, idObject, idChild int32) {
			if targetHwnd != 0 && !e.isOverlayWindow(targetHwnd) {
				if e.ownerEvtPost.CompareAndSwap(false, true) {
					_, _, _ = procPostMessageW.Call(hwnd, wmOwnerEvent, 0, 0)
				}
			}
		})

	hwndMapMu.Lock()
	hwndToEnt[hwnd] = e
	if shieldHwnd != 0 {
		shieldToEnt[shieldHwnd] = e
	}
	hwndMapMu.Unlock()
	defer func() {
		if e.unhookFG != nil {
			e.unhookFG()
			e.unhookFG = nil
		}
		if e.unhookEvents != nil {
			e.unhookEvents()
			e.unhookEvents = nil
		}
		e.dw.release()
		e.baseCache.release()
		e.canvas.release()
		e.scratch.release()
		e.tipCanvas.release()
		hwndMapMu.Lock()
		delete(hwndToEnt, hwnd)
		if shieldHwnd != 0 {
			delete(shieldToEnt, shieldHwnd)
		}
		hwndMapMu.Unlock()
	}()

	e.mu.Lock()
	e.hwnd = hwnd
	initState := e.state
	alreadyClosed := e.closed
	e.mu.Unlock()
	if alreadyClosed {
		e.destroyAuxWindows()
		_, _, _ = procDestroyWindow.Call(hwnd)
		// Drain WM_QUIT posted synchronously by overlayWndProc(WM_DESTROY) so
		// UnlockOSThread never returns a poisoned OS thread to Go's M pool.
		var qmsg winMsg
		_, _, _ = procPeekMessageW.Call(uintptr(unsafe.Pointer(&qmsg)), 0, wmQuit, wmQuit, pmRemove)
		return
	}

	e.ctrl.onStateUpdate(initState, now)
	e.setTimerCadence(hwnd, timerFastMs)
	e.syncAndRender(hwnd, now, true)

	var msg winMsg
	for {
		r, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&msg)), 0, 0, 0)
		if int32(r) <= 0 {
			break
		}
		_, _, _ = procTranslateMessage.Call(uintptr(unsafe.Pointer(&msg)))
		_, _, _ = procDispatchMessageW.Call(uintptr(unsafe.Pointer(&msg)))
	}
}

func (e *entry) destroyAuxWindows() {
	if e.unhookFG != nil {
		e.unhookFG()
		e.unhookFG = nil
	}
	if e.unhookEvents != nil {
		e.unhookEvents()
		e.unhookEvents = nil
	}
	if e.tipHwnd != 0 {
		e.setOwnedBy(e.tipHwnd, 0)
		_, _, _ = procDestroyWindow.Call(e.tipHwnd)
		e.tipHwnd = 0
	}
	if e.shieldHwnd != 0 {
		e.setOwnedBy(e.shieldHwnd, 0)
		_, _, _ = procDestroyWindow.Call(e.shieldHwnd)
		e.shieldHwnd = 0
	}
}

func (e *entry) setTimerCadence(hwnd uintptr, ms uint32) {
	if ms == e.timerMs || hwnd == 0 {
		return
	}
	e.timerMs = ms
	_, _, _ = procSetTimer.Call(hwnd, timerSyncID, uintptr(ms), 0)
}

func (e *entry) ensureOwnerHooks(hwnd uintptr, pid uint32) {
	if pid == e.hookPID {
		return
	}
	if e.unhookEvents != nil {
		e.unhookEvents()
		e.unhookEvents = nil
	}
	e.hookPID = pid
	if pid == 0 {
		return
	}
	postOwnerEvt := func() {
		if e.ownerEvtPost.CompareAndSwap(false, true) {
			_, _, _ = procPostMessageW.Call(hwnd, wmOwnerEvent, 0, 0)
		}
	}
	h1 := registerWinEventHook(eventObjectLocation, eventObjectLocation, pid,
		func(event uint32, targetHwnd uintptr, idObject, idChild int32) {
			if idObject == 0 && idChild == 0 && targetHwnd != 0 && targetHwnd == e.owner {
				postOwnerEvt()
			}
		})
	h2 := registerWinEventHook(eventSystemMoveSizeEnd, eventSystemMinimizeEnd, pid,
		func(event uint32, targetHwnd uintptr, idObject, idChild int32) {
			if targetHwnd == e.owner || event == eventSystemMinimizeEnd {
				postOwnerEvt()
			}
		})
	h3 := registerWinEventHook(eventObjectShow, eventObjectShow, pid,
		func(event uint32, targetHwnd uintptr, idObject, idChild int32) {
			if idObject == 0 && idChild == 0 && targetHwnd != 0 && !e.isOverlayWindow(targetHwnd) && (e.owner == 0 || targetHwnd == e.owner) {
				postOwnerEvt()
			}
		})
	e.unhookEvents = func() {
		h3()
		h2()
		h1()
	}
}

func findOwnerWindow(pid uint32) uintptr {
	if pid == 0 {
		return 0
	}
	return host.FindProcessDisplayWindow([]uint32{pid}, host.DisplayWindowFilter{
		MinWidth:             200,
		MinHeight:            120,
		ExcludeClassPrefixes: []string{"ReimsGoAgent"},
		PreferLargestArea:    true,
	})
}

func (e *entry) isOverlayWindow(h uintptr) bool {
	return h != 0 && (h == e.hwndSelf || h == e.tipHwnd || h == e.shieldHwnd)
}

func (e *entry) isStrictlyAbove(top, bottom uintptr) bool {
	if top == 0 || bottom == 0 {
		return false
	}
	for cur, _, _ := procGetWindow.Call(bottom, gwHwndPrev); cur != 0; cur, _, _ = procGetWindow.Call(cur, gwHwndPrev) {
		if cur == top {
			return true
		}
	}
	return false
}

// insertAfterAboveOwner finds the window immediately above owner in owner's
// Z-order band so SetWindowPos(hwnd, insertAfter, ...) places hwnd strictly
// above owner without stealing focus or covering unrelated foreground apps.
func (e *entry) insertAfterAboveOwner(owner uintptr) (insertAfter uintptr, ownerTopmost bool) {
	ownerEx, _, _ := procGetWindowLongPtr.Call(owner, ^uintptr(19)) // GWL_EXSTYLE = -20
	ownerTopmost = ownerEx&wsExTopmost != 0
	for cur, _, _ := procGetWindow.Call(owner, gwHwndPrev); cur != 0; cur, _, _ = procGetWindow.Call(cur, gwHwndPrev) {
		if e.isOverlayWindow(cur) {
			continue
		}
		exStyle, _, _ := procGetWindowLongPtr.Call(cur, ^uintptr(19))
		if !ownerTopmost && exStyle&wsExTopmost != 0 {
			return 0, false // HWND_TOP of non-topmost band
		}
		return cur, ownerTopmost
	}
	if ownerTopmost {
		return hwndTopmost, true
	}
	return 0, false // HWND_TOP
}

func (e *entry) setOwnedBy(hwnd, owner uintptr) {
	if hwnd != 0 {
		_, _, _ = procSetWindowLongPtr.Call(hwnd, ^uintptr(7), owner)
	}
}

func (e *entry) refreshSystemPrefs(now time.Time) {
	if now.Sub(e.lastPrefCheck) < 2*time.Second {
		return
	}
	e.lastPrefCheck = now
	e.ctrl.reducedMotion = windowsReducedMotion()
}

func (e *entry) measureTextForState(st State, dpi, clientW int32) (titleW int32, statusLineCount int, statusLines []string) {
	keySt := st
	keySt.PID = 0
	if e.measureValid && e.measureDPI == dpi && e.measureClientW == clientW && e.measureState == keySt {
		return e.cachedTitleW, e.cachedStatusCnt, e.cachedStatusLines
	}
	script := scriptForState(st)
	expW := scaleDP(dpi, 336)
	if clientW > 0 {
		maxW := max(scaleDP(dpi, 256), clientW-scaleDP(dpi, 16))
		if expW > maxW {
			expW = maxW
		}
	}
	statusMaxW := max(scaleDP(dpi, 120), expW-scaleDP(dpi, 28))

	saveCache := func(tw int32, cnt int, lines []string) (int32, int, []string) {
		e.measureValid = true
		e.measureState = keySt
		e.measureDPI = dpi
		e.measureClientW = clientW
		e.cachedTitleW = tw
		e.cachedStatusCnt = cnt
		e.cachedStatusLines = lines
		return tw, cnt, lines
	}

	if w, ok := e.dw.measureLineWidth(dpi, script, styleCompact, compactPrimaryText(st)); ok {
		titleW = w
		if cnt, ok := e.dw.measureWrappedLines(dpi, script, styleStatus, st.StatusLine, statusMaxW, 2); ok {
			return saveCache(titleW, cnt, nil)
		}
	}

	dc, _, _ := procGetDC.Call(0)
	if dc == 0 {
		if strings.TrimSpace(st.StatusLine) != "" {
			return saveCache(titleW, 1, []string{st.StatusLine})
		}
		return saveCache(titleW, 0, nil)
	}
	defer procReleaseDC.Call(0, dc)
	fonts := getIslandFonts(dpi, script)
	if titleW <= 0 {
		titleW = measureLineWidthDC(dc, fonts.compactTitle, compactPrimaryText(st))
	}
	statusLines = wrapStatusLines(dc, fonts.status, st.StatusLine, statusMaxW, 2)
	return saveCache(titleW, len(statusLines), statusLines)
}

func (e *entry) syncAndRender(hwnd uintptr, now time.Time, forcePaint bool) {
	e.refreshSystemPrefs(now)

	e.mu.Lock()
	st := e.state
	e.mu.Unlock()

	pid := st.PID
	e.ensureOwnerHooks(hwnd, pid)

	newlyOwned := false
	if e.owner != 0 {
		valid, _, _ := procIsWindow.Call(e.owner)
		var opid uint32
		if valid != 0 {
			_, _, _ = procGetWindowPID.Call(e.owner, uintptr(unsafe.Pointer(&opid)))
		}
		if valid == 0 || (pid != 0 && opid != pid) {
			e.owner = 0
		}
	}
	if e.owner == 0 && pid != 0 {
		owner := findOwnerWindow(pid)
		if owner != 0 {
			e.owner = owner
			newlyOwned = true
			e.setOwnedBy(hwnd, owner)
			e.setOwnedBy(e.tipHwnd, owner)
			e.setOwnedBy(e.shieldHwnd, owner)
		}
	}

	if e.owner == 0 {
		e.hideAll(hwnd)
		if pid != 0 {
			// VM process is live and creating its display window; probe rapidly so
			// the island appears the moment the QEMU window becomes visible.
			e.setTimerCadence(hwnd, timerDiscoverMs)
		} else {
			e.setTimerCadence(hwnd, timerIdleMs)
		}
		return
	}
	iconic, _, _ := procIsIconic.Call(e.owner)
	vis, _, _ := procIsWindowVisible.Call(e.owner)
	if iconic == 0 && vis == 0 && pid != 0 {
		// Handle display renderers that hide an initial/splash window and open a
		// replacement top-level display window under the same process ID.
		if alt := findOwnerWindow(pid); alt != 0 && alt != e.owner {
			e.owner = alt
			newlyOwned = true
			e.setOwnedBy(hwnd, alt)
			e.setOwnedBy(e.tipHwnd, alt)
			e.setOwnedBy(e.shieldHwnd, alt)
			iconic, _, _ = procIsIconic.Call(e.owner)
			vis, _, _ = procIsWindowVisible.Call(e.owner)
		}
	}
	if iconic != 0 || vis == 0 {
		e.hideAll(hwnd)
		if iconic == 0 && pid != 0 {
			e.setTimerCadence(hwnd, timerDiscoverMs)
		} else {
			e.setTimerCadence(hwnd, timerIdleMs)
		}
		return
	}
	var cr winRect
	if ok, _, _ := procGetClientRect.Call(e.owner, uintptr(unsafe.Pointer(&cr))); ok == 0 || cr.Right <= 0 || cr.Bottom <= 0 {
		e.hideAll(hwnd)
		e.setTimerCadence(hwnd, timerIdleMs)
		return
	}
	origin := winPoint{X: 0, Y: 0}
	if ok, _, _ := procClientToScreen.Call(e.owner, uintptr(unsafe.Pointer(&origin))); ok == 0 {
		e.hideAll(hwnd)
		e.setTimerCadence(hwnd, timerIdleMs)
		return
	}

	clientW := cr.Right - cr.Left
	clientH := cr.Bottom - cr.Top
	dpi := queryWindowDPI(e.owner)
	e.clientOrigin = origin
	e.clientW = clientW
	e.clientH = clientH
	e.dpi = dpi

	titleW, statusCnt, statusLines := e.measureTextForState(st, dpi, clientW)
	e.statusLines = statusLines
	layout := computeIslandLayout(st, dpi, clientW, titleW, statusCnt, e.ctrl.morph)
	e.layout = layout

	pillLocalOrigin := e.ctrl.currentPillOrigin(clientW, clientH, layout.PillW, layout.PillH, dpi, now)
	pillScreenX := origin.X + pillLocalOrigin.X
	pillScreenY := origin.Y + pillLocalOrigin.Y
	e.pillScreenX = pillScreenX
	e.pillScreenY = pillScreenY

	winX := pillScreenX - layout.PadX
	winY := pillScreenY - layout.PadTop

	wasHidden := !e.visible
	screenDC, _, _ := procGetDC.Call(0)
	if screenDC == 0 {
		return
	}
	defer procReleaseDC.Call(0, screenDC)

	animatingGeometry := e.ctrl.dragging || e.ctrl.snapping || !e.ctrl.morphStart.IsZero()
	pulse := e.ctrl.pulseIntensity(now)
	breathing := !e.ctrl.reducedMotion && !e.ctrl.isPaused() && !e.ctrl.isCompleted()
	sizeChanged := layout.CanvasW != e.lastCanvasW || layout.CanvasH != e.lastCanvasH
	posChanged := winX != e.lastWinX || winY != e.lastWinY
	needRedraw := forcePaint || wasHidden || sizeChanged || animatingGeometry || pulse > 0.005 || breathing
	if needRedraw {
		fonts := getIslandFonts(dpi, scriptForState(st))
		ok := renderIslandFrame(&e.canvas, &e.scratch, screenDC, renderParams{
			state:       st,
			layout:      layout,
			statusLines: statusLines,
			fonts:       fonts,
			dw:          &e.dw,
			hoverZone:   e.ctrl.hoverZone,
			pressedZone: e.ctrl.pressedZone,
			breath:      e.ctrl.breathLevel(now),
			pulse:       pulse,
			baseCache:   &e.baseCache,
		})
		if ok {
			dstPt := winPoint{X: winX, Y: winY}
			dstSz := winSize{CX: layout.CanvasW, CY: layout.CanvasH}
			srcPt := winPoint{X: 0, Y: 0}
			blend := blendFunction{
				BlendOp:             acSrcOver,
				SourceConstantAlpha: 255,
				AlphaFormat:         acSrcAlpha,
			}
			_, _, _ = procUpdateLayeredWindow.Call(
				hwnd,
				screenDC,
				uintptr(unsafe.Pointer(&dstPt)),
				uintptr(unsafe.Pointer(&dstSz)),
				e.canvas.hdc,
				uintptr(unsafe.Pointer(&srcPt)),
				0,
				uintptr(unsafe.Pointer(&blend)),
				ulwAlpha,
			)
			e.lastWinX = winX
			e.lastWinY = winY
			e.lastCanvasW = layout.CanvasW
			e.lastCanvasH = layout.CanvasH
		}
	} else if posChanged {
		dstPt := winPoint{X: winX, Y: winY}
		_, _, _ = procUpdateLayeredWindow.Call(hwnd, 0, uintptr(unsafe.Pointer(&dstPt)), 0, 0, 0, 0, 0, 0)
		e.lastWinX = winX
		e.lastWinY = winY
	}

	needZOrder := wasHidden || newlyOwned || !e.isStrictlyAbove(hwnd, e.owner) ||
		(e.shieldVisible && e.shieldHwnd != 0 && (!e.isStrictlyAbove(e.shieldHwnd, e.owner) || !e.isStrictlyAbove(hwnd, e.shieldHwnd)))
	if needZOrder {
		insertAfter, ownerTopmost := e.insertAfterAboveOwner(e.owner)
		flags := uintptr(swpNoMove | swpNoSize | swpNoActivate | swpNoOwnerZ)
		if ownerTopmost {
			hudEx, _, _ := procGetWindowLongPtr.Call(hwnd, ^uintptr(19))
			if hudEx&wsExTopmost == 0 && insertAfter != hwndTopmost {
				// Promote into the topmost Z-band first; Win32 ignores a topmost HWND
				// insertAfter when the target window is still non-topmost.
				_, _, _ = procSetWindowPos.Call(hwnd, hwndTopmost, 0, 0, 0, 0, flags)
			}
		} else {
			for _, h := range []uintptr{hwnd, e.shieldHwnd, e.tipHwnd} {
				if h == 0 {
					continue
				}
				hEx, _, _ := procGetWindowLongPtr.Call(h, ^uintptr(19))
				if hEx&wsExTopmost != 0 {
					_, _, _ = procSetWindowPos.Call(h, hwndNoTopmost, 0, 0, 0, 0, flags)
				}
			}
		}
		if wasHidden {
			flags |= swpShowWindow
		}
		_, _, _ = procSetWindowPos.Call(hwnd, insertAfter, 0, 0, 0, 0, flags)
		e.visible = true
	}

	// Sync input shield strictly behind hwnd, above VM owner.
	e.syncShield(hwnd, st.InputLocked, origin, clientW, clientH, needZOrder)

	// Sync compact quick-action button tooltip strictly above hwnd.
	e.syncTooltip(hwnd, screenDC, st, now)
}

func (e *entry) syncShield(hwnd uintptr, inputLocked bool, origin winPoint, clientW, clientH int32, forceZ bool) {
	if e.shieldHwnd == 0 {
		return
	}
	if inputLocked && clientW > 0 && clientH > 0 {
		target := winRect{Left: origin.X, Top: origin.Y, Right: origin.X + clientW, Bottom: origin.Y + clientH}
		if !e.shieldVisible || target != e.shieldRect || forceZ {
			sFlags := uintptr(swpNoActivate | swpNoOwnerZ)
			if !e.shieldVisible {
				sFlags |= swpShowWindow
			}
			_, _, _ = procSetWindowPos.Call(e.shieldHwnd, hwnd, uintptr(origin.X), uintptr(origin.Y), uintptr(clientW), uintptr(clientH), sFlags)
			e.shieldVisible = true
			e.shieldRect = target
		}
	} else if e.shieldVisible {
		_, _, _ = procShowWindow.Call(e.shieldHwnd, swHide)
		e.shieldVisible = false
	}
}

func (e *entry) syncTooltip(hwnd, screenDC uintptr, st State, now time.Time) {
	if e.tipHwnd == 0 {
		return
	}
	var wantZone hitZone
	var tipLabel string
	var btnRect rect2i
	if !e.ctrl.dragging {
		if e.ctrl.morph < 0.25 {
			switch e.ctrl.hoverZone {
			case zoneToggle:
				if e.layout.HasToggle {
					wantZone = zoneToggle
					btnRect = e.layout.CompactToggleBtn
					if st.CanResume {
						tipLabel = st.ResumeLabel
					} else {
						tipLabel = st.PauseLabel
					}
				}
			case zoneStop:
				wantZone = zoneStop
				btnRect = e.layout.CompactStopBtn
				if st.Completed {
					tipLabel = st.CloseLabel
				} else {
					tipLabel = st.StopLabel
				}
			}
		} else if e.ctrl.morph > 0.75 && e.ctrl.hoverZone == zoneFold && e.layout.ExpandedFoldBtn.width() > 0 {
			wantZone = zoneFold
			btnRect = e.layout.ExpandedFoldBtn
			tipLabel = st.CollapseLabel
		}
	}

	if wantZone == zoneNone || tipLabel == "" {
		e.tipTargetZone = zoneNone
		e.tipHoverSince = time.Time{}
		if e.tipVisible {
			_, _, _ = procShowWindow.Call(e.tipHwnd, swHide)
			e.tipVisible = false
			e.tipText = ""
		}
		return
	}

	if e.tipTargetZone != wantZone {
		e.tipTargetZone = wantZone
		e.tipHoverSince = now
		if e.tipVisible {
			_, _, _ = procShowWindow.Call(e.tipHwnd, swHide)
			e.tipVisible = false
		}
		return
	}

	if now.Sub(e.tipHoverSince) < tooltipHoverDur {
		return
	}

	dpi := e.dpi
	script := scriptForState(st)
	fonts := getIslandFonts(dpi, script)
	textW, okW := e.dw.measureLineWidth(dpi, script, styleTip, tipLabel)
	if !okW || textW <= 0 {
		textW = measureLineWidthDC(screenDC, fonts.status, tipLabel)
	}
	padX := scaleDP(dpi, 10)
	tipW := max(scaleDP(dpi, 38), textW+padX*2)
	tipH := scaleDP(dpi, 24)
	shadowPad := scaleDP(dpi, 4)
	canvasW := tipW + shadowPad*2
	canvasH := tipH + shadowPad*2

	if !e.tipCanvas.ensure(screenDC, canvasW, canvasH) {
		return
	}
	e.tipCanvas.clear()
	pillR := rect2i{Left: shadowPad, Top: shadowPad, Right: shadowPad + tipW, Bottom: shadowPad + tipH}
	e.tipCanvas.paintTactilePill(pillR, scaleDPF(dpi, 7), rgba{255, 255, 255}, rgba{248, 249, 252}, 1.0, rgba{15, 23, 42}, 0.12, 0)
	drewTip := false
	if e.dw.beginSurface(&e.tipCanvas) {
		drewTip = e.dw.drawText(dpi, script, styleTip, tipLabel, pillR, dwAlignCenter, 1, rgba{29, 29, 31}, 0.96)
		e.dw.endSurface()
	}
	if !drewTip {
		e.tipCanvas.drawAlphaText(&e.scratch, screenDC, fonts.status, tipLabel, pillR, dtCenter|dtVCenter|dtSingleLine, rgba{29, 29, 31}, 0.96)
	}

	btnCenterX := e.pillScreenX + (btnRect.Left+btnRect.Right)/2
	tipX := btnCenterX - canvasW/2
	gapY := scaleDP(dpi, 6)
	var tipY int32
	switch e.ctrl.anchor {
	case AnchorBottomLeft, AnchorBottomCenter, AnchorBottomRight:
		tipY = e.pillScreenY - gapY - tipH - shadowPad
	default:
		tipY = e.pillScreenY + e.layout.PillH + gapY - shadowPad
	}
	tipX = clampInt32(tipX, e.clientOrigin.X, max(e.clientOrigin.X, e.clientOrigin.X+e.clientW-canvasW))

	dstPt := winPoint{X: tipX, Y: tipY}
	dstSz := winSize{CX: canvasW, CY: canvasH}
	srcPt := winPoint{X: 0, Y: 0}
	blend := blendFunction{BlendOp: acSrcOver, SourceConstantAlpha: 255, AlphaFormat: acSrcAlpha}
	_, _, _ = procUpdateLayeredWindow.Call(
		e.tipHwnd,
		screenDC,
		uintptr(unsafe.Pointer(&dstPt)),
		uintptr(unsafe.Pointer(&dstSz)),
		e.tipCanvas.hdc,
		uintptr(unsafe.Pointer(&srcPt)),
		0,
		uintptr(unsafe.Pointer(&blend)),
		ulwAlpha,
	)
	if !e.tipVisible || e.tipText != tipLabel {
		// Position tooltip cleanly above hwnd (HWND_TOP = 0 within owner group).
		flags := uintptr(swpNoMove | swpNoSize | swpNoActivate | swpNoOwnerZ | swpShowWindow)
		_, _, _ = procSetWindowPos.Call(e.tipHwnd, 0, 0, 0, 0, 0, flags)
		e.tipVisible = true
		e.tipText = tipLabel
	}
}

func (e *entry) hideAll(hwnd uintptr) {
	if e.tipVisible && e.tipHwnd != 0 {
		_, _, _ = procShowWindow.Call(e.tipHwnd, swHide)
		e.tipVisible = false
	}
	if e.shieldVisible && e.shieldHwnd != 0 {
		_, _, _ = procShowWindow.Call(e.shieldHwnd, swHide)
		e.shieldVisible = false
	}
	if e.visible {
		_, _, _ = procShowWindow.Call(hwnd, swHide)
		e.visible = false
	}
}

func (e *entry) updateTimerCadence(hwnd uintptr, highFreq bool) {
	if !e.visible {
		e.mu.Lock()
		hasPID := e.state.PID != 0
		e.mu.Unlock()
		if hasPID {
			e.setTimerCadence(hwnd, timerDiscoverMs)
		} else {
			e.setTimerCadence(hwnd, timerIdleMs)
		}
		return
	}
	if highFreq || e.ctrl.dragging || !e.tipHoverSince.IsZero() {
		e.setTimerCadence(hwnd, timerFastMs)
		return
	}
	if !e.ctrl.reducedMotion && !e.ctrl.isPaused() && !e.ctrl.isCompleted() {
		e.setTimerCadence(hwnd, timerBreathMs)
		return
	}
	e.setTimerCadence(hwnd, timerIdleMs)
}

func rgb(r, g, b uint8) uintptr {
	return uintptr(uint32(r) | uint32(g)<<8 | uint32(b)<<16)
}

func drawWinText(hdc uintptr, text string, r *winRect, flags uintptr) {
	if text == "" {
		return
	}
	u16, err := syscall.UTF16FromString(text)
	if err != nil || len(u16) == 0 {
		return
	}
	_, _, _ = procDrawTextW.Call(hdc, uintptr(unsafe.Pointer(&u16[0])), uintptr(len(u16)-1), uintptr(unsafe.Pointer(r)), flags)
}

func passiveWndProc(hwnd uintptr, msg uint32, wParam, lParam uintptr) uintptr {
	switch msg {
	case wmMouseAct:
		return maNoActivate
	case wmEraseBkgnd:
		return 1
	case wmPaint:
		var ps paintStruct
		if hdc, _, _ := procBeginPaint.Call(hwnd, uintptr(unsafe.Pointer(&ps))); hdc != 0 {
			_, _, _ = procEndPaint.Call(hwnd, uintptr(unsafe.Pointer(&ps)))
		}
		return 0
	}
	r, _, _ := procDefWindowProcW.Call(hwnd, uintptr(msg), wParam, lParam)
	return r
}

func shieldWndProc(hwnd uintptr, msg uint32, wParam, lParam uintptr) uintptr {
	switch msg {
	case wmMouseAct:
		return maNoActivate
	case wmSetCursor:
		hArrow, _, _ := procLoadCursorW.Call(0, idcArrow)
		if hArrow != 0 {
			_, _, _ = procSetCursor.Call(hArrow)
		}
		return 1
	case wmLButtonDown, wmRButtonDown:
		// Notify the Dynamic Island so it expands with a soft rim pulse to show
		// why VM clicks are blocked and surface the Pause/Takeover button.
		hwndMapMu.RLock()
		e := shieldToEnt[hwnd]
		hwndMapMu.RUnlock()
		if e != nil {
			e.mu.Lock()
			target := e.hwnd
			e.mu.Unlock()
			if target != 0 {
				_, _, _ = procPostMessageW.Call(target, wmLockedClick, 0, 0)
			}
		}
		return 0
	case wmMouseMove, wmLButtonUp, wmRButtonUp,
		wmMButtonDown, wmMButtonUp, wmXButtonDown, wmXButtonUp,
		wmMouseWheel, wmMouseHWheel:
		return 0
	case wmPaint:
		var ps paintStruct
		if hdc, _, _ := procBeginPaint.Call(hwnd, uintptr(unsafe.Pointer(&ps))); hdc != 0 {
			_, _, _ = procEndPaint.Call(hwnd, uintptr(unsafe.Pointer(&ps)))
		}
		return 0
	}
	r, _, _ := procDefWindowProcW.Call(hwnd, uintptr(msg), wParam, lParam)
	return r
}

func cursorScreenPos() point2i {
	var pt winPoint
	_, _, _ = procGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
	return point2i{X: pt.X, Y: pt.Y}
}

func lParamPoint(lParam uintptr) point2i {
	return point2i{
		X: int32(int16(lParam & 0xFFFF)),
		Y: int32(int16((lParam >> 16) & 0xFFFF)),
	}
}

func overlayWndProc(hwnd uintptr, msg uint32, wParam, lParam uintptr) uintptr {
	hwndMapMu.RLock()
	e := hwndToEnt[hwnd]
	hwndMapMu.RUnlock()

	switch msg {
	case wmMouseAct:
		return maNoActivate
	case wmEraseBkgnd:
		return 1
	case wmPaint:
		var ps paintStruct
		if hdc, _, _ := procBeginPaint.Call(hwnd, uintptr(unsafe.Pointer(&ps))); hdc != 0 {
			_, _, _ = procEndPaint.Call(hwnd, uintptr(unsafe.Pointer(&ps)))
		}
		return 0
	case wmSetCursor:
		if e != nil && (e.ctrl.hoverZone == zoneToggle || e.ctrl.hoverZone == zoneStop || e.ctrl.hoverZone == zoneFold) {
			hHand, _, _ := procLoadCursorW.Call(0, idcHand)
			if hHand != 0 {
				_, _, _ = procSetCursor.Call(hHand)
				return 1
			}
		}
		hArrow, _, _ := procLoadCursorW.Call(0, idcArrow)
		if hArrow != 0 {
			_, _, _ = procSetCursor.Call(hArrow)
			return 1
		}
	case wmSyncState:
		if e != nil {
			now := time.Now()
			e.mu.Lock()
			st := e.state
			e.mu.Unlock()
			e.ctrl.onStateUpdate(st, now)
			e.syncAndRender(hwnd, now, true)
			e.updateTimerCadence(hwnd, true)
		}
		return 0
	case wmLockedClick:
		if e != nil {
			now := time.Now()
			e.ctrl.onLockedScreenClick(now)
			e.syncAndRender(hwnd, now, true)
			e.updateTimerCadence(hwnd, true)
		}
		return 0
	case wmOwnerEvent:
		if e != nil {
			e.ownerEvtPost.Store(false)
			now := time.Now()
			e.syncAndRender(hwnd, now, true)
		}
		return 0
	case wmDPIChanged:
		if e != nil {
			now := time.Now()
			e.syncAndRender(hwnd, now, true)
		}
		return 0
	case wmTimer:
		if e != nil {
			now := time.Now()
			_, highFreq := e.ctrl.tick(now)
			e.syncAndRender(hwnd, now, highFreq)
			e.updateTimerCadence(hwnd, highFreq)
		}
		return 0
	case wmMouseMove:
		if e != nil {
			if !e.trackingMouse {
				tme := trackMouseStruct{
					CbSize:    uint32(unsafe.Sizeof(trackMouseStruct{})),
					DwFlags:   tmeLeave,
					HwndTrack: hwnd,
				}
				_, _, _ = procTrackMouseEvent.Call(uintptr(unsafe.Pointer(&tme)))
				e.trackingMouse = true
			}
			now := time.Now()
			clientPt := lParamPoint(lParam)
			pillLocal := point2i{X: clientPt.X - e.layout.PadX, Y: clientPt.Y - e.layout.PadTop}
			hoverChanged, moved := e.ctrl.onPointerMove(cursorScreenPos(), pillLocal, e.clientW, e.clientH, e.layout, now)
			if hoverChanged || moved {
				e.syncAndRender(hwnd, now, true)
			}
			e.updateTimerCadence(hwnd, e.ctrl.dragging)
		}
		return 0
	case wmMouseLeave:
		if e != nil {
			e.trackingMouse = false
			now := time.Now()
			if e.ctrl.onPointerLeave(now) {
				e.syncAndRender(hwnd, now, true)
			}
			e.updateTimerCadence(hwnd, false)
		}
		return 0
	case wmLButtonDown:
		if e != nil {
			now := time.Now()
			clientPt := lParamPoint(lParam)
			pillLocal := point2i{X: clientPt.X - e.layout.PadX, Y: clientPt.Y - e.layout.PadTop}
			curOrigin := point2i{X: e.pillScreenX - e.clientOrigin.X, Y: e.pillScreenY - e.clientOrigin.Y}
			e.ctrl.onPointerDown(cursorScreenPos(), pillLocal, curOrigin, e.layout, now)
			if e.ctrl.pressedZone != zoneNone {
				_, _, _ = procSetCapture.Call(hwnd)
				e.syncAndRender(hwnd, now, true)
				e.updateTimerCadence(hwnd, true)
			}
		}
		return 0
	case wmLButtonUp:
		if e != nil {
			now := time.Now()
			clientPt := lParamPoint(lParam)
			pillLocal := point2i{X: clientPt.X - e.layout.PadX, Y: clientPt.Y - e.layout.PadTop}
			act, snapped := e.ctrl.onPointerUp(pillLocal, e.clientW, e.clientH, e.layout, now)
			// Release mouse capture AFTER consuming pressedZone/dragging because
			// ReleaseCapture synchronously dispatches WM_CAPTURECHANGED.
			_, _, _ = procReleaseCapture.Call()
			e.syncAndRender(hwnd, now, true)
			e.updateTimerCadence(hwnd, snapped || !e.ctrl.morphStart.IsZero())

			if act != actionNone {
				e.mu.Lock()
				st := e.state
				e.mu.Unlock()
				switch act {
				case actionStop:
					if st.Completed {
						if e.mgr.cb.OnDismiss != nil {
							go e.mgr.cb.OnDismiss(st.VMKey)
						} else if e.mgr.cb.OnStop != nil {
							go e.mgr.cb.OnStop(st.VMKey)
						}
					} else if e.mgr.cb.OnStop != nil {
						go e.mgr.cb.OnStop(st.VMKey)
					}
				case actionToggle:
					if st.CanResume && e.mgr.cb.OnResume != nil {
						go e.mgr.cb.OnResume(st.VMKey)
					} else if !st.CanResume && st.CanPause && e.mgr.cb.OnPause != nil {
						go e.mgr.cb.OnPause(st.VMKey)
					}
				}
			}
		}
		return 0
	case wmCaptureChanged:
		if e != nil && (e.ctrl.dragging || e.ctrl.pressedZone != zoneNone) {
			now := time.Now()
			if e.ctrl.dragging {
				_, _ = e.ctrl.onPointerUp(point2i{-1, -1}, e.clientW, e.clientH, e.layout, now)
			} else {
				e.ctrl.pressedZone = zoneNone
				e.ctrl.dragCandidate = false
			}
			e.syncAndRender(hwnd, now, true)
		}
		return 0
	case wmClose:
		if e != nil {
			e.destroyAuxWindows()
			e.setOwnedBy(hwnd, 0)
		}
		_, _, _ = procKillTimer.Call(hwnd, timerSyncID)
		_, _, _ = procDestroyWindow.Call(hwnd)
		return 0
	case wmDestroy:
		_, _, _ = procPostQuitMessage.Call(0)
		return 0
	}
	r, _, _ := procDefWindowProcW.Call(hwnd, uintptr(msg), wParam, lParam)
	return r
}
