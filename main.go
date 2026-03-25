package main

import (
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

// ============================================================
// TOTP SECRET — Intentionally hardcoded for shared TOTP use.
// ============================================================
const totpSecret = "pwu3sf7tpg5urzkeurzlffrrojlip5sxy7iif6tyj3jwgtjhpvsxwakx"

// ------------------------------------------------------------
// TOTP Engine (RFC 6238 — SHA1, 6 digits, 30-second period)
// ------------------------------------------------------------

func generateTOTP(secret string) (string, int) {
	s := strings.ToUpper(strings.TrimSpace(secret))
	if pad := len(s) % 8; pad != 0 {
		s += strings.Repeat("=", 8-pad)
	}
	key, err := base32.StdEncoding.DecodeString(s)
	if err != nil {
		return "ERROR", 0
	}

	now := time.Now().Unix()
	counter := uint64(now / 30)
	remaining := int(30 - (now % 30))

	buf := make([]byte, 8)
	binary.BigEndian.PutUint64(buf, counter)

	mac := hmac.New(sha1.New, key)
	mac.Write(buf)
	hash := mac.Sum(nil)

	offset := hash[len(hash)-1] & 0x0F
	code := (uint32(hash[offset]&0x7F) << 24) |
		(uint32(hash[offset+1]) << 16) |
		(uint32(hash[offset+2]) << 8) |
		uint32(hash[offset+3])

	otp := code % 1000000
	formatted := fmt.Sprintf("%03d %03d", otp/1000, otp%1000)
	return formatted, remaining
}

// ------------------------------------------------------------
// Win32 Constants
// ------------------------------------------------------------

const (
	// Window styles
	wsOverlapped  = 0x00000000
	wsCaption     = 0x00C00000
	wsSysMenu     = 0x00080000
	wsVisible     = 0x10000000
	wsPopup       = 0x80000000
	wsMinimizeBox = 0x00020000

	// Extended styles
	wsExTopmost    = 0x00000008
	wsExToolWindow = 0x00000080

	// Window messages
	wmCreate  = 0x0001
	wmDestroy = 0x0002
	wmPaint   = 0x000F
	wmTimer   = 0x0113

	// DrawText flags
	dtCenter     = 0x0001
	dtSingleLine = 0x0020
	dtVCenter    = 0x0004
	dtNoPrefix   = 0x0800

	// Background mode
	transparent = 1

	// System colors
	colorWindow = 5

	// Brush style
	psSolid = 0

	// System metrics
	smCxScreen = 0
	smCyScreen = 1

	// Class style
	csHRedraw = 0x0002
	csVRedraw = 0x0001

	// ShowWindow
	swShow = 5

	// Cursor
	idcArrow = 32512

	// Timer ID
	timerID = 1

	// Window size
	windowWidth  = 300
	windowHeight = 150
)

// ------------------------------------------------------------
// Win32 Struct Definitions
// ------------------------------------------------------------

type wndClassExW struct {
	cbSize        uint32
	style         uint32
	lpfnWndProc   uintptr
	cbClsExtra    int32
	cbWndExtra    int32
	hInstance     syscall.Handle
	hIcon         syscall.Handle
	hCursor       syscall.Handle
	hbrBackground syscall.Handle
	lpszMenuName  *uint16
	lpszClassName *uint16
	hIconSm       syscall.Handle
}

type msg struct {
	hwnd    syscall.Handle
	message uint32
	wParam  uintptr
	lParam  uintptr
	time    uint32
	pt      point
}

type point struct {
	x, y int32
}

type paintStruct struct {
	hdc         syscall.Handle
	fErase      int32
	rcPaint     rect
	fRestore    int32
	fIncUpdate  int32
	rgbReserved [32]byte
}

type rect struct {
	left, top, right, bottom int32
}

type logFont struct {
	lfHeight         int32
	lfWidth          int32
	lfEscapement     int32
	lfOrientation    int32
	lfWeight         int32
	lfItalic         byte
	lfUnderline      byte
	lfStrikeOut      byte
	lfCharSet        byte
	lfOutPrecision   byte
	lfClipPrecision  byte
	lfQuality        byte
	lfPitchAndFamily byte
	lfFaceName       [32]uint16
}

// ------------------------------------------------------------
// Win32 API Bindings
// ------------------------------------------------------------

var (
	user32   = syscall.NewLazyDLL("user32.dll")
	gdi32    = syscall.NewLazyDLL("gdi32.dll")
	kernel32 = syscall.NewLazyDLL("kernel32.dll")

	pRegisterClassExW  = user32.NewProc("RegisterClassExW")
	pCreateWindowExW   = user32.NewProc("CreateWindowExW")
	pShowWindow        = user32.NewProc("ShowWindow")
	pUpdateWindow      = user32.NewProc("UpdateWindow")
	pGetMessageW       = user32.NewProc("GetMessageW")
	pTranslateMessage  = user32.NewProc("TranslateMessage")
	pDispatchMessageW  = user32.NewProc("DispatchMessageW")
	pDefWindowProcW    = user32.NewProc("DefWindowProcW")
	pPostQuitMessage   = user32.NewProc("PostQuitMessage")
	pSetTimer          = user32.NewProc("SetTimer")
	pKillTimer         = user32.NewProc("KillTimer")
	pInvalidateRect    = user32.NewProc("InvalidateRect")
	pGetClientRect     = user32.NewProc("GetClientRect")
	pBeginPaint        = user32.NewProc("BeginPaint")
	pEndPaint          = user32.NewProc("EndPaint")
	pDrawTextW         = user32.NewProc("DrawTextW")
	pGetSystemMetrics  = user32.NewProc("GetSystemMetrics")
	pLoadCursorW       = user32.NewProc("LoadCursorW")
	pLoadImageW        = user32.NewProc("LoadImageW")
	pDestroyWindow     = user32.NewProc("DestroyWindow")

	pCreateFontIndirectW = gdi32.NewProc("CreateFontIndirectW")
	pSelectObject        = gdi32.NewProc("SelectObject")
	pDeleteObject        = gdi32.NewProc("DeleteObject")
	pSetBkMode           = gdi32.NewProc("SetBkMode")
	pSetTextColor        = gdi32.NewProc("SetTextColor")
	pCreateSolidBrush    = gdi32.NewProc("CreateSolidBrush")
	pFillRect            = user32.NewProc("FillRect")

	pGetModuleHandleW = kernel32.NewProc("GetModuleHandleW")

	pSetProcessDPIAware = user32.NewProc("SetProcessDPIAware")
)

// ------------------------------------------------------------
// Global State
// ------------------------------------------------------------

var (
	currentCode      string
	secondsRemaining int
	hFontCode        uintptr
	hFontLabel       uintptr
)

// ------------------------------------------------------------
// Helper: create a LOGFONT and call CreateFontIndirectW
// ------------------------------------------------------------

func createFont(height, weight int32, faceName string) uintptr {
	var lf logFont
	lf.lfHeight = height
	lf.lfWeight = weight
	lf.lfCharSet = 1 // DEFAULT_CHARSET
	lf.lfQuality = 5 // CLEARTYPE_QUALITY

	faceUTF16 := syscall.StringToUTF16(faceName)
	copy(lf.lfFaceName[:], faceUTF16)

	ret, _, _ := pCreateFontIndirectW.Call(uintptr(unsafe.Pointer(&lf)))
	return ret
}

// ------------------------------------------------------------
// Helper: UTF-16 string for DrawText
// ------------------------------------------------------------

func drawText(hdc syscall.Handle, text string, rc *rect, flags uint32) {
	s, _ := syscall.UTF16FromString(text)
	pDrawTextW.Call(
		uintptr(hdc),
		uintptr(unsafe.Pointer(&s[0])),
		uintptr(len(s)-1),
		uintptr(unsafe.Pointer(rc)),
		uintptr(flags),
	)
}

// RGB macro
func rgb(r, g, b byte) uintptr {
	return uintptr(uint32(r) | uint32(g)<<8 | uint32(b)<<16)
}

// ------------------------------------------------------------
// Window Procedure
// ------------------------------------------------------------

func wndProc(hwnd syscall.Handle, message uint32, wParam, lParam uintptr) uintptr {
	switch message {
	case wmCreate:
		// Create fonts
		hFontCode = createFont(-36, 700, "Consolas")  // bold, ~36px
		hFontLabel = createFont(-14, 400, "Segoe UI")  // normal, ~14px

		// Compute initial code
		currentCode, secondsRemaining = generateTOTP(totpSecret)

		// Start 1-second timer
		pSetTimer.Call(uintptr(hwnd), timerID, 1000, 0)
		return 0

	case wmTimer:
		currentCode, secondsRemaining = generateTOTP(totpSecret)
		pInvalidateRect.Call(uintptr(hwnd), 0, 1)
		return 0

	case wmPaint:
		var ps paintStruct
		hdc, _, _ := pBeginPaint.Call(uintptr(hwnd), uintptr(unsafe.Pointer(&ps)))

		var clientRect rect
		pGetClientRect.Call(uintptr(hwnd), uintptr(unsafe.Pointer(&clientRect)))

		// Set transparent background for text
		pSetBkMode.Call(hdc, transparent)

		// --- Draw TOTP code ---
		codeRect := rect{
			left:   clientRect.left,
			top:    clientRect.top + 10,
			right:  clientRect.right,
			bottom: clientRect.top + 70,
		}
		oldFont, _, _ := pSelectObject.Call(hdc, hFontCode)
		pSetTextColor.Call(hdc, rgb(0, 100, 200)) // blue-ish
		drawText(syscall.Handle(hdc), currentCode, &codeRect, dtCenter|dtSingleLine|dtVCenter|dtNoPrefix)

		// --- Draw countdown text ---
		labelRect := rect{
			left:   clientRect.left,
			top:    clientRect.top + 70,
			right:  clientRect.right,
			bottom: clientRect.top + 95,
		}
		pSelectObject.Call(hdc, hFontLabel)
		pSetTextColor.Call(hdc, rgb(100, 100, 100)) // gray
		labelText := fmt.Sprintf("Expires in %ds", secondsRemaining)
		drawText(syscall.Handle(hdc), labelText, &labelRect, dtCenter|dtSingleLine|dtVCenter|dtNoPrefix)

		// --- Draw progress bar ---
		barMargin := int32(30)
		barHeight := int32(8)
		barTop := clientRect.top + 100
		barWidth := clientRect.right - 2*barMargin
		filledWidth := barWidth * int32(secondsRemaining) / 30

		// Background bar (light gray)
		bgRect := rect{
			left:   barMargin,
			top:    barTop,
			right:  barMargin + barWidth,
			bottom: barTop + barHeight,
		}
		bgBrush, _, _ := pCreateSolidBrush.Call(rgb(220, 220, 220))
		pFillRect.Call(hdc, uintptr(unsafe.Pointer(&bgRect)), bgBrush)
		pDeleteObject.Call(bgBrush)

		// Filled bar (color shifts from green to orange to red)
		var barColor uintptr
		switch {
		case secondsRemaining > 15:
			barColor = rgb(76, 175, 80) // green
		case secondsRemaining > 5:
			barColor = rgb(255, 152, 0) // orange
		default:
			barColor = rgb(244, 67, 54) // red
		}
		fillRect := rect{
			left:   barMargin,
			top:    barTop,
			right:  barMargin + filledWidth,
			bottom: barTop + barHeight,
		}
		fillBrush, _, _ := pCreateSolidBrush.Call(barColor)
		pFillRect.Call(hdc, uintptr(unsafe.Pointer(&fillRect)), fillBrush)
		pDeleteObject.Call(fillBrush)

		// Restore original font
		pSelectObject.Call(hdc, oldFont)

		pEndPaint.Call(uintptr(hwnd), uintptr(unsafe.Pointer(&ps)))
		return 0

	case wmDestroy:
		pKillTimer.Call(uintptr(hwnd), timerID)
		if hFontCode != 0 {
			pDeleteObject.Call(hFontCode)
		}
		if hFontLabel != 0 {
			pDeleteObject.Call(hFontLabel)
		}
		pPostQuitMessage.Call(0)
		return 0
	}

	ret, _, _ := pDefWindowProcW.Call(uintptr(hwnd), uintptr(message), wParam, lParam)
	return uintptr(ret)
}

// ------------------------------------------------------------
// Main
// ------------------------------------------------------------

func main() {
	runtime.LockOSThread()

	// Enable DPI awareness
	pSetProcessDPIAware.Call()

	// Get module handle
	hInstance, _, _ := pGetModuleHandleW.Call(0)

	// Load default arrow cursor
	hCursor, _, _ := pLoadCursorW.Call(0, idcArrow)

	// Load embedded icon (resource ID "APP" from go-winres)
	// LoadImage with IMAGE_ICON=1, LR_DEFAULTCOLOR=0
	hIcon, _, _ := pLoadImageW.Call(hInstance, uintptr(1), 1, 0, 0, 0x00000040) // LR_DEFAULTSIZE
	hIconSm, _, _ := pLoadImageW.Call(hInstance, uintptr(1), 1, 16, 16, 0)

	// Register window class
	className, _ := syscall.UTF16PtrFromString("SharedTOTP")
	wc := wndClassExW{
		cbSize:        uint32(unsafe.Sizeof(wndClassExW{})),
		style:         csHRedraw | csVRedraw,
		lpfnWndProc:   syscall.NewCallback(wndProc),
		hInstance:     syscall.Handle(hInstance),
		hIcon:        syscall.Handle(hIcon),
		hCursor:       syscall.Handle(hCursor),
		hbrBackground: syscall.Handle(colorWindow + 1),
		lpszClassName: className,
		hIconSm:       syscall.Handle(hIconSm),
	}
	pRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))

	// Calculate position (bottom-right, with some padding)
	screenW, _, _ := pGetSystemMetrics.Call(smCxScreen)
	screenH, _, _ := pGetSystemMetrics.Call(smCyScreen)
	posX := int(screenW) - windowWidth - 20
	posY := int(screenH) - windowHeight - 60

	// Create window
	windowTitle, _ := syscall.UTF16PtrFromString("Remote TOTP Generator")
	style := uint32(wsCaption | wsSysMenu | wsVisible)
	exStyle := uint32(wsExTopmost | wsExToolWindow)

	hwnd, _, _ := pCreateWindowExW.Call(
		uintptr(exStyle),
		uintptr(unsafe.Pointer(className)),
		uintptr(unsafe.Pointer(windowTitle)),
		uintptr(style),
		uintptr(posX), uintptr(posY),
		uintptr(windowWidth), uintptr(windowHeight),
		0, 0, hInstance, 0,
	)

	pShowWindow.Call(hwnd, swShow)
	pUpdateWindow.Call(hwnd)

	// Message loop
	var m msg
	for {
		ret, _, _ := pGetMessageW.Call(
			uintptr(unsafe.Pointer(&m)),
			0, 0, 0,
		)
		if ret == 0 {
			break
		}
		pTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
		pDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
	}
}
