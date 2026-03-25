package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

// ------------------------------------------------------------
// Data Model
// ------------------------------------------------------------

type TOTPKey struct {
	Name   string `json:"name"`
	Secret string `json:"secret"`
}

var overlayMagic = []byte("TOTPKEYS")
var encryptedMagic = []byte("ENCRKEYS")

const sentinelValue = "TOTP_OK"

// encryptedPayload wraps keys with a sentinel for passphrase verification.
type encryptedPayload struct {
	Sentinel string    `json:"sentinel"`
	Keys     []TOTPKey `json:"keys"`
}

// ------------------------------------------------------------
// Crypto — PBKDF2-SHA256 + AES-256-GCM
// ------------------------------------------------------------

const pbkdf2Iterations = 100000
const pbkdf2SaltLen = 16
const aesKeyLen = 32
const gcmNonceLen = 12

// pbkdf2SHA256 derives a key from password and salt using HMAC-SHA256.
// Implements RFC 2898 PBKDF2 with no external dependencies.
func pbkdf2SHA256(password, salt []byte, iterations, keyLen int) []byte {
	numBlocks := (keyLen + sha256.Size - 1) / sha256.Size
	dk := make([]byte, 0, numBlocks*sha256.Size)
	for block := 1; block <= numBlocks; block++ {
		// U1 = PRF(password, salt || INT_32_BE(block))
		mac := hmac.New(sha256.New, password)
		mac.Write(salt)
		blockBuf := make([]byte, 4)
		binary.BigEndian.PutUint32(blockBuf, uint32(block))
		mac.Write(blockBuf)
		u := mac.Sum(nil)
		result := make([]byte, len(u))
		copy(result, u)
		for i := 1; i < iterations; i++ {
			mac.Reset()
			mac.Write(u)
			u = mac.Sum(nil)
			for j := range result {
				result[j] ^= u[j]
			}
		}
		dk = append(dk, result...)
	}
	return dk[:keyLen]
}

func encryptKeys(keys []TOTPKey, passphrase string) ([]byte, error) {
	payload := encryptedPayload{Sentinel: sentinelValue, Keys: keys}
	jsonData, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshal payload: %w", err)
	}
	salt := make([]byte, pbkdf2SaltLen)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return nil, fmt.Errorf("generate salt: %w", err)
	}
	key := pbkdf2SHA256([]byte(passphrase), salt, pbkdf2Iterations, aesKeyLen)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("gcm: %w", err)
	}
	nonce := make([]byte, gcmNonceLen)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("generate nonce: %w", err)
	}
	ciphertext := gcm.Seal(nil, nonce, jsonData, nil)
	// blob = salt(16) + nonce(12) + ciphertext(variable)
	blob := make([]byte, 0, pbkdf2SaltLen+gcmNonceLen+len(ciphertext))
	blob = append(blob, salt...)
	blob = append(blob, nonce...)
	blob = append(blob, ciphertext...)
	return blob, nil
}

func decryptKeys(blob []byte, passphrase string) ([]TOTPKey, error) {
	minLen := pbkdf2SaltLen + gcmNonceLen + aes.BlockSize // at least salt+nonce+tag
	if len(blob) < minLen {
		return nil, fmt.Errorf("encrypted data too short")
	}
	salt := blob[:pbkdf2SaltLen]
	nonce := blob[pbkdf2SaltLen : pbkdf2SaltLen+gcmNonceLen]
	ciphertext := blob[pbkdf2SaltLen+gcmNonceLen:]
	key := pbkdf2SHA256([]byte(passphrase), salt, pbkdf2Iterations, aesKeyLen)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("gcm: %w", err)
	}
	plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, fmt.Errorf("wrong passphrase or corrupted data")
	}
	var payload encryptedPayload
	if err := json.Unmarshal(plaintext, &payload); err != nil {
		return nil, fmt.Errorf("unmarshal payload: %w", err)
	}
	if payload.Sentinel != sentinelValue {
		return nil, fmt.Errorf("wrong passphrase or corrupted data")
	}
	return payload.Keys, nil
}

// ------------------------------------------------------------
// Theme System
// ------------------------------------------------------------

type themeColors struct {
	windowBg           uintptr
	codeColor          uintptr
	countdownColor     uintptr
	hintColor          uintptr
	hintSubColor       uintptr
	separatorColor     uintptr
	progressBg         uintptr
	progressGreen      uintptr
	progressOrange     uintptr
	progressRed        uintptr
	btnPrimaryBg       uintptr
	btnPrimaryPressed  uintptr
	btnPrimaryText     uintptr
	btnSecondaryBg     uintptr
	btnSecondaryPressed uintptr
	btnSecondaryText   uintptr
	editBg             uintptr
	editText           uintptr
	labelText          uintptr
}

var lightTheme = themeColors{
	windowBg:           rgb(255, 255, 255),
	codeColor:          rgb(25, 118, 210),
	countdownColor:     rgb(117, 117, 117),
	hintColor:          rgb(158, 158, 158),
	hintSubColor:       rgb(189, 189, 189),
	separatorColor:     rgb(230, 230, 230),
	progressBg:         rgb(232, 232, 232),
	progressGreen:      rgb(67, 160, 71),
	progressOrange:     rgb(251, 140, 0),
	progressRed:        rgb(229, 57, 53),
	btnPrimaryBg:       rgb(25, 118, 210),
	btnPrimaryPressed:  rgb(13, 71, 161),
	btnPrimaryText:     rgb(255, 255, 255),
	btnSecondaryBg:     rgb(230, 230, 230),
	btnSecondaryPressed: rgb(200, 200, 200),
	btnSecondaryText:   rgb(66, 66, 66),
	editBg:             rgb(255, 255, 255),
	editText:           rgb(33, 33, 33),
	labelText:          rgb(50, 50, 50),
}

var darkTheme = themeColors{
	windowBg:           rgb(32, 32, 32),
	codeColor:          rgb(100, 181, 246),
	countdownColor:     rgb(176, 176, 176),
	hintColor:          rgb(120, 120, 120),
	hintSubColor:       rgb(90, 90, 90),
	separatorColor:     rgb(55, 55, 55),
	progressBg:         rgb(60, 60, 60),
	progressGreen:      rgb(102, 187, 106),
	progressOrange:     rgb(255, 183, 77),
	progressRed:        rgb(239, 83, 80),
	btnPrimaryBg:       rgb(66, 165, 245),
	btnPrimaryPressed:  rgb(30, 136, 229),
	btnPrimaryText:     rgb(0, 0, 0),
	btnSecondaryBg:     rgb(66, 66, 66),
	btnSecondaryPressed: rgb(85, 85, 85),
	btnSecondaryText:   rgb(210, 210, 210),
	editBg:             rgb(45, 45, 45),
	editText:           rgb(224, 224, 224),
	labelText:          rgb(224, 224, 224),
}

var (
	currentTheme   *themeColors
	isDark         bool
	hBrushWindowBg uintptr
	hBrushEditBg   uintptr
)

func rgb(r, g, b byte) uintptr {
	return uintptr(uint32(r) | uint32(g)<<8 | uint32(b)<<16)
}

func updateThemeBrushes() {
	if hBrushWindowBg != 0 {
		pDeleteObject.Call(hBrushWindowBg)
	}
	if hBrushEditBg != 0 {
		pDeleteObject.Call(hBrushEditBg)
	}
	hBrushWindowBg, _, _ = pCreateSolidBrush.Call(currentTheme.windowBg)
	hBrushEditBg, _, _ = pCreateSolidBrush.Call(currentTheme.editBg)
}

func isWindowsDarkMode() bool {
	var hKey syscall.Handle
	subKey, _ := syscall.UTF16PtrFromString(`Software\Microsoft\Windows\CurrentVersion\Themes\Personalize`)
	err := syscall.RegOpenKeyEx(syscall.HKEY_CURRENT_USER, subKey, 0, syscall.KEY_READ, &hKey)
	if err != nil {
		return false
	}
	defer syscall.RegCloseKey(hKey)

	var valType, val uint32
	valLen := uint32(4)
	valueName, _ := syscall.UTF16PtrFromString("AppsUseLightTheme")
	err = syscall.RegQueryValueEx(hKey, valueName, nil, &valType, (*byte)(unsafe.Pointer(&val)), &valLen)
	if err != nil {
		return false
	}
	return val == 0 // 0 = dark, 1 = light
}

func setDarkTitleBar(hwnd uintptr, dark bool) {
	val := uint32(0)
	if dark {
		val = 1
	}
	r, _, _ := pDwmSetWindowAttribute.Call(hwnd, 20,
		uintptr(unsafe.Pointer(&val)), 4)
	if r != 0 {
		pDwmSetWindowAttribute.Call(hwnd, 19,
			uintptr(unsafe.Pointer(&val)), 4)
	}
}

func setControlTheme(hwnd uintptr, dark bool) {
	if dark {
		s, _ := syscall.UTF16PtrFromString("DarkMode_Explorer")
		pSetWindowTheme.Call(hwnd, uintptr(unsafe.Pointer(s)), 0)
	} else {
		s, _ := syscall.UTF16PtrFromString("Explorer")
		pSetWindowTheme.Call(hwnd, uintptr(unsafe.Pointer(s)), 0)
	}
}

func applyTheme() {
	if isDark {
		currentTheme = &darkTheme
	} else {
		currentTheme = &lightTheme
	}
	updateThemeBrushes()

	if hWndMain != 0 {
		setDarkTitleBar(hWndMain, isDark)
		setControlTheme(hWndCombo, isDark)

		// Update toggle button text
		text := "\u263E" // ☾ moon — click to go dark
		if isDark {
			text = "\u2600" // ☀ sun — click to go light
		}
		setWindowText(hWndBtnTheme, text)

		const rdwInvalidate = 0x0001
		const rdwErase = 0x0004
		const rdwAllChildren = 0x0080
		pRedrawWindow.Call(hWndMain, 0, 0, rdwInvalidate|rdwErase|rdwAllChildren)
	}
}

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

func validateSecret(secret string) bool {
	s := strings.ToUpper(strings.TrimSpace(secret))
	if len(s) == 0 {
		return false
	}
	if pad := len(s) % 8; pad != 0 {
		s += strings.Repeat("=", 8-pad)
	}
	_, err := base32.StdEncoding.DecodeString(s)
	return err == nil
}

// ------------------------------------------------------------
// Temp file naming
// ------------------------------------------------------------

func tempFilePath() string {
	dir := filepath.Dir(exePath)
	base := filepath.Base(exePath)
	return filepath.Join(dir, "~$"+base+".tmp")
}

func swapScriptPath() string {
	dir := filepath.Dir(exePath)
	base := filepath.Base(exePath)
	return filepath.Join(dir, "~$"+base+".swap.cmd")
}

// ------------------------------------------------------------
// PE Overlay I/O
// ------------------------------------------------------------

// overlayType indicates what kind of overlay was found.
type overlayType int

const (
	overlayNone      overlayType = iota
	overlayPlaintext             // legacy TOTPKEYS magic — unencrypted JSON
	overlayEncrypted             // ENCRKEYS magic — encrypted blob
)

// readOverlayBlob reads the raw overlay payload and its type from a file.
func readOverlayBlob(path string) ([]byte, overlayType) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, overlayNone
	}
	if len(data) < 12 {
		return nil, overlayNone
	}
	footer := data[len(data)-12:]
	magic := footer[4:]
	blobLen := binary.LittleEndian.Uint32(footer[:4])
	if int(blobLen) > len(data)-12 {
		return nil, overlayNone
	}
	blob := data[len(data)-12-int(blobLen) : len(data)-12]
	if string(magic) == string(encryptedMagic) {
		return blob, overlayEncrypted
	}
	if string(magic) == string(overlayMagic) {
		return blob, overlayPlaintext
	}
	return nil, overlayNone
}

// readKeysFromFile reads plaintext (legacy) keys from a file overlay.
func readKeysFromFile(path string) []TOTPKey {
	blob, ot := readOverlayBlob(path)
	if ot != overlayPlaintext || blob == nil {
		return nil
	}
	var result []TOTPKey
	if err := json.Unmarshal(blob, &result); err != nil {
		return nil
	}
	return result
}

func loadKeys() []TOTPKey {
	if exePath == "" {
		return nil
	}
	tmpPath := tempFilePath()
	if _, err := os.Stat(tmpPath); err == nil {
		if k := readKeysFromFile(tmpPath); k != nil {
			return k
		}
	}
	return readKeysFromFile(exePath)
}

func stripOverlay(data []byte) []byte {
	if len(data) < 12 {
		return data
	}
	footer := data[len(data)-12:]
	magic := footer[4:]
	if string(magic) == string(overlayMagic) || string(magic) == string(encryptedMagic) {
		blobLen := binary.LittleEndian.Uint32(footer[:4])
		if int(blobLen) <= len(data)-12 {
			return data[:len(data)-12-int(blobLen)]
		}
	}
	return data
}

func writeKeysToOverlay(k []TOTPKey) error {
	if exePath == "" {
		return fmt.Errorf("exe path not resolved")
	}
	data, err := os.ReadFile(exePath)
	if err != nil {
		return fmt.Errorf("read exe: %w", err)
	}
	cleanData := stripOverlay(data)

	var payload []byte
	var magic []byte
	if passphrase != "" {
		payload, err = encryptKeys(k, passphrase)
		if err != nil {
			return fmt.Errorf("encrypt: %w", err)
		}
		magic = encryptedMagic
	} else {
		payload, err = json.Marshal(k)
		if err != nil {
			return fmt.Errorf("marshal keys: %w", err)
		}
		magic = overlayMagic
	}

	lenBuf := make([]byte, 4)
	binary.LittleEndian.PutUint32(lenBuf, uint32(len(payload)))
	newData := make([]byte, 0, len(cleanData)+len(payload)+12)
	newData = append(newData, cleanData...)
	newData = append(newData, payload...)
	newData = append(newData, lenBuf...)
	newData = append(newData, magic...)
	tmpPath := tempFilePath()
	if err := os.WriteFile(tmpPath, newData, 0755); err != nil {
		return fmt.Errorf("write temp: %w", err)
	}
	// Set hidden attribute on Windows
	p, _ := syscall.UTF16PtrFromString(tmpPath)
	syscall.SetFileAttributes(p, syscall.FILE_ATTRIBUTE_HIDDEN)
	pendingSwap = true
	return nil
}

func launchSwapScript() error {
	pid := os.Getpid()
	tmpPath := tempFilePath()
	batPath := swapScriptPath()
	script := fmt.Sprintf("@echo off\r\n"+
		":wait\r\n"+
		"tasklist /FI \"PID eq %d\" 2>nul | find \"%d\" >nul\r\n"+
		"if not errorlevel 1 (\r\n"+
		"    timeout /t 1 /nobreak >nul\r\n"+
		"    goto wait\r\n"+
		")\r\n"+
		"copy /y \"%s\" \"%s\" >nul\r\n"+
		"if not errorlevel 1 del \"%s\"\r\n"+
		"del \"%%~f0\"\r\n",
		pid, pid, tmpPath, exePath, tmpPath)
	if err := os.WriteFile(batPath, []byte(script), 0755); err != nil {
		return fmt.Errorf("write batch: %w", err)
	}
	bp, _ := syscall.UTF16PtrFromString(batPath)
	syscall.SetFileAttributes(bp, syscall.FILE_ATTRIBUTE_HIDDEN)
	cmdLine, _ := syscall.UTF16PtrFromString(fmt.Sprintf(`cmd.exe /C "%s"`, batPath))
	var si syscall.StartupInfo
	si.Cb = uint32(unsafe.Sizeof(si))
	var pi syscall.ProcessInformation
	const createNoWindow = 0x08000000
	err := syscall.CreateProcess(nil, cmdLine, nil, nil, false,
		createNoWindow, nil, nil, &si, &pi)
	if err != nil {
		os.Remove(batPath)
		return fmt.Errorf("launch swap: %w", err)
	}
	syscall.CloseHandle(syscall.Handle(pi.Thread))
	syscall.CloseHandle(syscall.Handle(pi.Process))
	return nil
}

// ------------------------------------------------------------
// Win32 Constants
// ------------------------------------------------------------

const (
	wsCaption      = 0x00C00000
	wsSysMenu      = 0x00080000
	wsVisible      = 0x10000000
	wsChild        = 0x40000000
	wsTabStop      = 0x00010000
	wsBorder       = 0x00800000
	wsClipChildren = 0x02000000

	wsExTopmost    = 0x00000008
	wsExToolWindow = 0x00000080

	wmCreate         = 0x0001
	wmDestroy        = 0x0002
	wmClose          = 0x0010
	wmPaint          = 0x000F
	wmEraseBkgnd     = 0x0014
	wmCommand        = 0x0111
	wmTimer          = 0x0113
	wmSetFont        = 0x0030
	wmSetIcon        = 0x0080
	wmDrawItem       = 0x002B
	wmCtlColorEdit    = 0x0133
	wmCtlColorListBox = 0x0134
	wmCtlColorStatic  = 0x0138

	dtCenter     = 0x0001
	dtSingleLine = 0x0020
	dtVCenter    = 0x0004
	dtNoPrefix   = 0x0800

	bkTransparent = 1

	colorWindow = 5

	smCxScreen = 0
	smCyScreen = 1

	csHRedraw = 0x0002
	csVRedraw = 0x0001

	swShow = 5

	idcArrow = 32512
	timerID  = 1

	windowWidth  = 360
	windowHeight = 210

	idCombo    = 100
	idBtnAdd   = 101
	idBtnDel   = 102
	idBtnTheme = 103
	idEditName = 200
	idEditKey  = 201
	idBtnOK    = 202
	idBtnCancel = 203

	cbsDropDownList = 0x0003
	cbAddString     = 0x0143
	cbSetCurSel     = 0x014E
	cbGetCurSel     = 0x0147
	cbResetContent  = 0x014B
	cbnSelChange    = 1

	esAutoHScroll = 0x0080
	esPassword    = 0x0020

	mbOK           = 0x00000000
	mbYesNo        = 0x00000004
	mbIconQuestion = 0x00000020
	mbIconError    = 0x00000010
	idYes          = 6

	psSolid = 0

	iconSmall = 0
	iconBig   = 1

	bsOwnerDraw = 0x0000000B
	odsSelected = 0x0001
	odsFocus    = 0x0010

	iccStandardClasses = 0x00004000
)

type initCommonControlsExS struct {
	dwSize uint32
	dwICC  uint32
}

// ------------------------------------------------------------
// Win32 Structs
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
	pt      struct{ x, y int32 }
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

type drawItemStruct struct {
	ctlType    uint32
	ctlID      uint32
	itemID     uint32
	itemAction uint32
	itemState  uint32
	hwndItem   uintptr
	hDC        uintptr
	rcItem     rect
	itemData   uintptr
}

// ------------------------------------------------------------
// Win32 API Bindings
// ------------------------------------------------------------

var (
	user32   = syscall.NewLazyDLL("user32.dll")
	gdi32    = syscall.NewLazyDLL("gdi32.dll")
	kernel32 = syscall.NewLazyDLL("kernel32.dll")
	comctl32 = syscall.NewLazyDLL("comctl32.dll")
	dwmapi   = syscall.NewLazyDLL("dwmapi.dll")
	uxtheme  = syscall.NewLazyDLL("uxtheme.dll")

	pRegisterClassExW     = user32.NewProc("RegisterClassExW")
	pCreateWindowExW      = user32.NewProc("CreateWindowExW")
	pShowWindow           = user32.NewProc("ShowWindow")
	pUpdateWindow         = user32.NewProc("UpdateWindow")
	pGetMessageW          = user32.NewProc("GetMessageW")
	pTranslateMessage     = user32.NewProc("TranslateMessage")
	pDispatchMessageW     = user32.NewProc("DispatchMessageW")
	pDefWindowProcW       = user32.NewProc("DefWindowProcW")
	pPostQuitMessage      = user32.NewProc("PostQuitMessage")
	pSetTimer             = user32.NewProc("SetTimer")
	pKillTimer            = user32.NewProc("KillTimer")
	pInvalidateRect       = user32.NewProc("InvalidateRect")
	pGetClientRect        = user32.NewProc("GetClientRect")
	pBeginPaint           = user32.NewProc("BeginPaint")
	pEndPaint             = user32.NewProc("EndPaint")
	pDrawTextW            = user32.NewProc("DrawTextW")
	pGetSystemMetrics     = user32.NewProc("GetSystemMetrics")
	pLoadCursorW          = user32.NewProc("LoadCursorW")
	pLoadImageW           = user32.NewProc("LoadImageW")
	pDestroyWindow        = user32.NewProc("DestroyWindow")
	pSendMessageW         = user32.NewProc("SendMessageW")
	pGetWindowTextW       = user32.NewProc("GetWindowTextW")
	pGetWindowTextLengthW = user32.NewProc("GetWindowTextLengthW")
	pSetWindowTextW       = user32.NewProc("SetWindowTextW")
	pEnableWindow         = user32.NewProc("EnableWindow")
	pMessageBoxW          = user32.NewProc("MessageBoxW")
	pSetFocus             = user32.NewProc("SetFocus")
	pFillRect             = user32.NewProc("FillRect")
	pIsDialogMessageW     = user32.NewProc("IsDialogMessageW")
	pRedrawWindow         = user32.NewProc("RedrawWindow")

	pCreateFontIndirectW = gdi32.NewProc("CreateFontIndirectW")
	pSelectObject        = gdi32.NewProc("SelectObject")
	pDeleteObject        = gdi32.NewProc("DeleteObject")
	pSetBkMode           = gdi32.NewProc("SetBkMode")
	pSetBkColor          = gdi32.NewProc("SetBkColor")
	pSetTextColor        = gdi32.NewProc("SetTextColor")
	pCreateSolidBrush    = gdi32.NewProc("CreateSolidBrush")
	pCreatePen           = gdi32.NewProc("CreatePen")
	pRoundRect           = gdi32.NewProc("RoundRect")

	pGetModuleHandleW = kernel32.NewProc("GetModuleHandleW")

	pSetProcessDPIAware   = user32.NewProc("SetProcessDPIAware")
	pInitCommonControlsEx = comctl32.NewProc("InitCommonControlsEx")
	pDwmSetWindowAttribute = dwmapi.NewProc("DwmSetWindowAttribute")
	pSetWindowTheme        = uxtheme.NewProc("SetWindowTheme")
)

// ------------------------------------------------------------
// Global State
// ------------------------------------------------------------

var (
	keys             []TOTPKey
	selectedIndex    int
	currentCode      string
	secondsRemaining int
	hFontCode        uintptr
	hFontLabel       uintptr
	hFontLabelBold   uintptr
	hFontSmall       uintptr
	hWndMain         uintptr
	hWndCombo        uintptr
	hWndBtnAdd       uintptr
	hWndBtnDel       uintptr
	hWndBtnTheme     uintptr
	exePath          string
	appIcon          uintptr
	appIconSm        uintptr
	pendingSwap      bool
	dlgHwnd          uintptr
	dlgEditName      uintptr
	dlgEditSecret    uintptr
	dlgDone          bool
	dlgAccepted      bool
	dlgClassReged    bool
	appHInstance     uintptr
	passphrase       string // held in memory for encrypt/decrypt
)

// ------------------------------------------------------------
// Helpers
// ------------------------------------------------------------

func createFont(height, weight int32, faceName string) uintptr {
	var lf logFont
	lf.lfHeight = height
	lf.lfWeight = weight
	lf.lfCharSet = 1
	lf.lfQuality = 5
	faceUTF16 := syscall.StringToUTF16(faceName)
	copy(lf.lfFaceName[:], faceUTF16)
	ret, _, _ := pCreateFontIndirectW.Call(uintptr(unsafe.Pointer(&lf)))
	return ret
}

func drawText(hdc syscall.Handle, text string, rc *rect, flags uint32) {
	s, _ := syscall.UTF16FromString(text)
	pDrawTextW.Call(uintptr(hdc), uintptr(unsafe.Pointer(&s[0])),
		uintptr(len(s)-1), uintptr(unsafe.Pointer(rc)), uintptr(flags))
}

func getWindowText(hwnd uintptr) string {
	length, _, _ := pGetWindowTextLengthW.Call(hwnd)
	if length == 0 {
		return ""
	}
	buf := make([]uint16, length+1)
	pGetWindowTextW.Call(hwnd, uintptr(unsafe.Pointer(&buf[0])), length+1)
	return syscall.UTF16ToString(buf)
}

func setWindowText(hwnd uintptr, text string) {
	s, _ := syscall.UTF16PtrFromString(text)
	pSetWindowTextW.Call(hwnd, uintptr(unsafe.Pointer(s)))
}

func refreshCode() {
	if len(keys) > 0 && selectedIndex >= 0 && selectedIndex < len(keys) {
		currentCode, secondsRemaining = generateTOTP(keys[selectedIndex].Secret)
	} else {
		currentCode = ""
		secondsRemaining = 0
	}
}

func populateComboBox() {
	pSendMessageW.Call(hWndCombo, cbResetContent, 0, 0)
	for _, k := range keys {
		s, _ := syscall.UTF16PtrFromString(k.Name)
		pSendMessageW.Call(hWndCombo, cbAddString, 0, uintptr(unsafe.Pointer(s)))
	}
	if len(keys) > 0 {
		if selectedIndex >= len(keys) {
			selectedIndex = len(keys) - 1
		}
		if selectedIndex < 0 {
			selectedIndex = 0
		}
		pSendMessageW.Call(hWndCombo, cbSetCurSel, uintptr(selectedIndex), 0)
	}
}

func setControlFont(hwnd, hFont uintptr) {
	pSendMessageW.Call(hwnd, wmSetFont, hFont, 1)
}

func messageBox(parent uintptr, text, caption string, flags uint32) int {
	t, _ := syscall.UTF16PtrFromString(text)
	c, _ := syscall.UTF16PtrFromString(caption)
	ret, _, _ := pMessageBoxW.Call(parent, uintptr(unsafe.Pointer(t)),
		uintptr(unsafe.Pointer(c)), uintptr(flags))
	return int(ret)
}

func loWord(v uintptr) uint16 { return uint16(v & 0xFFFF) }
func hiWord(v uintptr) uint16 { return uint16((v >> 16) & 0xFFFF) }

func drawRoundedBar(hdc uintptr, left, top, right, bottom, radius int32, color uintptr) {
	if right <= left {
		return
	}
	hBrush, _, _ := pCreateSolidBrush.Call(color)
	hPen, _, _ := pCreatePen.Call(psSolid, 1, color)
	oldBrush, _, _ := pSelectObject.Call(hdc, hBrush)
	oldPen, _, _ := pSelectObject.Call(hdc, hPen)
	pRoundRect.Call(hdc, uintptr(left), uintptr(top),
		uintptr(right), uintptr(bottom), uintptr(radius), uintptr(radius))
	pSelectObject.Call(hdc, oldPen)
	pSelectObject.Call(hdc, oldBrush)
	pDeleteObject.Call(hPen)
	pDeleteObject.Call(hBrush)
}

func drawSeparator(hdc uintptr, y, left, right int32, color uintptr) {
	rc := rect{left: left, top: y, right: right, bottom: y + 1}
	hBrush, _, _ := pCreateSolidBrush.Call(color)
	pFillRect.Call(hdc, uintptr(unsafe.Pointer(&rc)), hBrush)
	pDeleteObject.Call(hBrush)
}

func drawOwnerButton(dis *drawItemStruct) {
	isPrimary := dis.ctlID == idBtnAdd || dis.ctlID == idBtnOK || dis.ctlID == idPassOK
	isPressed := dis.itemState&odsSelected != 0

	var bgColor, txtColor uintptr
	if isPrimary {
		bgColor = currentTheme.btnPrimaryBg
		if isPressed {
			bgColor = currentTheme.btnPrimaryPressed
		}
		txtColor = currentTheme.btnPrimaryText
	} else {
		bgColor = currentTheme.btnSecondaryBg
		if isPressed {
			bgColor = currentTheme.btnSecondaryPressed
		}
		txtColor = currentTheme.btnSecondaryText
	}

	// Fill entire rect with window background first to clear corners
	pFillRect.Call(dis.hDC, uintptr(unsafe.Pointer(&dis.rcItem)), hBrushWindowBg)

	drawRoundedBar(dis.hDC, dis.rcItem.left, dis.rcItem.top,
		dis.rcItem.right, dis.rcItem.bottom, 4, bgColor)

	pSetBkMode.Call(dis.hDC, bkTransparent)
	pSetTextColor.Call(dis.hDC, txtColor)
	oldFont, _, _ := pSelectObject.Call(dis.hDC, hFontLabel)
	text := getWindowText(dis.hwndItem)
	rc := dis.rcItem
	drawText(syscall.Handle(dis.hDC), text, &rc, dtCenter|dtSingleLine|dtVCenter|dtNoPrefix)
	pSelectObject.Call(dis.hDC, oldFont)
}

func handleEraseBkgnd(hwnd uintptr, wParam uintptr) uintptr {
	var rc rect
	pGetClientRect.Call(hwnd, uintptr(unsafe.Pointer(&rc)))
	pFillRect.Call(wParam, uintptr(unsafe.Pointer(&rc)), hBrushWindowBg)
	return 1
}

// ------------------------------------------------------------
// Window Procedure — Main Window
// ------------------------------------------------------------

func wndProc(hwnd syscall.Handle, message uint32, wParam, lParam uintptr) uintptr {
	switch message {
	case wmCreate:
		hWndMain = uintptr(hwnd)

		comboClass, _ := syscall.UTF16PtrFromString("ComboBox")
		hWndCombo, _, _ = pCreateWindowExW.Call(0,
			uintptr(unsafe.Pointer(comboClass)), 0,
			uintptr(uint32(wsChild|wsVisible|wsTabStop)|cbsDropDownList),
			12, 10, 224, 200,
			uintptr(hwnd), idCombo, appHInstance, 0)
		setControlFont(hWndCombo, hFontSmall)

		btnClass, _ := syscall.UTF16PtrFromString("Button")

		btnAddText, _ := syscall.UTF16PtrFromString("+")
		hWndBtnAdd, _, _ = pCreateWindowExW.Call(0,
			uintptr(unsafe.Pointer(btnClass)), uintptr(unsafe.Pointer(btnAddText)),
			uintptr(uint32(wsChild|wsVisible|wsTabStop|bsOwnerDraw)),
			242, 9, 28, 26,
			uintptr(hwnd), idBtnAdd, appHInstance, 0)

		btnDelText, _ := syscall.UTF16PtrFromString("\u2013")
		hWndBtnDel, _, _ = pCreateWindowExW.Call(0,
			uintptr(unsafe.Pointer(btnClass)), uintptr(unsafe.Pointer(btnDelText)),
			uintptr(uint32(wsChild|wsVisible|wsTabStop|bsOwnerDraw)),
			274, 9, 28, 26,
			uintptr(hwnd), idBtnDel, appHInstance, 0)

		// Theme toggle button
		toggleText := "\u263E" // ☾
		if isDark {
			toggleText = "\u2600" // ☀
		}
		tt, _ := syscall.UTF16PtrFromString(toggleText)
		hWndBtnTheme, _, _ = pCreateWindowExW.Call(0,
			uintptr(unsafe.Pointer(btnClass)), uintptr(unsafe.Pointer(tt)),
			uintptr(uint32(wsChild|wsVisible|wsTabStop|bsOwnerDraw)),
			312, 9, 30, 26,
			uintptr(hwnd), idBtnTheme, appHInstance, 0)

		// Apply theme to controls
		setControlTheme(hWndCombo, isDark)

		populateComboBox()
		refreshCode()
		pSetTimer.Call(uintptr(hwnd), timerID, 1000, 0)
		return 0

	case wmEraseBkgnd:
		return handleEraseBkgnd(uintptr(hwnd), wParam)

	case wmDrawItem:
		dis := (*drawItemStruct)(unsafe.Pointer(lParam))
		drawOwnerButton(dis)
		return 1

	case wmCtlColorListBox:
		pSetTextColor.Call(wParam, currentTheme.editText)
		pSetBkColor.Call(wParam, currentTheme.editBg)
		return hBrushEditBg

	case wmCommand:
		controlID := loWord(wParam)
		notifyCode := hiWord(wParam)
		switch controlID {
		case idCombo:
			if notifyCode == cbnSelChange {
				idx, _, _ := pSendMessageW.Call(hWndCombo, cbGetCurSel, 0, 0)
				selectedIndex = int(idx)
				refreshCode()
				pInvalidateRect.Call(uintptr(hwnd), 0, 1)
			}
		case idBtnAdd:
			if notifyCode == 0 {
				showAddKeyDialog(uintptr(hwnd))
			}
		case idBtnDel:
			if notifyCode == 0 {
				removeSelectedKey(uintptr(hwnd))
			}
		case idBtnTheme:
			if notifyCode == 0 {
				isDark = !isDark
				applyTheme()
			}
		}
		return 0

	case wmTimer:
		refreshCode()
		pInvalidateRect.Call(uintptr(hwnd), 0, 1)
		return 0

	case wmPaint:
		var ps paintStruct
		hdc, _, _ := pBeginPaint.Call(uintptr(hwnd), uintptr(unsafe.Pointer(&ps)))
		var clientRect rect
		pGetClientRect.Call(uintptr(hwnd), uintptr(unsafe.Pointer(&clientRect)))
		pSetBkMode.Call(hdc, bkTransparent)

		drawSeparator(hdc, 42, 0, clientRect.right, currentTheme.separatorColor)

		if len(keys) == 0 {
			emptyRect := rect{left: clientRect.left, top: 60, right: clientRect.right, bottom: 85}
			oldFont, _, _ := pSelectObject.Call(hdc, hFontLabel)
			pSetTextColor.Call(hdc, currentTheme.hintColor)
			drawText(syscall.Handle(hdc), "No keys configured", &emptyRect, dtCenter|dtSingleLine|dtNoPrefix)

			hintRect := rect{left: clientRect.left, top: 90, right: clientRect.right, bottom: 115}
			pSelectObject.Call(hdc, hFontSmall)
			pSetTextColor.Call(hdc, currentTheme.hintSubColor)
			drawText(syscall.Handle(hdc), "Click + to add a TOTP key", &hintRect, dtCenter|dtSingleLine|dtNoPrefix)
			pSelectObject.Call(hdc, oldFont)
		} else {
			codeRect := rect{left: clientRect.left, top: 48, right: clientRect.right, bottom: 108}
			oldFont, _, _ := pSelectObject.Call(hdc, hFontCode)
			pSetTextColor.Call(hdc, currentTheme.codeColor)
			drawText(syscall.Handle(hdc), currentCode, &codeRect, dtCenter|dtSingleLine|dtVCenter|dtNoPrefix)

			labelRect := rect{left: clientRect.left, top: 110, right: clientRect.right, bottom: 132}
			pSelectObject.Call(hdc, hFontLabel)
			pSetTextColor.Call(hdc, currentTheme.countdownColor)
			drawText(syscall.Handle(hdc), fmt.Sprintf("Expires in %ds", secondsRemaining),
				&labelRect, dtCenter|dtSingleLine|dtVCenter|dtNoPrefix)

			barMargin := int32(24)
			barHeight := int32(10)
			barTop := int32(142)
			barWidth := clientRect.right - 2*barMargin
			filledWidth := barWidth * int32(secondsRemaining) / 30
			radius := int32(5)

			drawRoundedBar(hdc, barMargin, barTop, barMargin+barWidth, barTop+barHeight,
				radius, currentTheme.progressBg)

			var barColor uintptr
			switch {
			case secondsRemaining > 15:
				barColor = currentTheme.progressGreen
			case secondsRemaining > 5:
				barColor = currentTheme.progressOrange
			default:
				barColor = currentTheme.progressRed
			}
			drawRoundedBar(hdc, barMargin, barTop, barMargin+filledWidth, barTop+barHeight,
				radius, barColor)

			pSelectObject.Call(hdc, oldFont)
		}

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
		if hFontLabelBold != 0 {
			pDeleteObject.Call(hFontLabelBold)
		}
		if hFontSmall != 0 {
			pDeleteObject.Call(hFontSmall)
		}
		if hBrushWindowBg != 0 {
			pDeleteObject.Call(hBrushWindowBg)
		}
		if hBrushEditBg != 0 {
			pDeleteObject.Call(hBrushEditBg)
		}
		if pendingSwap {
			launchSwapScript()
		}
		pPostQuitMessage.Call(0)
		return 0
	}

	ret, _, _ := pDefWindowProcW.Call(uintptr(hwnd), uintptr(message), wParam, lParam)
	return uintptr(ret)
}

// ------------------------------------------------------------
// Add Key Dialog
// ------------------------------------------------------------

func dlgWndProc(hwnd syscall.Handle, message uint32, wParam, lParam uintptr) uintptr {
	switch message {
	case wmCreate:
		dlgHwnd = uintptr(hwnd)

		// Dark title bar for dialog
		setDarkTitleBar(uintptr(hwnd), isDark)

		pSendMessageW.Call(uintptr(hwnd), wmSetIcon, iconSmall, appIconSm)
		pSendMessageW.Call(uintptr(hwnd), wmSetIcon, iconBig, appIcon)

		staticClass, _ := syscall.UTF16PtrFromString("Static")
		editClass, _ := syscall.UTF16PtrFromString("Edit")
		btnClass, _ := syscall.UTF16PtrFromString("Button")

		// "Name:" label — bold
		nameLabel, _ := syscall.UTF16PtrFromString("Name:")
		h, _, _ := pCreateWindowExW.Call(0,
			uintptr(unsafe.Pointer(staticClass)), uintptr(unsafe.Pointer(nameLabel)),
			uintptr(uint32(wsChild|wsVisible)),
			16, 20, 55, 20,
			uintptr(hwnd), 0, appHInstance, 0)
		setControlFont(h, hFontLabelBold)

		// Name edit — flat border
		dlgEditName, _, _ = pCreateWindowExW.Call(0,
			uintptr(unsafe.Pointer(editClass)), 0,
			uintptr(uint32(wsChild|wsVisible|wsTabStop|esAutoHScroll|wsBorder)),
			76, 17, 310, 26,
			uintptr(hwnd), idEditName, appHInstance, 0)
		setControlFont(dlgEditName, hFontLabel)
		setControlTheme(dlgEditName, isDark)

		// "Secret:" label — bold
		secretLabel, _ := syscall.UTF16PtrFromString("Secret:")
		h2, _, _ := pCreateWindowExW.Call(0,
			uintptr(unsafe.Pointer(staticClass)), uintptr(unsafe.Pointer(secretLabel)),
			uintptr(uint32(wsChild|wsVisible)),
			16, 58, 55, 20,
			uintptr(hwnd), 0, appHInstance, 0)
		setControlFont(h2, hFontLabelBold)

		// Secret edit — flat border
		dlgEditSecret, _, _ = pCreateWindowExW.Call(0,
			uintptr(unsafe.Pointer(editClass)), 0,
			uintptr(uint32(wsChild|wsVisible|wsTabStop|esAutoHScroll|wsBorder)),
			76, 55, 310, 26,
			uintptr(hwnd), idEditKey, appHInstance, 0)
		setControlFont(dlgEditSecret, hFontLabel)
		setControlTheme(dlgEditSecret, isDark)

		// OK button — owner-drawn primary
		okText, _ := syscall.UTF16PtrFromString("OK")
		pCreateWindowExW.Call(0,
			uintptr(unsafe.Pointer(btnClass)), uintptr(unsafe.Pointer(okText)),
			uintptr(uint32(wsChild|wsVisible|wsTabStop|bsOwnerDraw)),
			176, 100, 100, 32,
			uintptr(hwnd), idBtnOK, appHInstance, 0)

		// Cancel button — owner-drawn secondary
		cancelText, _ := syscall.UTF16PtrFromString("Cancel")
		pCreateWindowExW.Call(0,
			uintptr(unsafe.Pointer(btnClass)), uintptr(unsafe.Pointer(cancelText)),
			uintptr(uint32(wsChild|wsVisible|wsTabStop|bsOwnerDraw)),
			286, 100, 100, 32,
			uintptr(hwnd), idBtnCancel, appHInstance, 0)

		pSetFocus.Call(dlgEditName)
		return 0

	case wmEraseBkgnd:
		return handleEraseBkgnd(uintptr(hwnd), wParam)

	case wmCtlColorStatic:
		pSetTextColor.Call(wParam, currentTheme.labelText)
		pSetBkMode.Call(wParam, bkTransparent)
		return hBrushWindowBg

	case wmCtlColorEdit:
		pSetTextColor.Call(wParam, currentTheme.editText)
		pSetBkColor.Call(wParam, currentTheme.editBg)
		return hBrushEditBg

	case wmDrawItem:
		dis := (*drawItemStruct)(unsafe.Pointer(lParam))
		drawOwnerButton(dis)
		return 1

	case wmCommand:
		controlID := loWord(wParam)
		switch controlID {
		case idBtnOK:
			name := strings.TrimSpace(getWindowText(dlgEditName))
			secret := strings.TrimSpace(getWindowText(dlgEditSecret))
			if name == "" {
				messageBox(uintptr(hwnd), "Please enter a name.", "Add Key", mbOK|mbIconError)
				pSetFocus.Call(dlgEditName)
				return 0
			}
			if secret == "" || !validateSecret(secret) {
				messageBox(uintptr(hwnd), "Please enter a valid Base32 secret.", "Add Key", mbOK|mbIconError)
				pSetFocus.Call(dlgEditSecret)
				return 0
			}
			keys = append(keys, TOTPKey{Name: name, Secret: secret})
			if err := writeKeysToOverlay(keys); err != nil {
				messageBox(uintptr(hwnd), fmt.Sprintf("Failed to save: %s", err.Error()),
					"Error", mbOK|mbIconError)
				keys = keys[:len(keys)-1]
				return 0
			}
			selectedIndex = len(keys) - 1
			populateComboBox()
			refreshCode()
			pInvalidateRect.Call(hWndMain, 0, 1)
			dlgAccepted = true
			dlgDone = true
			pDestroyWindow.Call(uintptr(hwnd))
			return 0
		case idBtnCancel:
			dlgDone = true
			pDestroyWindow.Call(uintptr(hwnd))
			return 0
		}
		return 0

	case wmClose:
		dlgDone = true
		pDestroyWindow.Call(uintptr(hwnd))
		return 0

	case wmDestroy:
		dlgHwnd = 0
		return 0
	}

	ret, _, _ := pDefWindowProcW.Call(uintptr(hwnd), uintptr(message), wParam, lParam)
	return uintptr(ret)
}

var dlgCallback = syscall.NewCallback(dlgWndProc)

func registerDlgClass() {
	if dlgClassReged {
		return
	}
	dlgClassReged = true
	hCursor, _, _ := pLoadCursorW.Call(0, idcArrow)
	className, _ := syscall.UTF16PtrFromString("TOTPAddDlg")
	wc := wndClassExW{
		cbSize:        uint32(unsafe.Sizeof(wndClassExW{})),
		style:         csHRedraw | csVRedraw,
		lpfnWndProc:   dlgCallback,
		hInstance:     syscall.Handle(appHInstance),
		hIcon:         syscall.Handle(appIcon),
		hCursor:       syscall.Handle(hCursor),
		hbrBackground: syscall.Handle(colorWindow + 1),
		lpszClassName: className,
		hIconSm:       syscall.Handle(appIconSm),
	}
	pRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))
}

func showAddKeyDialog(parent uintptr) {
	registerDlgClass()
	pEnableWindow.Call(parent, 0)
	dlgDone = false
	dlgAccepted = false

	screenW, _, _ := pGetSystemMetrics.Call(smCxScreen)
	screenH, _, _ := pGetSystemMetrics.Call(smCyScreen)
	dlgW, dlgH := 420, 180
	posX := (int(screenW) - dlgW) / 2
	posY := (int(screenH) - dlgH) / 2

	className, _ := syscall.UTF16PtrFromString("TOTPAddDlg")
	title, _ := syscall.UTF16PtrFromString("Add TOTP Key")
	pCreateWindowExW.Call(0,
		uintptr(unsafe.Pointer(className)), uintptr(unsafe.Pointer(title)),
		uintptr(uint32(wsCaption|wsSysMenu|wsVisible|wsClipChildren)),
		uintptr(posX), uintptr(posY), uintptr(dlgW), uintptr(dlgH),
		parent, 0, appHInstance, 0)

	var m msg
	for !dlgDone {
		ret, _, _ := pGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if ret == 0 {
			pPostQuitMessage.Call(uintptr(m.wParam))
			break
		}
		if dlgHwnd != 0 {
			isDlg, _, _ := pIsDialogMessageW.Call(dlgHwnd, uintptr(unsafe.Pointer(&m)))
			if isDlg != 0 {
				continue
			}
		}
		pTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
		pDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
	}

	pEnableWindow.Call(parent, 1)
	pSetFocus.Call(parent)
}

// ------------------------------------------------------------
// Remove Key
// ------------------------------------------------------------

func removeSelectedKey(parent uintptr) {
	if len(keys) == 0 || selectedIndex < 0 || selectedIndex >= len(keys) {
		return
	}
	name := keys[selectedIndex].Name
	if messageBox(parent, fmt.Sprintf("Remove key \"%s\"?", name),
		"Remove Key", mbYesNo|mbIconQuestion) != idYes {
		return
	}
	keys = append(keys[:selectedIndex], keys[selectedIndex+1:]...)
	if err := writeKeysToOverlay(keys); err != nil {
		messageBox(parent, fmt.Sprintf("Failed to save: %s", err.Error()),
			"Error", mbOK|mbIconError)
	}
	if selectedIndex >= len(keys) {
		selectedIndex = len(keys) - 1
	}
	if selectedIndex < 0 {
		selectedIndex = 0
	}
	populateComboBox()
	refreshCode()
	pInvalidateRect.Call(hWndMain, 0, 1)
}

// ------------------------------------------------------------
// Passphrase Dialog
// ------------------------------------------------------------

var (
	passDlgHwnd       uintptr
	passDlgEditPass   uintptr
	passDlgEditConf   uintptr
	passDlgLblAttempt uintptr
	passDlgDone       bool
	passDlgAccepted   bool
	passDlgSetMode    bool // true = set new passphrase (with confirm), false = enter existing
	passDlgResult     string
	passDlgClassReged bool
)

const (
	idPassEdit    = 300
	idPassConfirm = 301
	idPassOK      = 302
	idPassCancel  = 303
)

func passDlgWndProc(hwnd syscall.Handle, message uint32, wParam, lParam uintptr) uintptr {
	switch message {
	case wmCreate:
		passDlgHwnd = uintptr(hwnd)
		setDarkTitleBar(uintptr(hwnd), isDark)
		pSendMessageW.Call(uintptr(hwnd), wmSetIcon, iconSmall, appIconSm)
		pSendMessageW.Call(uintptr(hwnd), wmSetIcon, iconBig, appIcon)

		staticClass, _ := syscall.UTF16PtrFromString("Static")
		editClass, _ := syscall.UTF16PtrFromString("Edit")
		btnClass, _ := syscall.UTF16PtrFromString("Button")

		passLabel, _ := syscall.UTF16PtrFromString("Passphrase:")
		h, _, _ := pCreateWindowExW.Call(0,
			uintptr(unsafe.Pointer(staticClass)), uintptr(unsafe.Pointer(passLabel)),
			uintptr(uint32(wsChild|wsVisible)),
			16, 20, 90, 20,
			uintptr(hwnd), 0, appHInstance, 0)
		setControlFont(h, hFontLabelBold)

		passDlgEditPass, _, _ = pCreateWindowExW.Call(0,
			uintptr(unsafe.Pointer(editClass)), 0,
			uintptr(uint32(wsChild|wsVisible|wsTabStop|esAutoHScroll|wsBorder|esPassword)),
			110, 17, 270, 26,
			uintptr(hwnd), idPassEdit, appHInstance, 0)
		setControlFont(passDlgEditPass, hFontLabel)
		setControlTheme(passDlgEditPass, isDark)

		btnY := 58
		if passDlgSetMode {
			confLabel, _ := syscall.UTF16PtrFromString("Confirm:")
			h2, _, _ := pCreateWindowExW.Call(0,
				uintptr(unsafe.Pointer(staticClass)), uintptr(unsafe.Pointer(confLabel)),
				uintptr(uint32(wsChild|wsVisible)),
				16, 58, 90, 20,
				uintptr(hwnd), 0, appHInstance, 0)
			setControlFont(h2, hFontLabelBold)

			passDlgEditConf, _, _ = pCreateWindowExW.Call(0,
				uintptr(unsafe.Pointer(editClass)), 0,
				uintptr(uint32(wsChild|wsVisible|wsTabStop|esAutoHScroll|wsBorder|esPassword)),
				110, 55, 270, 26,
				uintptr(hwnd), idPassConfirm, appHInstance, 0)
			setControlFont(passDlgEditConf, hFontLabel)
			setControlTheme(passDlgEditConf, isDark)
			btnY = 96
		} else {
			passDlgEditConf = 0
			// Attempt label (updated externally before showing)
			passDlgLblAttempt, _, _ = pCreateWindowExW.Call(0,
				uintptr(unsafe.Pointer(staticClass)), 0,
				uintptr(uint32(wsChild|wsVisible)),
				16, 50, 200, 20,
				uintptr(hwnd), 0, appHInstance, 0)
			setControlFont(passDlgLblAttempt, hFontSmall)
		}

		okText, _ := syscall.UTF16PtrFromString("OK")
		pCreateWindowExW.Call(0,
			uintptr(unsafe.Pointer(btnClass)), uintptr(unsafe.Pointer(okText)),
			uintptr(uint32(wsChild|wsVisible|wsTabStop|bsOwnerDraw)),
			176, uintptr(btnY), 100, 32,
			uintptr(hwnd), idPassOK, appHInstance, 0)

		cancelText, _ := syscall.UTF16PtrFromString("Cancel")
		pCreateWindowExW.Call(0,
			uintptr(unsafe.Pointer(btnClass)), uintptr(unsafe.Pointer(cancelText)),
			uintptr(uint32(wsChild|wsVisible|wsTabStop|bsOwnerDraw)),
			286, uintptr(btnY), 100, 32,
			uintptr(hwnd), idPassCancel, appHInstance, 0)

		pSetFocus.Call(passDlgEditPass)
		return 0

	case wmEraseBkgnd:
		return handleEraseBkgnd(uintptr(hwnd), wParam)

	case wmCtlColorStatic:
		pSetTextColor.Call(wParam, currentTheme.labelText)
		pSetBkColor.Call(wParam, currentTheme.windowBg)
		return hBrushWindowBg

	case wmCtlColorEdit:
		pSetTextColor.Call(wParam, currentTheme.editText)
		pSetBkColor.Call(wParam, currentTheme.editBg)
		return hBrushEditBg

	case wmDrawItem:
		dis := (*drawItemStruct)(unsafe.Pointer(lParam))
		drawOwnerButton(dis)
		return 1

	case wmCommand:
		controlID := loWord(wParam)
		switch controlID {
		case 1: // IDOK — Enter key via IsDialogMessageW
			pSendMessageW.Call(uintptr(hwnd), wmCommand, idPassOK, 0)
			return 0
		case idPassOK:
			p := getWindowText(passDlgEditPass)
			if len(p) == 0 {
				messageBox(uintptr(hwnd), "Passphrase cannot be empty.", "Error", mbOK|mbIconError)
				return 0
			}
			if passDlgSetMode {
				c := getWindowText(passDlgEditConf)
				if p != c {
					messageBox(uintptr(hwnd), "Passphrases do not match.", "Error", mbOK|mbIconError)
					setWindowText(passDlgEditConf, "")
					pSetFocus.Call(passDlgEditConf)
					return 0
				}
			}
			passDlgResult = p
			passDlgAccepted = true
			passDlgDone = true
			pDestroyWindow.Call(uintptr(hwnd))

		case idPassCancel:
			passDlgResult = ""
			passDlgAccepted = false
			passDlgDone = true
			pDestroyWindow.Call(uintptr(hwnd))
		}
		return 0

	case wmClose:
		passDlgResult = ""
		passDlgAccepted = false
		passDlgDone = true
		pDestroyWindow.Call(uintptr(hwnd))
		return 0

	case wmDestroy:
		passDlgHwnd = 0
		return 0
	}

	ret, _, _ := pDefWindowProcW.Call(uintptr(hwnd), uintptr(message), wParam, lParam)
	return uintptr(ret)
}

var passDlgCallback = syscall.NewCallback(passDlgWndProc)

func registerPassDlgClass() {
	if passDlgClassReged {
		return
	}
	passDlgClassReged = true
	hCursor, _, _ := pLoadCursorW.Call(0, idcArrow)
	className, _ := syscall.UTF16PtrFromString("TOTPPassDlg")
	wc := wndClassExW{
		cbSize:        uint32(unsafe.Sizeof(wndClassExW{})),
		style:         csHRedraw | csVRedraw,
		lpfnWndProc:   passDlgCallback,
		hInstance:     syscall.Handle(appHInstance),
		hIcon:         syscall.Handle(appIcon),
		hCursor:       syscall.Handle(hCursor),
		hbrBackground: syscall.Handle(colorWindow + 1),
		lpszClassName: className,
		hIconSm:       syscall.Handle(appIconSm),
	}
	pRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))
}

// showPassphraseDialog shows a modal passphrase dialog.
// setMode=true shows confirm field for setting a new passphrase.
// setMode=false shows a single field for entering an existing passphrase.
// attemptText is shown in enter mode (e.g., "Attempt 1 of 3").
// Returns the passphrase and true if accepted, or "" and false if cancelled.
func showPassphraseDialog(parent uintptr, setMode bool, attemptText string) (string, bool) {
	registerPassDlgClass()
	if parent != 0 {
		pEnableWindow.Call(parent, 0)
	}
	passDlgDone = false
	passDlgAccepted = false
	passDlgResult = ""
	passDlgSetMode = setMode

	screenW, _, _ := pGetSystemMetrics.Call(smCxScreen)
	screenH, _, _ := pGetSystemMetrics.Call(smCyScreen)
	dlgW := 420
	dlgH := 140
	if setMode {
		dlgH = 180
	}
	posX := (int(screenW) - dlgW) / 2
	posY := (int(screenH) - dlgH) / 2

	title := "Enter Passphrase"
	if setMode {
		title = "Set Passphrase"
	}
	className, _ := syscall.UTF16PtrFromString("TOTPPassDlg")
	titleStr, _ := syscall.UTF16PtrFromString(title)
	pCreateWindowExW.Call(0,
		uintptr(unsafe.Pointer(className)), uintptr(unsafe.Pointer(titleStr)),
		uintptr(uint32(wsCaption|wsSysMenu|wsVisible|wsClipChildren)),
		uintptr(posX), uintptr(posY), uintptr(dlgW), uintptr(dlgH),
		parent, 0, appHInstance, 0)

	// Set attempt text after window is created
	if !setMode && passDlgLblAttempt != 0 && attemptText != "" {
		setWindowText(passDlgLblAttempt, attemptText)
	}

	var m msg
	for !passDlgDone {
		ret, _, _ := pGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if ret == 0 {
			pPostQuitMessage.Call(uintptr(m.wParam))
			break
		}
		if passDlgHwnd != 0 {
			isDlg, _, _ := pIsDialogMessageW.Call(passDlgHwnd, uintptr(unsafe.Pointer(&m)))
			if isDlg != 0 {
				continue
			}
		}
		pTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
		pDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
	}

	if parent != 0 {
		pEnableWindow.Call(parent, 1)
		pSetFocus.Call(parent)
	}
	return passDlgResult, passDlgAccepted
}

// ------------------------------------------------------------
// Main
// ------------------------------------------------------------

func main() {
	runtime.LockOSThread()

	var err error
	exePath, err = os.Executable()
	if err != nil {
		exePath = ""
	}

	if exePath != "" {
		os.Remove(tempFilePath())
		os.Remove(swapScriptPath())
		os.Remove(exePath + ".old")
	}

	// Detect Windows theme and initialize (needed before any dialog)
	isDark = isWindowsDarkMode()
	if isDark {
		currentTheme = &darkTheme
	} else {
		currentTheme = &lightTheme
	}
	updateThemeBrushes()

	pSetProcessDPIAware.Call()

	icc := initCommonControlsExS{
		dwSize: uint32(unsafe.Sizeof(initCommonControlsExS{})),
		dwICC:  iccStandardClasses,
	}
	pInitCommonControlsEx.Call(uintptr(unsafe.Pointer(&icc)))

	hInstance, _, _ := pGetModuleHandleW.Call(0)
	appHInstance = hInstance

	hCursor, _, _ := pLoadCursorW.Call(0, idcArrow)
	appIcon, _, _ = pLoadImageW.Call(hInstance, uintptr(1), 1, 0, 0, 0x00000040)
	appIconSm, _, _ = pLoadImageW.Call(hInstance, uintptr(1), 1, 16, 16, 0)

	// Create fonts early (needed for passphrase dialog)
	hFontCode = createFont(-40, 700, "Consolas")
	hFontLabel = createFont(-14, 400, "Segoe UI")
	hFontLabelBold = createFont(-14, 700, "Segoe UI")
	hFontSmall = createFont(-13, 400, "Segoe UI")

	// --- Passphrase-protected key loading ---
	keys = []TOTPKey{}
	if exePath != "" {
		// Check temp file first, then exe
		overlayPath := exePath
		tmpPath := tempFilePath()
		if _, err := os.Stat(tmpPath); err == nil {
			overlayPath = tmpPath
		}
		blob, ot := readOverlayBlob(overlayPath)
		switch ot {
		case overlayEncrypted:
			// Existing encrypted overlay — prompt for passphrase (up to 3 attempts)
			decrypted := false
			for attempt := 1; attempt <= 3; attempt++ {
				p, ok := showPassphraseDialog(0, false, fmt.Sprintf("Attempt %d of 3", attempt))
				if !ok {
					return // user cancelled
				}
				k, decErr := decryptKeys(blob, p)
				if decErr != nil {
					if attempt < 3 {
						messageBox(0, "Wrong passphrase. Please try again.", "Error", mbOK|mbIconError)
					}
					continue
				}
				keys = k
				passphrase = p
				decrypted = true
				break
			}
			if !decrypted {
				messageBox(0, "Too many failed attempts. Exiting.", "Error", mbOK|mbIconError)
				return
			}

		case overlayPlaintext:
			// Legacy unencrypted keys — load and migrate to encrypted format
			var legacyKeys []TOTPKey
			if err := json.Unmarshal(blob, &legacyKeys); err == nil {
				keys = legacyKeys
			}
			p, ok := showPassphraseDialog(0, true, "")
			if !ok {
				return // user cancelled
			}
			passphrase = p
			if err := writeKeysToOverlay(keys); err != nil {
				messageBox(0, fmt.Sprintf("Failed to encrypt keys: %s", err.Error()),
					"Error", mbOK|mbIconError)
			}

		case overlayNone:
			// First run — no overlay at all. Prompt to set passphrase.
			p, ok := showPassphraseDialog(0, true, "")
			if !ok {
				return // user cancelled
			}
			passphrase = p
			// Save encrypted empty payload with sentinel
			if err := writeKeysToOverlay(keys); err != nil {
				messageBox(0, fmt.Sprintf("Failed to save: %s", err.Error()),
					"Error", mbOK|mbIconError)
			}
		}
	}
	if len(keys) > 0 {
		selectedIndex = 0
	}

	className, _ := syscall.UTF16PtrFromString("SharedTOTP")
	wc := wndClassExW{
		cbSize:        uint32(unsafe.Sizeof(wndClassExW{})),
		style:         csHRedraw | csVRedraw,
		lpfnWndProc:   syscall.NewCallback(wndProc),
		hInstance:     syscall.Handle(hInstance),
		hIcon:         syscall.Handle(appIcon),
		hCursor:       syscall.Handle(hCursor),
		hbrBackground: syscall.Handle(colorWindow + 1),
		lpszClassName: className,
		hIconSm:       syscall.Handle(appIconSm),
	}
	pRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))

	screenW, _, _ := pGetSystemMetrics.Call(smCxScreen)
	screenH, _, _ := pGetSystemMetrics.Call(smCyScreen)
	posX := int(screenW) - windowWidth - 20
	posY := int(screenH) - windowHeight - 60

	windowTitle, _ := syscall.UTF16PtrFromString("Portable TOTP")
	style := uint32(wsCaption | wsSysMenu | wsVisible | wsClipChildren)
	exStyle := uint32(wsExTopmost | wsExToolWindow)

	hwnd, _, _ := pCreateWindowExW.Call(
		uintptr(exStyle),
		uintptr(unsafe.Pointer(className)),
		uintptr(unsafe.Pointer(windowTitle)),
		uintptr(style),
		uintptr(posX), uintptr(posY),
		uintptr(windowWidth), uintptr(windowHeight),
		0, 0, hInstance, 0)

	// Apply dark title bar
	setDarkTitleBar(hwnd, isDark)

	pShowWindow.Call(hwnd, swShow)
	pUpdateWindow.Call(hwnd)

	var m msg
	for {
		ret, _, _ := pGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if ret == 0 {
			break
		}
		pTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
		pDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
	}
}
