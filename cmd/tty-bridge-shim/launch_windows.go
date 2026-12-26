//go:build windows

package main

import (
	"errors"
	"os/exec"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	createBreakawayFromJob = 0x01000000
	detachedProcess        = 0x00000008
	createNewProcessGroup  = 0x00000200
	createNoWindow         = 0x08000000
	mbIconError            = 0x00000010

	wsPopup           = 0x80000000
	wsExTopmost       = 0x00000008
	wsExToolWindow    = 0x00000080
	wsExNoActivate    = 0x08000000
	swShowNoActivate  = 4
	spiGetWorkArea    = 0x0030
	wmDestroy         = 0x0002
	wmPaint           = 0x000F
	wmTimer           = 0x0113
	wmLButtonDown     = 0x0201
	dtSingleLine      = 0x00000020
	dtVCenter         = 0x00000004
	dtEndEllipsis     = 0x00008000
	transparentBkMode = 1
)

var (
	user32                = windows.NewLazySystemDLL("user32.dll")
	gdi32                 = windows.NewLazySystemDLL("gdi32.dll")
	kernel32              = windows.NewLazySystemDLL("kernel32.dll")
	messageBoxW           = user32.NewProc("MessageBoxW")
	setProcessDPIAware    = user32.NewProc("SetProcessDPIAware")
	getDpiForSystem       = user32.NewProc("GetDpiForSystem")
	registerClassExW      = user32.NewProc("RegisterClassExW")
	createWindowExW       = user32.NewProc("CreateWindowExW")
	defWindowProcW        = user32.NewProc("DefWindowProcW")
	showWindow            = user32.NewProc("ShowWindow")
	destroyWindow         = user32.NewProc("DestroyWindow")
	setTimer              = user32.NewProc("SetTimer")
	getMessageW           = user32.NewProc("GetMessageW")
	dispatchMessageW      = user32.NewProc("DispatchMessageW")
	postQuitMessage       = user32.NewProc("PostQuitMessage")
	beginPaint            = user32.NewProc("BeginPaint")
	endPaint              = user32.NewProc("EndPaint")
	fillRect              = user32.NewProc("FillRect")
	drawTextW             = user32.NewProc("DrawTextW")
	systemParametersInfoW = user32.NewProc("SystemParametersInfoW")
	createSolidBrush      = gdi32.NewProc("CreateSolidBrush")
	createFontW           = gdi32.NewProc("CreateFontW")
	selectObject          = gdi32.NewProc("SelectObject")
	deleteObject          = gdi32.NewProc("DeleteObject")
	setBkMode             = gdi32.NewProc("SetBkMode")
	setTextColor          = gdi32.NewProc("SetTextColor")
	getModuleHandleW      = kernel32.NewProc("GetModuleHandleW")
)

type winRect struct {
	left, top, right, bottom int32
}

type wndClassExW struct {
	cbSize        uint32
	style         uint32
	lpfnWndProc   uintptr
	cbClsExtra    int32
	cbWndExtra    int32
	hInstance     uintptr
	hIcon         uintptr
	hCursor       uintptr
	hbrBackground uintptr
	lpszMenuName  *uint16
	lpszClassName *uint16
	hIconSm       uintptr
}

type paintStruct struct {
	hdc         uintptr
	fErase      int32
	rcPaint     winRect
	fRestore    int32
	fIncUpdate  int32
	rgbReserved [32]byte
}

type winMsg struct {
	hwnd     uintptr
	message  uint32
	wParam   uintptr
	lParam   uintptr
	time     uint32
	ptX      int32
	ptY      int32
	lPrivate uint32
}

func triggerScheduledTask(taskName string) error {
	cmd := exec.Command("schtasks.exe", "/Run", "/TN", taskName)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: createNoWindow,
	}
	return cmd.Run()
}

func launchDetachedHub(hubExe string) error {
	start := func(flags uint32) error {
		cmd := exec.Command(hubExe, "hub")
		cmd.SysProcAttr = &syscall.SysProcAttr{
			HideWindow:    true,
			CreationFlags: flags,
		}
		return cmd.Start()
	}

	// Try breaking away from bastion Job Object first; fall back if parent Job forbids breakaway.
	err := start(createBreakawayFromJob | detachedProcess | createNewProcessGroup | createNoWindow)
	if err != nil {
		if errors.Is(err, syscall.ERROR_ACCESS_DENIED) {
			return start(detachedProcess | createNewProcessGroup | createNoWindow)
		}
		return err
	}
	return nil
}

func showErrorDialog(title, msg string) {
	tPtr, err1 := windows.UTF16PtrFromString(title)
	mPtr, err2 := windows.UTF16PtrFromString(msg)
	if err1 != nil || err2 != nil {
		return
	}
	_, _, _ = messageBoxW.Call(0, uintptr(unsafe.Pointer(mPtr)), uintptr(unsafe.Pointer(tPtr)), mbIconError)
}

// showToast displays a non-activating bottom-right notification bar for 2.2s and auto-closes.
func showToast(msg string) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	_, _, _ = setProcessDPIAware.Call()
	dpi := int32(96)
	if getDpiForSystem.Find() == nil {
		if r, _, _ := getDpiForSystem.Call(); r >= 96 {
			dpi = int32(r)
		}
	}
	sc := func(v int32) int32 { return v * dpi / 96 }

	className, err := windows.UTF16PtrFromString("TTYBridgeToast")
	if err != nil {
		return
	}
	textUTF16, err := windows.UTF16FromString(msg)
	if err != nil || len(textUTF16) <= 1 {
		return
	}
	fontName, _ := windows.UTF16PtrFromString("Microsoft YaHei UI")

	hInst, _, _ := getModuleHandleW.Call(0)
	bgBrush, _, _ := createSolidBrush.Call(0x00221B16)     // #161b22 (BGR)
	accentBrush, _, _ := createSolidBrush.Call(0x0050B93F) // #3fb950 (BGR)
	fontH := -sc(14)
	font, _, _ := createFontW.Call(
		uintptr(uint32(fontH)),
		0, 0, 0, 400, 0, 0, 0, 1, 0, 0, 5, 0,
		uintptr(unsafe.Pointer(fontName)),
	)
	defer func() {
		if font != 0 {
			_, _, _ = deleteObject.Call(font)
		}
		if accentBrush != 0 {
			_, _, _ = deleteObject.Call(accentBrush)
		}
		if bgBrush != 0 {
			_, _, _ = deleteObject.Call(bgBrush)
		}
	}()

	toastW, toastH := sc(380), sc(44)
	stripeW, padL, padR := sc(4), sc(16), sc(14)
	wndProc := windows.NewCallback(func(hwnd uintptr, uMsg uint32, wParam, lParam uintptr) uintptr {
		switch uMsg {
		case wmPaint:
			var ps paintStruct
			hdc, _, _ := beginPaint.Call(hwnd, uintptr(unsafe.Pointer(&ps)))
			if hdc != 0 {
				stripe := winRect{0, 0, stripeW, toastH}
				_, _, _ = fillRect.Call(hdc, uintptr(unsafe.Pointer(&stripe)), accentBrush)
				oldFont, _, _ := selectObject.Call(hdc, font)
				_, _, _ = setBkMode.Call(hdc, transparentBkMode)
				_, _, _ = setTextColor.Call(hdc, 0x00F3EDE6) // #e6edf3 (BGR)
				rc := winRect{padL, 0, toastW - padR, toastH}
				_, _, _ = drawTextW.Call(
					hdc,
					uintptr(unsafe.Pointer(&textUTF16[0])),
					uintptr(len(textUTF16)-1),
					uintptr(unsafe.Pointer(&rc)),
					dtSingleLine|dtVCenter|dtEndEllipsis,
				)
				if oldFont != 0 {
					_, _, _ = selectObject.Call(hdc, oldFont)
				}
				_, _, _ = endPaint.Call(hwnd, uintptr(unsafe.Pointer(&ps)))
			}
			return 0
		case wmTimer, wmLButtonDown:
			_, _, _ = destroyWindow.Call(hwnd)
			return 0
		case wmDestroy:
			_, _, _ = postQuitMessage.Call(0)
			return 0
		default:
			ret, _, _ := defWindowProcW.Call(hwnd, uintptr(uMsg), wParam, lParam)
			return ret
		}
	})

	wc := wndClassExW{
		cbSize:        uint32(unsafe.Sizeof(wndClassExW{})),
		lpfnWndProc:   wndProc,
		hInstance:     hInst,
		hbrBackground: bgBrush,
		lpszClassName: className,
	}
	if atom, _, _ := registerClassExW.Call(uintptr(unsafe.Pointer(&wc))); atom == 0 {
		return
	}

	var work winRect
	if ok, _, _ := systemParametersInfoW.Call(spiGetWorkArea, 0, uintptr(unsafe.Pointer(&work)), 0); ok == 0 {
		work = winRect{0, 0, sc(1280), sc(720)}
	}
	margin := sc(16)
	x := work.right - toastW - margin
	y := work.bottom - toastH - margin

	hwnd, _, _ := createWindowExW.Call(
		wsExTopmost|wsExToolWindow|wsExNoActivate,
		uintptr(unsafe.Pointer(className)),
		0,
		wsPopup,
		uintptr(x), uintptr(y), uintptr(toastW), uintptr(toastH),
		0, 0, hInst, 0,
	)
	if hwnd == 0 {
		return
	}

	_, _, _ = showWindow.Call(hwnd, swShowNoActivate)
	_, _, _ = setTimer.Call(hwnd, 1, 2200, 0)

	var m winMsg
	for {
		ret, _, _ := getMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(ret) <= 0 {
			break
		}
		_, _, _ = dispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
	}
}
