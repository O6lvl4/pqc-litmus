//go:build windows

package main

import (
	"syscall"
	"unsafe"
)

// systemLocale returns the user's locale name, such as "ja-JP". Windows does not set LANG,
// so this is how a Japanese Windows gets Japanese output without --lang.
// It returns "" when Windows does not answer.
func systemLocale() string {
	proc := syscall.NewLazyDLL("kernel32.dll").NewProc("GetUserDefaultLocaleName")
	if proc.Find() != nil {
		return ""
	}
	buf := make([]uint16, 85) // LOCALE_NAME_MAX_LENGTH
	n, _, _ := proc.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	if n == 0 {
		return ""
	}
	return syscall.UTF16ToString(buf)
}
