//go:build !windows

package main

// systemLocale is asked only on Windows. Elsewhere the environment (LANG and the others) says it all.
func systemLocale() string { return "" }
