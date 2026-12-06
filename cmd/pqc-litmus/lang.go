package main

import "strings"

// langOf reads a language name such as "ja", "EN", "en-US" or "ja_JP.UTF-8" by its first
// two letters. It returns "" for a name that is neither English nor Japanese.
func langOf(name string) string {
	if len(name) < 2 {
		return ""
	}
	switch strings.ToLower(name[:2]) {
	case langEN:
		return langEN
	case langJA:
		return langJA
	}
	return ""
}

// chooseLang decides the language of the output.
//
// --lang comes first. Without it the environment decides, as it does for other commands:
// the first of LC_ALL, LC_MESSAGES and LANG that is set. Windows usually sets none of them,
// so the system locale is asked last. Whatever is not Japanese, "C" and "POSIX" included,
// means English.
//
// A --lang value that langOf does not know is passed over here, so that the error about it
// (see parseArgs) is written in the language of the environment.
func chooseLang(flagValue string, getenv func(string) string, systemLocale func() string) string {
	if lang := langOf(flagValue); lang != "" {
		return lang
	}
	locale := ""
	for _, name := range []string{"LC_ALL", "LC_MESSAGES", "LANG"} {
		if locale = getenv(name); locale != "" {
			break
		}
	}
	if locale == "" {
		locale = systemLocale()
	}
	if langOf(locale) == langJA {
		return langJA
	}
	return langEN
}

// langArg finds the value given to --lang before the options are parsed. The language has
// to be known first, because --help and the error about a wrong option are written in it.
// Like the flag package, it takes the last --lang and stops at "--".
func langArg(args []string) string {
	value := ""
	for i, arg := range args {
		if arg == "--" {
			break
		}
		name, v, hasValue := strings.Cut(arg, "=")
		if name != "--lang" && name != "-lang" {
			continue
		}
		if !hasValue && i+1 < len(args) {
			v = args[i+1]
		}
		value = v
	}
	return value
}
