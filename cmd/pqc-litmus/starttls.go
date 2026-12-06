package main

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"strings"
)

// STARTTLS でつなぐときの、決まったポート。
var starttlsPorts = map[string]int{"smtp": 25, "imap": 143, "pop3": 110}

var errNoStartTLS = errors.New("STARTTLS に切り替えられませんでした")

// upgradeToTLS は、平文で話し始めて、TLS に切り替える手前まで進める。
// 切り替えの合図を送ったあとは、サーバーは TLS の最初のやり取りを待つので、読み残しは出ない。
func upgradeToTLS(conn net.Conn, protocol string) error {
	r := bufio.NewReaderSize(conn, 4096)
	line := func() (string, error) {
		s, err := r.ReadString('\n')
		if err != nil {
			return "", err
		}
		if len(s) > 2048 {
			return "", errNoStartTLS
		}
		return strings.TrimRight(s, "\r\n"), nil
	}
	send := func(text string) error {
		_, err := fmt.Fprintf(conn, "%s\r\n", text)
		return err
	}
	// SMTP の返事は「250-…」が続いて「250 …」で終わる。最後の行の番号を返す。
	smtpReply := func() (string, error) {
		for range 100 {
			s, err := line()
			if err != nil {
				return "", err
			}
			if len(s) < 4 || s[3] != '-' {
				if len(s) < 3 {
					return "", errNoStartTLS
				}
				return s[:3], nil
			}
		}
		return "", errNoStartTLS
	}
	expect := func(got string, err error, want string) error {
		if err != nil {
			return err
		}
		if !strings.HasPrefix(got, want) {
			return errNoStartTLS
		}
		return nil
	}

	switch protocol {
	case "smtp":
		code, err := smtpReply()
		if err := expect(code, err, "220"); err != nil {
			return err
		}
		if err := send("EHLO pqc-litmus.invalid"); err != nil {
			return err
		}
		code, err = smtpReply()
		if err := expect(code, err, "250"); err != nil {
			return err
		}
		if err := send("STARTTLS"); err != nil {
			return err
		}
		code, err = smtpReply()
		return expect(code, err, "220")
	case "imap":
		greeting, err := line()
		if err := expect(greeting, err, "* OK"); err != nil {
			return err
		}
		if err := send("a1 STARTTLS"); err != nil {
			return err
		}
		for range 100 {
			s, err := line()
			if err != nil {
				return err
			}
			if strings.HasPrefix(s, "a1 ") {
				return expect(s, nil, "a1 OK")
			}
		}
		return errNoStartTLS
	case "pop3":
		greeting, err := line()
		if err := expect(greeting, err, "+OK"); err != nil {
			return err
		}
		if err := send("STLS"); err != nil {
			return err
		}
		reply, err := line()
		return expect(reply, err, "+OK")
	}
	return errNoStartTLS
}
