package main

import (
	"bufio"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"
)

// SSH の鍵交換のうち、耐量子暗号との組み合わせになっているもの
var sshPQKex = []string{"mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com",
	"mlkem1024nistp384-sha384", "mlkem768nistp256-sha256"}

// SSH の一覧に混ざっている、方式ではない目印
var sshMarkers = []string{"ext-info-s", "ext-info-c", "kex-strict-s-v00@openssh.com", "kex-strict-c-v00@openssh.com"}

// errNotSSH は、つながったが、相手が SSH のサーバーではなかったときのもの。
var errNotSSH = errors.New("SSH のサーバーの返事ではありませんでした")

// parseKexinit は、SSH の KEXINIT から、鍵交換の一覧と、サーバーの鍵の一覧を取り出す。
func parseKexinit(payload []byte) (kex, hostkey []string, ok bool) {
	if len(payload) < 17 || payload[0] != 20 {
		return nil, nil, false
	}
	pos := 17 // 型の 1 バイトと、乱数の 16 バイトを飛ばす
	var lists [2][]string
	for i := range lists {
		if pos+4 > len(payload) {
			return nil, nil, false
		}
		n := int(binary.BigEndian.Uint32(payload[pos : pos+4]))
		pos += 4
		if n < 0 || pos+n > len(payload) {
			return nil, nil, false
		}
		lists[i] = []string{}
		for _, name := range strings.Split(string(payload[pos:pos+n]), ",") {
			if name != "" {
				lists[i] = append(lists[i], name)
			}
		}
		pos += n
	}
	return lists[0], lists[1], true
}

// readSSHKexinit は、SSH のサーバーが最初に平文で送ってくる一覧（KEXINIT）を読む。認証はしない。
func readSSHKexinit(host string, port int, timeout time.Duration) (banner string, payload []byte, err error) {
	deadline := time.Now().Add(timeout)
	dialer := net.Dialer{Deadline: deadline}
	conn, err := dialer.Dial("tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return "", nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(deadline)

	// 読み取りが途中で切れたときは「SSH の返事ではない」、時間切れはそのまま時間切れとして返す。
	fail := func(err error) error {
		if isTimeout(err) {
			return err
		}
		return errNotSSH
	}
	r := bufio.NewReaderSize(conn, 65536)
	read := 0
	for range 20 { // バナーの前に、ほかの行を送ってくるサーバーがある
		line, err := r.ReadSlice('\n')
		read += len(line)
		if err != nil || read > 65536 {
			if err == nil || errors.Is(err, bufio.ErrBufferFull) {
				return "", nil, errNotSSH
			}
			return "", nil, fail(err)
		}
		if strings.HasPrefix(string(line), "SSH-") {
			banner = strings.TrimSpace(string(line))
			break
		}
	}
	if banner == "" {
		return "", nil, errNotSSH
	}
	if _, err := conn.Write([]byte("SSH-2.0-pqc_litmus\r\n")); err != nil {
		return "", nil, fail(err)
	}
	head := make([]byte, 5)
	if _, err := io.ReadFull(r, head); err != nil {
		return "", nil, fail(err)
	}
	length, padding := int(binary.BigEndian.Uint32(head[:4])), int(head[4])
	if length < 2 || length > 262144 || padding >= length {
		return "", nil, errNotSSH
	}
	body := make([]byte, length-1)
	if _, err := io.ReadFull(r, body); err != nil {
		return "", nil, fail(err)
	}
	return banner, body[:length-1-padding], nil
}

// judgeSSH は、SSH の一覧から、耐量子暗号との組み合わせの鍵交換と、P-256 のサーバーの鍵を拾う。
func judgeSSH(result *SSHResult, kex, hostkey []string) {
	result.Kex, result.HostKey, result.PQKex = []string{}, hostkey, []string{}
	for _, k := range kex {
		if slices.Contains(sshMarkers, k) {
			continue
		}
		result.Kex = append(result.Kex, k)
		if slices.Contains(sshPQKex, k) {
			result.PQKex = append(result.PQKex, k)
		}
	}
	result.P256HostKey = slices.ContainsFunc(hostkey, func(k string) bool { return strings.Contains(k, "nistp256") })
}

func checkSSH(host string, port int, timeout time.Duration) *SSHResult {
	result := &SSHResult{Port: port, Kex: []string{}, HostKey: []string{}, PQKex: []string{}}
	banner, payload, err := readSSHKexinit(host, port, timeout)
	switch {
	case err == nil:
	case errors.Is(err, errNotSSH):
		result.Error = errNotSSH.Error()
		return result
	case isTimeout(err):
		result.Error = "時間内に返事がありませんでした"
		return result
	default:
		result.Error = "つながりませんでした"
		return result
	}
	kex, hostkey, ok := parseKexinit(payload)
	if !ok {
		result.Error = errNotSSH.Error()
		return result
	}
	result.Banner = banner
	judgeSSH(result, kex, hostkey)
	return result
}
