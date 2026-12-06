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

// The SSH key exchange methods that are post-quantum hybrids.
var sshPQKex = []string{"mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com",
	"mlkem1024nistp384-sha384", "mlkem768nistp256-sha256"}

// Markers that sit in the SSH list among the methods but are not methods.
var sshMarkers = []string{"ext-info-s", "ext-info-c", "kex-strict-s-v00@openssh.com", "kex-strict-c-v00@openssh.com"}

// errNotSSH is for a peer that answered but is not an SSH server. The user sees msg.notSSH.
var errNotSSH = errors.New("not an SSH server")

// parseKexinit takes the key exchange list and the host key list out of an SSH KEXINIT.
func parseKexinit(payload []byte) (kex, hostkey []string, ok bool) {
	if len(payload) < 17 || payload[0] != 20 {
		return nil, nil, false
	}
	pos := 17 // skip the type byte and the 16 random bytes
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

// readSSHKexinit reads the list an SSH server sends first, in plain text (KEXINIT). It does not log in.
func readSSHKexinit(host string, port int, timeout time.Duration) (banner string, payload []byte, err error) {
	deadline := time.Now().Add(timeout)
	dialer := net.Dialer{Deadline: deadline}
	conn, err := dialer.Dial("tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return "", nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(deadline)

	// A read that breaks off midway means the reply is not SSH. A timeout is returned as the timeout it is.
	fail := func(err error) error {
		if isTimeout(err) {
			return err
		}
		return errNotSSH
	}
	r := bufio.NewReaderSize(conn, 65536)
	read := 0
	for range 20 { // some servers send other lines before the banner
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

// judgeSSH picks the post-quantum hybrid key exchanges and the P-256 host keys out of the SSH lists.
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
		result.Error = msg.notSSH
		return result
	case isTimeout(err):
		result.Error = msg.noReply
		return result
	default:
		result.Error = msg.noConnection
		return result
	}
	kex, hostkey, ok := parseKexinit(payload)
	if !ok {
		result.Error = msg.notSSH
		return result
	}
	result.Banner = banner
	judgeSSH(result, kex, hostkey)
	return result
}
