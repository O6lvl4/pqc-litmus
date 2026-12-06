package main

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"os"
	"strconv"
	"time"

	"github.com/quic-go/quic-go"
)

func init() {
	// quic-go writes a warning to standard error when it cannot enlarge the receive buffer.
	// It has nothing to do with the result, so it is turned off.
	if os.Getenv("QUIC_GO_DISABLE_RECEIVE_BUFFER_WARNING") == "" {
		os.Setenv("QUIC_GO_DISABLE_RECEIVE_BUFFER_WARNING", "true")
	}
}

// checkHTTP3 connects over HTTP/3 (QUIC) and looks at the key exchange that was agreed.
//
// It offers the same key exchange groups as the web certificate check and closes as soon as
// the handshake is done. Go's standard library has no QUIC client, so quic-go is used here and only here.
func checkHTTP3(host string, port int, timeout time.Duration) *HTTP3Result {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	config := &tls.Config{
		ServerName:         host,
		InsecureSkipVerify: true,
		NextProtos:         []string{"h3"},
		CurvePreferences:   offeredGroups,
	}
	conn, err := quic.DialAddr(ctx, net.JoinHostPort(host, strconv.Itoa(port)), config,
		&quic.Config{HandshakeIdleTimeout: timeout})
	if err != nil {
		if isTimeout(err) || errors.Is(err, context.DeadlineExceeded) {
			return &HTTP3Result{Status: "none"} // no reply, which is the usual case for a server without HTTP/3
		}
		return &HTTP3Result{Status: "failed"}
	}
	defer conn.CloseWithError(0, "")
	if pqRE.MatchString(groupName(conn.ConnectionState().TLS.CurveID)) {
		return &HTTP3Result{Status: "pq"}
	}
	return &HTTP3Result{Status: "classical"}
}
