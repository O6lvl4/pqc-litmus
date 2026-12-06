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
	// quic-go は、受信バッファを広げられないと標準エラーに注意を出す。結果には関係がないので止めておく。
	if os.Getenv("QUIC_GO_DISABLE_RECEIVE_BUFFER_WARNING") == "" {
		os.Setenv("QUIC_GO_DISABLE_RECEIVE_BUFFER_WARNING", "true")
	}
}

// checkHTTP3 は、HTTP/3（QUIC）でつないで、決まった鍵交換を見る。
//
// Web の証明書を調べるときと同じ鍵交換を申し出て、最初のやり取りが終わったところで切る。
// Go の標準ライブラリには QUIC でつなぐ部品がないので、ここだけ quic-go を使っている。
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
			return &HTTP3Result{Status: "none"} // 返事がない。HTTP/3 を出していないサーバーは、ふつうこうなる
		}
		return &HTTP3Result{Status: "failed"}
	}
	defer conn.CloseWithError(0, "")
	if pqRE.MatchString(groupName(conn.ConnectionState().TLS.CurveID)) {
		return &HTTP3Result{Status: "pq"}
	}
	return &HTTP3Result{Status: "classical"}
}
