// obfs_empty_test.go:钉住 tls 混淆服务端「空载荷不算数据」。
//
// 客户端读先于写时会先发一份空载荷的握手(session_ticket 长度 0),真正的数据随后以 record 到。
// 原先 Read 在这里回 (0, nil),SS-2022 的读取器把它当 EOF 直接关连接——SS-2022 + obfs tls 的节点
// 在这类客户端上实际转发必断(延迟测试是先写后读,所以看不出来)。
package snell

import (
	"bytes"
	"io"
	"net"
	"testing"
	"time"
)

func TestTLSObfsServerSkipsEmptyPayload(t *testing.T) {
	config := obfsConfig{mode: obfsModeTLS, host: "bing.com"}
	clientSide, serverSide := net.Pipe()
	defer clientSide.Close()
	defer serverSide.Close()
	server := config.serverConn(serverSide)

	go func() {
		// 空载荷握手 → 一条空 record → 真正的数据
		_ = config.writeClientRequestWithPayload(clientSide, nil)
		_, _ = clientSide.Write([]byte{0x17, 0x03, 0x03, 0x00, 0x00})
		_, _ = clientSide.Write(append([]byte{0x17, 0x03, 0x03, 0x00, 0x05}, []byte("hello")...))
	}()

	_ = serverSide.SetReadDeadline(time.Now().Add(3 * time.Second))
	buffer := make([]byte, 64)
	n, err := server.Read(buffer)
	if err != nil {
		t.Fatalf("第一次 Read 出错: %v", err)
	}
	if n == 0 {
		t.Fatal("Read 回了 (0, nil):上层会把它当成 EOF")
	}
	if !bytes.Equal(buffer[:n], []byte("hello")) {
		t.Fatalf("读到 %q,应是 hello", buffer[:n])
	}
}

func TestTLSObfsServerFirstPayloadInTicket(t *testing.T) {
	config := obfsConfig{mode: obfsModeTLS, host: "bing.com"}
	clientSide, serverSide := net.Pipe()
	defer clientSide.Close()
	defer serverSide.Close()
	server := config.serverConn(serverSide)

	go func() {
		_ = config.writeClientRequestWithPayload(clientSide, []byte("first"))
		_, _ = clientSide.Write(append([]byte{0x17, 0x03, 0x03, 0x00, 0x04}, []byte("next")...))
	}()

	_ = serverSide.SetReadDeadline(time.Now().Add(3 * time.Second))
	got := make([]byte, 9)
	if _, err := io.ReadFull(server, got); err != nil {
		t.Fatalf("Read 出错: %v", err)
	}
	if string(got) != "firstnext" {
		t.Fatalf("读到 %q,应是 firstnext", got)
	}
}
