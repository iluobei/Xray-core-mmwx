package shadowsocks_test

import (
	"bytes"
	"io"
	"net"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	ss "github.com/xtls/xray-core/proxy/shadowsocks"
	"github.com/xtls/xray-core/transport/internet/stat"
	"sync/atomic"
)

func TestTCPResponseCountsBufferedFirstFlight(t *testing.T) {
	user := &protocol.MemoryUser{
		Account: toAccount(&ss.Account{Password: "fixture", CipherType: ss.CipherType_AES_128_GCM}),
	}
	request := &protocol.RequestHeader{Version: ss.Version, Command: protocol.RequestCommandTCP,
		Address: xnet.LocalHostIP, Port: 18477, User: user}
	// A plain in-memory net.Conn takes the sequential packet path. Use real TCP
	// to exercise NewWriter's stream path and count independently at both ends.
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	deadline := time.Now().Add(5 * time.Second)
	listener.(*net.TCPListener).SetDeadline(deadline)
	peer, err := net.DialTimeout("tcp4", listener.Addr().String(), time.Second*3)
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	conn, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	peer.SetDeadline(deadline)
	conn.SetDeadline(deadline)
	clientRead, clientWrite := new(testCounter), new(testCounter)
	client := &stat.CounterConnection{Connection: peer, ReadCounter: clientRead, WriteCounter: clientWrite}
	up, down := new(testCounter), new(testCounter)
	meter := &stat.CounterConnection{Connection: conn, ReadCounter: up, WriteCounter: down}
	body := bytes.Repeat([]byte{42}, 1024)
	writer, err := ss.WriteTCPRequest(request, client)
	if err != nil {
		t.Fatal(err)
	}
	if err = writer.WriteMultiBuffer(buf.MergeBytes(nil, body)); err != nil {
		t.Fatal(err)
	}
	reqLen := clientWrite.Load()
	v := new(ss.Validator)
	v.Add(user)
	req, reader, err := ss.ReadTCPSession(v, &buf.BufferedReader{Reader: buf.NewReader(meter)})
	if err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(body))
	if _, err = io.ReadFull(&buf.BufferedReader{Reader: reader}, got); err != nil || !bytes.Equal(got, body) {
		t.Fatal("request payload mismatch")
	}
	if up.Load() != reqLen {
		t.Fatal("request accounting mismatch")
	}
	// The server batches the salt and the first response, then unbuffers.
	dst := buf.NewBufferedWriter(buf.NewWriter(meter))
	w, err := ss.WriteTCPResponse(req, dst)
	if err != nil {
		t.Fatal(err)
	}
	if err = w.WriteMultiBuffer(buf.MergeBytes(nil, body)); err != nil {
		t.Fatal(err)
	}
	if err = dst.SetBuffered(false); err != nil {
		t.Fatal(err)
	}
	decoded, err := ss.ReadTCPResponse(user, client)
	if err != nil {
		t.Fatal(err)
	}
	result := &buf.BufferedReader{Reader: decoded}
	if _, err = io.ReadFull(result, got); err != nil || !bytes.Equal(got, body) {
		t.Fatal("first response payload mismatch")
	}
	first := clientRead.Load()
	t.Logf("1024 B each, wire=%d/%d counters=%d/%d", reqLen, first, up.Load(), down.Load())
	if first != down.Load() {
		t.Errorf("first flight: got %d, want %d", down.Load(), first)
	}
	// The ordinary multi-buffer path must still add each byte exactly once.
	more := bytes.Repeat([]byte{78}, buf.Size*2+13)
	if err = w.WriteMultiBuffer(buf.MergeBytes(nil, more)); err != nil {
		t.Fatal(err)
	}
	got = make([]byte, len(more))
	if _, err = io.ReadFull(result, got); err != nil || !bytes.Equal(got, more) {
		t.Fatal("remaining response payload mismatch")
	}
	wireTotal := clientRead.Load()
	t.Logf("after multi-buffer write: wire=%d counter=%d", wireTotal, down.Load())
	if wireTotal != down.Load() {
		t.Errorf("all response bytes: got %d, want %d", down.Load(), wireTotal)
	}
}

type testCounter struct{ atomic.Int64 }

func (c *testCounter) Value() int64      { return c.Load() }
func (c *testCounter) Set(v int64) int64 { return c.Swap(v) }
