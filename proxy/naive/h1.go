// h1.go:naive 入站的 HTTP/1.1。请求解析、伪装站响应都交给 net/http,认证通过的 CONNECT 再劫持成隧道。
package naive

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/xtls/xray-core/common/buf"
)

// serveH1 在一条已完成 TLS 握手的连接上跑 HTTP/1.1,连接关闭(隧道结束)后才返回。
func serveH1(conn net.Conn, idle time.Duration, handle func(http.ResponseWriter, *http.Request)) {
	l := &singleListener{done: make(chan struct{})}
	l.conn = &h1Conn{Conn: conn, closed: sync.OnceFunc(func() { close(l.done) })}
	server := &http.Server{
		Handler:           http.HandlerFunc(handle),
		ReadHeaderTimeout: requestTimeout,
		IdleTimeout:       idle,
		ErrorLog:          log.New(io.Discard, "", 0),
	}
	_ = server.Serve(l)
}

// singleListener 只交出一条连接,那条连接关闭后 Accept 才返回错误、让 Serve 退出。
type singleListener struct {
	conn net.Conn
	once sync.Once
	done chan struct{}
}

func (l *singleListener) Accept() (conn net.Conn, err error) {
	l.once.Do(func() { conn = l.conn })
	if conn != nil {
		return conn, nil
	}
	<-l.done
	return nil, net.ErrClosed
}

func (l *singleListener) Close() error   { return nil }
func (l *singleListener) Addr() net.Addr { return l.conn.LocalAddr() }

type h1Conn struct {
	net.Conn
	closed func()
}

func (c *h1Conn) Close() error {
	defer c.closed()
	return c.Conn.Close()
}

// h1Tunnel 是一条劫持下来的 HTTP/1.1 连接。
type h1Tunnel struct {
	buf.Reader
	conn net.Conn
}

func newH1Tunnel(conn net.Conn, buffered *bufio.Reader) *h1Tunnel {
	_ = conn.SetDeadline(time.Time{})
	reader := buf.NewReader(conn)
	if n := buffered.Buffered(); n > 0 {
		// 客户端没等响应就发来的数据,已经被 net/http 读进了缓冲。
		early, _ := buffered.Peek(n)
		reader = &buf.BufferedReader{Reader: reader, Buffer: buf.MergeBytes(nil, early)}
	}
	return &h1Tunnel{Reader: reader, conn: conn}
}

func (t *h1Tunnel) Respond(status int, header http.Header) error {
	var b bytes.Buffer
	fmt.Fprintf(&b, "HTTP/1.1 %d %s\r\n", status, http.StatusText(status))
	_ = header.Write(&b)
	b.WriteString("\r\n")
	_, err := t.conn.Write(b.Bytes())
	return err
}

// WriteMultiBuffer 拼成大块再写:一次 Write 至少是一条 TLS 记录,填充帧的 3 字节帧头不能单独成一条。
func (t *h1Tunnel) WriteMultiBuffer(mb buf.MultiBuffer) error {
	defer func() { buf.ReleaseMulti(mb) }()
	out := outPool.Get().(*[]byte)
	defer outPool.Put(out)
	for !mb.IsEmpty() {
		b := (*out)[:cap(*out)]
		var n int
		mb, n = buf.SplitBytes(mb, b)
		if _, err := t.conn.Write(b[:n]); err != nil {
			return err
		}
	}
	return nil
}

func (t *h1Tunnel) CloseWrite() { _ = t.conn.Close() }
func (t *h1Tunnel) Abort()      { _ = t.conn.Close() }
