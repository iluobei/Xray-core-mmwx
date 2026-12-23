// h2_http.go:把一条 HTTP/2 流接到 net/http 的 Request / ResponseWriter 上,供伪装站使用。
// 响应头的内容与顺序照 net/http 的 HTTP/2 服务端。
package naive

import (
	"crypto/tls"
	"io"
	"net/http"
	"net/textproto"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"golang.org/x/net/http/httpguts"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// newRequest 由请求头构造 http.Request。返回错误 = 请求不合法(RFC 9113 8.1.1),应重置流。
func (st *h2Stream) newRequest(f *http2.MetaHeadersFrame) (*http.Request, error) {
	method, authority := f.PseudoValue("method"), f.PseudoValue("authority")
	scheme, path := f.PseudoValue("scheme"), f.PseudoValue("path")
	if method == "" || f.PseudoValue("protocol") != "" {
		return nil, errors.New("naive: malformed http2 request")
	}
	if method == http.MethodConnect {
		if scheme != "" || path != "" || authority == "" {
			return nil, errors.New("naive: malformed http2 CONNECT request")
		}
	} else if path == "" || (scheme != "https" && scheme != "http") {
		return nil, errors.New("naive: malformed http2 request")
	}

	header := make(http.Header)
	for _, field := range f.RegularFields() {
		key := http.CanonicalHeaderKey(field.Name)
		if key == "Cookie" && header.Get(key) != "" {
			header.Set(key, header.Get(key)+"; "+field.Value) // RFC 9113 8.2.3:Cookie 可以拆开发
			continue
		}
		header.Add(key, field.Value)
	}
	if authority == "" {
		authority = header.Get("Host")
	}
	header.Del("Host")
	if !httpguts.ValidHostHeader(authority) {
		return nil, errors.New("naive: malformed http2 authority")
	}

	req := &http.Request{
		Method:     method,
		Proto:      "HTTP/2.0",
		ProtoMajor: 2,
		Header:     header,
		Host:       authority,
		RemoteAddr: st.c.conn.RemoteAddr().String(),
		TLS:        &tls.ConnectionState{HandshakeComplete: true, NegotiatedProtocol: "h2"},
	}
	if method == http.MethodConnect {
		req.URL = &url.URL{Host: authority}
		req.RequestURI = authority
	} else {
		u, err := url.ParseRequestURI(path)
		if err != nil {
			return nil, errors.New("naive: malformed http2 path").Base(err)
		}
		req.URL, req.RequestURI = u, path
	}
	if f.StreamEnded() {
		req.Body = http.NoBody
	} else {
		req.Body = &h2Body{st: st}
		req.ContentLength = -1
		if v := header.Get("Content-Length"); v != "" {
			n, err := strconv.ParseUint(v, 10, 63)
			if err != nil {
				return nil, errors.New("naive: malformed content-length").Base(err)
			}
			req.ContentLength = int64(n)
		}
	}
	return req.WithContext(st.ctx), nil
}

// h2Body 是伪装站看到的请求体。
type h2Body struct {
	st   *h2Stream
	left buf.MultiBuffer
}

func (b *h2Body) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if b.left.IsEmpty() {
		mb, err := b.st.ReadMultiBuffer()
		if err != nil {
			return 0, err
		}
		b.left = mb
	}
	var n int
	b.left, n = buf.SplitBytes(b.left, p)
	return n, nil
}

func (b *h2Body) Close() error {
	b.st.closeRead(io.ErrClosedPipe)
	return nil
}

// h2ResponseBuffer:响应体攒到这么多才发,整个响应都没超过它时补上 Content-Length(同 net/http)。
const h2ResponseBuffer = 4 << 10

type h2Response struct {
	st          *h2Stream
	req         *http.Request
	header      http.Header
	status      int
	body        buf.MultiBuffer // 还没发出的响应体
	sentHeaders bool
	err         error
}

func (w *h2Response) Header() http.Header { return w.header }

func (w *h2Response) WriteHeader(status int) {
	if w.status != 0 {
		return
	}
	if status >= 100 && status < 200 {
		// 1xx 可以有多个,后面还有正式的响应头。
		if w.err == nil {
			w.err = w.st.writeHeaders(append([]hpack.HeaderField{{Name: ":status", Value: strconv.Itoa(status)}}, headerFields(w.header)...), false)
		}
		return
	}
	w.status = status
}

func (w *h2Response) isHead() bool { return w.req.Method == http.MethodHead }

func (w *h2Response) bodyAllowed() bool {
	return w.status != http.StatusNoContent && w.status != http.StatusNotModified
}

func (w *h2Response) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.WriteHeader(http.StatusOK)
	}
	if !w.bodyAllowed() {
		return 0, http.ErrBodyNotAllowed
	}
	if w.err == nil {
		w.body = buf.MergeBytes(w.body, p)
		if w.body.Len() >= h2ResponseBuffer {
			w.flush(false)
		}
	}
	if w.err != nil {
		return 0, w.err
	}
	return len(p), nil
}

// Flush implements http.Flusher。
func (w *h2Response) Flush() {
	if w.status == 0 {
		w.WriteHeader(http.StatusOK)
	}
	w.flush(false)
}

func (w *h2Response) flush(end bool) {
	if w.err != nil {
		return
	}
	body := w.body
	w.body = nil
	if !w.sentHeaders {
		w.sentHeaders = true
		var sniffed string
		if w.bodyAllowed() {
			if end && w.header.Get("Content-Length") == "" && (!w.isHead() || !body.IsEmpty()) {
				w.header.Set("Content-Length", strconv.Itoa(int(body.Len())))
			}
			if _, set := w.header["Content-Type"]; !set && !body.IsEmpty() && w.header.Get("Content-Encoding") == "" {
				head := make([]byte, 512)
				sniffed = http.DetectContentType(head[:body.Copy(head)])
			}
		}
		endNow := end && body.IsEmpty() || w.isHead()
		if w.err = w.st.writeHeaders(responseFields(w.status, w.header, sniffed), endNow); w.err != nil || endNow {
			buf.ReleaseMulti(body)
			return
		}
	}
	if w.isHead() { // 响应体只用来算上面的头,不发
		buf.ReleaseMulti(body)
	} else if end || !body.IsEmpty() {
		w.err = w.st.writeData(body, end)
	}
}

// finish 在 handler 返回后收尾。隧道自己收过尾了,流已经摘掉,这里什么都不会发。
func (w *h2Response) finish() {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	w.flush(true)
	w.st.finish()
	buf.ReleaseMulti(w.body)
}

// responseFields 按 net/http 的顺序排响应头::status、其它头(按名字排序)、嗅探出来的 content-type、
// content-length、补上的 date。
func responseFields(status int, header http.Header, sniffedType string) []hpack.HeaderField {
	fields := []hpack.HeaderField{{Name: ":status", Value: strconv.Itoa(status)}}
	rest := header.Clone()
	rest.Del("Content-Length")
	fields = append(fields, headerFields(rest)...)
	if sniffedType != "" {
		fields = append(fields, hpack.HeaderField{Name: "content-type", Value: sniffedType})
	}
	if length := header.Get("Content-Length"); length != "" {
		fields = append(fields, hpack.HeaderField{Name: "content-length", Value: length})
	}
	if header.Get("Date") == "" {
		fields = append(fields, hpack.HeaderField{Name: "date", Value: time.Now().UTC().Format(http.TimeFormat)})
	}
	return fields
}

func headerFields(header http.Header) []hpack.HeaderField {
	keys := make([]string, 0, len(header))
	for key := range header {
		switch key {
		case "Connection", "Proxy-Connection", "Transfer-Encoding", "Upgrade", "Keep-Alive", "Trailer":
			continue // HTTP/2 里不允许,或者(Trailer)我们不转发
		}
		if strings.HasPrefix(key, http.TrailerPrefix) || !httpguts.ValidHeaderFieldName(key) {
			continue
		}
		keys = append(keys, key)
	}
	slices.Sort(keys)
	var fields []hpack.HeaderField
	for _, key := range keys {
		for _, value := range header[key] {
			if httpguts.ValidHeaderFieldValue(value) {
				fields = append(fields, hpack.HeaderField{Name: strings.ToLower(key), Value: textproto.TrimString(value)})
			}
		}
	}
	return fields
}
