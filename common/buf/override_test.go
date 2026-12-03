package buf_test

import (
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
	. "github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/pipe"
)

// 出站 handler 在 sniffing 改写 UDP 目标后用 EndpointOverrideReader/Writer 包 link,freedom 与 handler
// 收尾时的 common.Close / common.Interrupt 必须穿过包装落到里层 pipe 上,否则下行 pipe 永远关不上,
// 入站读下行的 goroutine 一直挂着(#1962)。

func readErr(t *testing.T, r Reader) error {
	t.Helper()
	done := make(chan error, 1)
	go func() {
		mb, err := r.ReadMultiBuffer()
		ReleaseMulti(mb)
		done <- err
	}()
	select {
	case err := <-done:
		return err
	case <-time.After(time.Second):
		t.Fatal("ReadMultiBuffer still blocked: Close/Interrupt did not reach the inner pipe")
		return nil
	}
}

func TestEndpointOverrideWriterForwardsClose(t *testing.T) {
	pr, pw := pipe.New()
	w := &EndpointOverrideWriter{Writer: pw, Dest: net.LocalHostIP, OriginalDest: net.AnyIP}
	common.Must(common.Close(w))
	if err := readErr(t, pr); err == nil {
		t.Fatal("expected EOF after Close through EndpointOverrideWriter")
	}
}

func TestEndpointOverrideWriterForwardsInterrupt(t *testing.T) {
	pr, pw := pipe.New()
	w := &EndpointOverrideWriter{Writer: pw, Dest: net.LocalHostIP, OriginalDest: net.AnyIP}
	common.Must(common.Interrupt(w))
	if err := readErr(t, pr); err == nil {
		t.Fatal("expected error after Interrupt through EndpointOverrideWriter")
	}
}

func TestEndpointOverrideReaderForwardsInterrupt(t *testing.T) {
	pr, _ := pipe.New()
	r := &EndpointOverrideReader{Reader: pr, Dest: net.LocalHostIP, OriginalDest: net.AnyIP}
	common.Must(common.Interrupt(r))
	if err := readErr(t, r); err == nil {
		t.Fatal("expected error after Interrupt through EndpointOverrideReader")
	}
}

func TestEndpointOverrideReaderForwardsClose(t *testing.T) {
	// pipe.Reader 自己没有 Close,common.Close 落到里层同样是空操作;这里用带 Close 的里层验证透传。
	inner := &closableReader{closed: make(chan struct{})}
	r := &EndpointOverrideReader{Reader: inner, Dest: net.LocalHostIP, OriginalDest: net.AnyIP}
	common.Must(common.Close(r))
	select {
	case <-inner.closed:
	default:
		t.Fatal("Close did not reach the inner reader")
	}
}

type closableReader struct{ closed chan struct{} }

func (r *closableReader) ReadMultiBuffer() (MultiBuffer, error) {
	<-r.closed
	return nil, nil
}

func (r *closableReader) Close() error {
	close(r.closed)
	return nil
}
