package buf

import (
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/net"
)

type EndpointOverrideReader struct {
	Reader
	Dest         net.Address
	OriginalDest net.Address
}

func (r *EndpointOverrideReader) ReadMultiBuffer() (MultiBuffer, error) {
	mb, err := r.Reader.ReadMultiBuffer()
	if err == nil {
		for _, b := range mb {
			if b.UDP != nil && b.UDP.Address == r.OriginalDest {
				b.UDP.Address = r.Dest
			}
		}
	}
	return mb, err
}

// Close / Interrupt 透传给里层(通常是 pipe):包装只嵌了 Reader 接口,不显式转发的话出站 handler
// 和 freedom 的 common.Close / common.Interrupt 到这里就成了空操作,下行 pipe 永远关不上,
// 入站读下行的 goroutine 会一直挂着(sniffing 改写目标后的 UDP 流,#1962)。
func (r *EndpointOverrideReader) Close() error {
	return common.Close(r.Reader)
}

func (r *EndpointOverrideReader) Interrupt() {
	common.Interrupt(r.Reader)
}

type EndpointOverrideWriter struct {
	Writer
	Dest         net.Address
	OriginalDest net.Address
}

func (w *EndpointOverrideWriter) WriteMultiBuffer(mb MultiBuffer) error {
	for _, b := range mb {
		if b.UDP != nil && b.UDP.Address == w.Dest {
			b.UDP.Address = w.OriginalDest
		}
	}
	return w.Writer.WriteMultiBuffer(mb)
}

// Close / Interrupt 透传给里层,理由同 EndpointOverrideReader。
func (w *EndpointOverrideWriter) Close() error {
	return common.Close(w.Writer)
}

func (w *EndpointOverrideWriter) Interrupt() {
	common.Interrupt(w.Writer)
}
