package xwan

import (
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet/stat"
	engine "github.com/xtls/xray-core/transport/internet/xwan/engine"
)

// packetReader 和 packetWriter 不经过 stat.CounterConnection 的 Read / Write,流量由它们自己记进去。
type packetReader struct {
	conn  *engine.PacketConn
	stats stat.Connection
	first *buf.Buffer
}

func (r *packetReader) read() (*buf.Buffer, error) {
	for {
		data, addr, err := r.conn.ReadPacket()
		if err != nil {
			return nil, err
		}
		if c, ok := r.stats.(*stat.CounterConnection); ok && c.ReadCounter != nil {
			c.ReadCounter.Add(int64(len(data)))
		}
		dest, err := net.ParseDestination("udp:" + addr)
		if err != nil || len(data) == 0 {
			continue
		}
		b := buf.FromBytes(data)
		b.UDP = &dest
		return b, nil
	}
}

func (r *packetReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	b := r.first
	if r.first = nil; b == nil {
		var err error
		if b, err = r.read(); err != nil {
			return nil, err
		}
	}
	return buf.MultiBuffer{b}, nil
}

type packetWriter struct {
	conn  *engine.PacketConn
	stats stat.Connection
	addr  net.Destination // 包自己没写地址时用
}

func (w *packetWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	defer buf.ReleaseMulti(mb)
	for _, b := range mb {
		addr := w.addr
		if b.UDP != nil {
			addr = *b.UDP
		}
		n, err := w.conn.WriteTo(b.Bytes(), engine.Addr(addr.NetAddr()))
		if err != nil {
			return err
		}
		if c, ok := w.stats.(*stat.CounterConnection); ok && c.WriteCounter != nil {
			c.WriteCounter.Add(int64(n))
		}
	}
	return nil
}
