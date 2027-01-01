package buf_test

import (
	"bytes"
	"io"
	"net"
	"testing"

	"github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/transport/internet/stat"
)

type shortStatsConn struct {
	*net.TCPConn // Retain syscall.Conn, which selects the stream writer.
	wire         bytes.Buffer
}

func (c *shortStatsConn) Write(b []byte) (int, error) {
	if len(b) > 4 {
		n, _ := c.wire.Write(b[:4])
		return n, io.ErrShortWrite
	}
	return c.wire.Write(b)
}

func TestWriterCountsActualBytesOnce(t *testing.T) {
	c := new(shortStatsConn)
	sm, _ := stats.NewManager(t.Context(), &stats.Config{})
	count, _ := sm.GetOrRegisterCounter("write")
	w := buf.NewBufferedWriter(buf.NewWriter(&stat.CounterConnection{Connection: c, WriteCounter: count}))
	if _, err := w.Write([]byte("one")); err != nil || count.Value() != 0 {
		t.Fatal("counted before flush")
	}
	if err := w.SetBuffered(false); err != nil {
		t.Fatal(err)
	}
	if n, err := w.Write([]byte("longer")); n != 4 || err != io.ErrShortWrite {
		t.Fatal("short write result lost")
	}
	if err := w.WriteMultiBuffer(buf.MergeBytes(nil, []byte("two"))); err != nil {
		t.Fatal(err)
	}
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	if c.wire.String() != "onelongtwo" || count.Value() != int64(c.wire.Len()) {
		t.Fatalf("counter %d, wire %d", count.Value(), c.wire.Len())
	}
}
