package xwan

import (
	"bytes"
	"io"
	"net"
	"testing"
	"time"
)

func TestDynamicDecoderWrappedGrowth(t *testing.T) {
	var d slidingDecoder
	data := make([]byte, symbolSize)
	deliver := func(int, []byte) {}
	for id := 0; id < 5*maxWindow+500; id++ {
		d.original(id, data, deliver)
		d.clearBefore(id + 1 - slidingMaxSpan)
	}
	if len(d.history) != 1024 {
		t.Fatal(len(d.history))
	}
	for _, page := range d.cols {
		if page != nil {
			t.Fatal("clean path allocated columns")
		}
	}
	end := d.kept + slidingMaxSpan
	marker := new([maxDatagram]byte)
	d.history[d.kept%len(d.history)].packet = marker
	d.original(end+maxWindow-blockSize-1, data, deliver)
	if len(d.history) != maxWindow+slidingMaxSpan {
		t.Fatal("window clipped", len(d.history))
	}
	for id := d.kept; id < end; id++ {
		h := d.history[id%len(d.history)]
		if h.id != id || h.data != (*[symbolSize]byte)(data) {
			t.Fatalf("lost %d", id)
		}
	}
	if d.history[d.kept%len(d.history)].packet != marker {
		t.Fatal("lost packet owner")
	}
	d.clearBefore(end + maxWindow - blockSize)
	for _, h := range d.history {
		if h.packet != nil || h.data != nil {
			t.Fatal("uncleared history")
		}
	}
}

func TestDynamicDecoderColumnWrap(t *testing.T) {
	var d slidingDecoder
	d.clearBefore(70000)
	for i := 0; i < maxWindow*2; i++ {
		c := d.col(i)
		if i >= maxWindow && c.id != i-maxWindow {
			t.Fatal("column wrap", i)
		}
		*c = slidingCol{id: i, row: &slidingRow{}}
	}
	d.forget()
	for i := 0; i < maxWindow; i++ {
		c := d.col(i)
		if c.row != nil || c.id != maxWindow+i {
			t.Fatal("bad forget", i)
		}
	}
}

func TestAheadOwnershipAcrossHolesAndClose(t *testing.T) {
	const n = 1104
	src := make([]byte, n)
	x := newInbox(2<<20, 2<<20)
	for i := range 64 {
		s := x.open(uint64(i))
		for j := 31; j >= 0; j-- {
			if j == 0 && i%2 == 0 {
				break
			} // close with all outstanding records still buffered
			for k := range src {
				src[k] = byte(j + i)
			}
			if err := s.take(record{kind: recordData, offset: uint64(j * n), data: src}); err != nil {
				t.Fatal(err)
			}
			clear(src)
		}
		if i%2 != 0 {
			for j := range 32 {
				if _, err := io.ReadFull(s, src); err != nil || !bytes.Equal(src, bytes.Repeat([]byte{byte(j + i)}, n)) {
					t.Fatalf("bad stream %d record %d err=%v", i, j, err)
				}
			}
		}
		s.close()
		if s.ahead != nil || s.ready.first != nil {
			t.Fatal("retained a closed stream")
		}
	}
	if cap(copyAhead([]byte{42})) >= symbolSize {
		t.Fatal("small record retained full symbol")
	}
}

type countedSocket struct {
	*net.UDPConn
	reads int
}

func (c *countedSocket) ReadFrom(b []byte) (int, net.Addr, error) {
	c.reads++
	return c.UDPConn.ReadFrom(b)
}

func TestFeedbackReadOnlyPeer(t *testing.T) {
	socket := func() *net.UDPConn {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	dest, one, two := socket(), socket(), socket()
	f := FeedbackConn(dest, 0).(*feedbackConn)
	if err := dest.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	send := func(c *net.UDPConn) {
		if _, err := c.WriteTo([]byte{42}, dest.LocalAddr()); err != nil {
			t.Fatal(err)
		}
	}
	read := func(c *net.UDPConn) net.Addr {
		send(c)
		var b [16]byte
		n, addr, err := f.ReadFromQUIC(b[:])
		if n != 1 || b[0] != 42 || err != nil || addr.String() != c.LocalAddr().String() {
			t.Fatalf("read %v %v %d", err, addr, n)
		}
		return addr
	}
	a := read(one)
	if read(one) != a || read(two) == a || a.String() != one.LocalAddr().String() {
		t.Fatal("peer address reused across migration")
	}
	send(two)
	_, public, err := f.ReadFrom(make([]byte, 16))
	if err != nil {
		t.Fatal(err)
	}
	public.(*net.UDPAddr).Port = 1
	read(two)
	wrapper := &countedSocket{UDPConn: dest}
	f = FeedbackConn(wrapper, 0).(*feedbackConn)
	read(two)
	if wrapper.reads != 1 {
		t.Fatal("bypassed wrapped socket")
	}
}

func TestDecoderCheckOnlyGrowth(t *testing.T) {
	var d slidingDecoder
	d.clearBefore(100000)
	end := d.kept + 4097
	d.check(1, end, 1, false, end-1, make([]byte, symbolSize), func(int, []byte) {})
	if len(d.history) < 4097 || d.history[(end-1)%len(d.history)].id != end-1 {
		t.Fatal("check did not grow ring")
	}
}

func TestHistorySlotEveryCapacity(t *testing.T) {
	var d slidingDecoder
	for need := 1; ; need = len(d.history) + 1 {
		d.reserve(need)
		n := len(d.history)
		for i := 0; i < 3*n; i++ {
			if got := d.slot(i); got != i%n {
				t.Fatalf("capacity %d id %d maps to %d, want %d", n, i, got, i%n)
			}
		}
		if n == maxWindow+slidingMaxSpan {
			break
		}
	}
}

func TestBoundedRowReuse(t *testing.T) {
	var d slidingDecoder
	var rows [savedRows + 4]*slidingRow
	for i := range rows {
		p := d.equation(i, 8, []byte{7}, nil)
		p.coef[5] = 99
		p.coef = p.coef[4:]
		rows[i] = p
	}
	for _, p := range rows {
		d.discard(p)
	}
	if d.saved != savedRows {
		t.Fatal("unbounded equation cache")
	}
	if n := testing.AllocsPerRun(100, func() {
		p := d.equation(1, 16, nil, nil)
		for _, v := range p.coef {
			if v != 0 {
				t.Fatal("stale coefficient")
			}
		}
		if p.data != nil || p.packet != nil || p.spare != nil {
			t.Fatal("retained row data")
		}
		d.discard(p)
	}); n != 0 {
		t.Fatalf("small rows allocate %g times", n)
	}
	p := d.equation(0, slidingMaxSpan, nil, nil)
	d.discard(p)
	if d.free.coef != nil {
		t.Fatal("kept a long coefficient vector")
	}
}
