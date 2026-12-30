package xwan

import (
	"bytes"
	"testing"
	"time"
)

func TestReportReusesHoles(t *testing.T) {
	r := newRx(discard{}, nil)
	now := time.Now()
	r.track.last = now
	r.high = (maxHoles + 1) * blockSize
	send := func() {
		if err := r.report(now); err != nil {
			t.Fatal(err)
		}
	}
	// Warm up the report's output buffer independently of random padding.
	r.buf = make([]byte, 0, maxDatagram)
	if n := testing.AllocsPerRun(100, send); n != 0 {
		t.Fatalf("report allocated %.0f times after warmup", n)
	}
	read := func() []hole {
		rep, err := parseReport(r.buf, r.high, 0)
		if err != nil {
			t.Fatal(err)
		}
		return rep.holes
	}
	if holes := read(); len(holes) != maxHoles {
		t.Fatalf("got %d holes, want %d", len(holes), maxHoles)
	}
	// Reusing the backing store must not report stale gaps.
	r.base = maxHoles*blockSize + 3
	r.got[maxHoles] = 1 << 9
	send()
	want := hole{maxHoles, ^uint64(7 | 1<<9)}
	if holes := read(); len(holes) != 1 || holes[0] != want {
		t.Fatalf("got holes %v, want [%v]", holes, want)
	}
	r.base = r.high
	send()
	if holes := read(); len(holes) != 0 {
		t.Fatalf("stale holes %v", holes)
	}
}

func TestSingletonOwnsItsPayload(t *testing.T) {
	var d slidingDecoder
	d.reserve(2)
	d.col(1).id = 1
	d.next = 2
	want, known, check := make([]byte, symbolSize), make([]byte, symbolSize), make([]byte, symbolSize)
	for i := range want {
		want[i], known[i] = byte(3*i+1), byte(i+42)
	}
	gfAddScaled(check, want, 33)
	gfAddScaled(check, known, 7)
	d.terms = []gfTerm{{known, 7}}
	coef := []byte{0, 33, 0}
	solve := func() {
		d.insert(0, coef, check, func(id int, b []byte) {
			if id != 1 || !bytes.Equal(b, want) {
				t.Fatalf("wrong singleton at %d", id)
			}
		})
	}
	if n := testing.AllocsPerRun(100, solve); n > 1 {
		t.Fatalf("singleton allocated %.0f times, want only the payload", n)
	}
	clear(check)
	clear(known)
	if h := d.history[d.slot(1)]; h.data == nil || !bytes.Equal(h.data[:], want) || h.packet != nil || d.rows != 0 {
		t.Fatal("solved symbol must outlive its check and retain no row or input packet")
	}
}

func TestSingletonEliminatesDependentRow(t *testing.T) {
	var d slidingDecoder
	d.reserve(2)
	d.col(0).id, d.col(1).id = 0, 1
	d.next = 2
	a, b := bytes.Repeat([]byte{17}, symbolSize), bytes.Repeat([]byte{41}, symbolSize)
	mix := bytes.Clone(b)
	gfAddScaled(mix, a, 3)
	var order []int
	deliver := func(id int, _ []byte) { order = append(order, id) }
	d.insert(0, []byte{3, 1}, mix, deliver)
	if d.rows != 1 || len(order) != 0 {
		t.Fatal("expected an unresolved row")
	}
	d.insert(0, []byte{1}, a, deliver)
	if len(order) != 2 || order[0] != 1 || order[1] != 0 || d.rows != 0 || d.col(1).row != nil {
		t.Fatalf("delivery order %v, rows left %d", order, d.rows)
	}
	if !bytes.Equal(d.history[0].data[:], a) || !bytes.Equal(d.history[1].data[:], b) {
		t.Fatal("wrong decoded data")
	}
}

func TestDecodedPacketOwnership(t *testing.T) {
	d := slidingDecoder{recycle: true}
	d.reserve(2)
	d.col(0).id, d.col(1).id = 0, 1
	d.next = 2
	a, b := bytes.Repeat([]byte{85}, symbolSize), bytes.Repeat([]byte{29}, symbolSize)
	mix := bytes.Clone(b)
	gfAddScaled(mix, a, 3)
	deliver := func(_ int, _ []byte) {}
	d.insert(0, []byte{3, 1}, mix, deliver)
	row := d.col(1).row
	if row == nil || row.packet == nil {
		t.Fatal("missing equation storage")
	}
	owned := row.packet // the header is recycled once solved
	clear(mix)
	d.insert(0, []byte{1}, a, deliver)
	x, y := d.history[0], d.history[1]
	if x.packet == nil || y.packet != owned || row.packet != nil || x.packet == y.packet || !bytes.Equal(x.data[:], a) || !bytes.Equal(y.data[:], b) {
		t.Fatal("decoded packets must own independent, normalized data")
	}
	d.clearBefore(1)
	if d.history[0].packet != nil || !bytes.Equal(d.history[1].data[:], b) {
		t.Fatal("retired a live packet")
	}
	d.clearBefore(2)
	if d.history[1].packet != nil {
		t.Fatal("retained a retired packet")
	}
}

func TestDecodedPacketReuse(t *testing.T) {
	var d slidingDecoder
	d.recycle = true
	d.reserve(1)
	d.col(0).id = 0
	d.next = 1
	input := bytes.Repeat([]byte{23}, symbolSize)
	coef := []byte{1}
	run := func() {
		d.kept = 0
		d.insert(0, coef, input, func(_ int, p []byte) {
			if !bytes.Equal(p, input) {
				t.Fatal("dirty decode buffer")
			}
		})
		d.clearBefore(1)
	}
	if n := testing.AllocsPerRun(100, run); n > 1 {
		t.Fatalf("%.0f allocations per solve", n)
	}
}

func TestReportReuseAndRepairQueue(t *testing.T) {
	r := report{high: 2 * maxHoles * blockSize}
	for i := 0; i < maxHoles; i++ {
		r.holes = append(r.holes, hole{2 * i, 1 << uint(i%64)})
	}
	b := r.encode(nil, 0)
	var buf []hole
	if n := testing.AllocsPerRun(100, func() {
		got, err := parseReportInto(b, r.high, 0, buf)
		if err != nil || len(got.holes) != maxHoles {
			t.Fatal("invalid report")
		}
		buf = got.holes
		for _, h := range r.holes {
			if got.missing(h.block) != h.mask || got.missing(h.block+1) != 0 {
				t.Fatal("wrong mask")
			}
		}
	}); n != 0 {
		t.Fatalf("got %v allocations after warmup", n)
	}
	tx := tx{state: r, blocks: map[int]*txBlock{0: {queued: 3}}, urgent: []txItem{
		{id: 0}, {id: 1}, {id: blockSize, span: blockSize, mask: 1}, {id: blockSize, span: blockSize, mask: 2},
		{id: r.high},
	}}
	tx.prune()
	if len(tx.urgent) != 3 || tx.urgent[0].id != 0 || tx.urgent[1].mask != 1 || tx.urgent[2].id != r.high || tx.blocks[0].queued != 1 {
		t.Fatalf("wrong repair queue: %+v", tx.urgent)
	}
	r.holes = nil
	got, err := parseReportInto(r.encode(nil, 0), r.high, 0, buf)
	if err != nil || len(got.holes) != 0 || got.missing(0) != 0 {
		t.Fatal("previous holes survived a clean report")
	}
}
