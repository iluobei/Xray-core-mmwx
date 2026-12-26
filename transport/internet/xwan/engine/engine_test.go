package xwan

import (
	"bytes"
	"context"
	"math/bits"
	mrand "math/rand"
	"reflect"
	"testing"
	"time"
)

func TestNumbersGoRound(t *testing.T) {
	for _, mask := range []int{serialMask, symbolMask, endMask} {
		for _, near := range []int{0, 5, mask / 2, mask, mask + 1, 3*mask + 7, 1<<30 + 12345} {
			for _, off := range []int{0, 1, -1, maxWindow / 2, -maxWindow / 2} {
				if v := near + off; v >= 0 && widen(v&mask, near, mask) != v {
					t.Errorf("mask %x: %d near %d becomes %d", mask, v, near, widen(v&mask, near, mask))
				}
			}
		}
	}
	for v := uint64(0); v < 1<<62; v = v*3 + 1 {
		b := append(appendVarint(nil, v), 7)
		if w, n := varint(b); w != v || n != len(b)-1 {
			t.Errorf("varint %d: %d, %d bytes", v, w, n)
		}
		if _, n := varint(b[:len(b)-2]); n != 0 && v > 0 && len(b) > 2 {
			t.Errorf("varint %d: cut short, but %d bytes", v, n)
		}
	}
	var b [engineHeader]byte
	for _, sparse := range []bool{false, true} {
		for _, end := range []int{12, 1 << 18, 1<<24 + 99} {
			putCheck(b[:], 77<<20|5, end, 12, sparse)
			if serial, e, span, s := checkHeader(b[:], end-100); serial != (77<<20|5)&serialMask || e != end || span != 12 || s != sparse {
				t.Errorf("check over 12 before %d, %v: %d %d %d %v", end, sparse, serial, e, span, s)
			}
		}
	}
}

func TestReport(t *testing.T) {
	want := report{base: 1000, high: 1300, echo: 5, arrival: 1 << 31, total: 9, quiet: 77 * time.Millisecond, loss: 200, run: 6, reorder: 3,
		holes: []hole{{15, 1 << 63}, {17, 0xff00}, {20, 1}}}
	b := want.encode(nil, 50)
	got, err := parseReport(b, 1300, 5)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("%+v, %v", got, err)
	}
	for name, next := range map[string]int{"about symbols never sent": 1299} {
		if _, err := parseReport(b, next, 5); err == nil {
			t.Errorf("a report %s passes", name)
		}
	}
	if _, err := parseReport(b, 1300, 4); err == nil {
		t.Error("a report about a packet never sent passes")
	}
	full := report{high: maxHoles * blockSize}
	for g := range maxHoles {
		full.holes = append(full.holes, hole{g, 1})
	}
	if n := len(full.encode(nil, maxPad)); n > maxDatagram {
		t.Errorf("a full report has %d bytes", n)
	}
}

// Whatever comes in, neither end may panic or take anything for data that is none.
func TestGarbage(t *testing.T) {
	rng := mrand.New(mrand.NewSource(1))
	for round := range 3000 {
		r := newRx(discard{}, newInbox(1<<20, 1<<20).symbol)
		tx := &tx{blocks: map[int]*txBlock{}, rate: newAutoRate(newForwardClock(), func() time.Duration { return 0 }), path: discard{}, next: 200, serial: 300}
		tx.rate.start(time.Now(), time.Second)
		for g := range 4 {
			tx.blocks[g] = new(txBlock)
		}
		tx.dry = time.Now()
		for range 30 {
			b := make([]byte, rng.Intn(maxDatagram+50))
			rng.Read(b)
			if len(b) > 0 && round%2 == 0 { // near the present numbers
				b[0] &= kindMask
				for i := 1; i < min(len(b), 12); i++ {
					if rng.Intn(3) > 0 {
						b[i] = 0
					}
				}
			}
			if len(b) == 0 || b[0]&kindMask != kindUDP {
				if r.take(b, time.Now()) != nil {
					break
				}
			}
			tx.take(b)
		}
		r.report(time.Now())
	}
}

type discard struct{}

func (discard) SendDatagram([]byte) error { return nil }
func (discard) RTT() (least, smoothed, deviation time.Duration) {
	return 50 * time.Millisecond, 50 * time.Millisecond, 0
}
func (discard) blocked() bool         { return false }
func (discard) wake() <-chan struct{} { return nil }
func (discard) lastAck() time.Time    { return time.Time{} }

// wire is a path from one end of an engine to the other, without QUIC.
type wire struct {
	discard
	loss float64
	rng  *mrand.Rand
	to   func([]byte)
}

func (w *wire) SendDatagram(b []byte) error {
	if w.rng.Float64() >= w.loss {
		p := bytes.Clone(b)
		time.AfterFunc(25*time.Millisecond, func() { w.to(p) })
	}
	return nil
}

// TestLongConnection starts where serials, symbols and the ends of checks go round.
func TestLongConnection(t *testing.T) {
	for _, begin := range []struct {
		serial uint32
		symbol int
	}{{0, 0}, {1<<26 - 500, 1<<18 - 700}, {5<<26 - 3000, 1<<24 - 2000}, {1<<31 - 1000, maxSymbol - 5000}} {
		bubble(t, func(t *testing.T) {
			ctx, stop := context.WithCancel(context.Background())
			defer stop()
			input, reports := make(chan arrival, 4096), make(chan []byte, 256)
			in, out := newInbox(1<<22, 1<<22), newOutbox(1<<30, 1<<30)
			r := newRx(&wire{loss: .2, rng: mrand.New(mrand.NewSource(1)), to: func(b []byte) { reports <- b }}, in.symbol)
			r.base, r.high, r.dec.kept, r.track.latest, r.track.retire = begin.symbol, begin.symbol, begin.symbol, begin.serial, begin.serial
			s := &tx{path: &wire{loss: .2, rng: mrand.New(mrand.NewSource(2)), to: func(b []byte) { input <- arrival{b, time.Now()} }}, gate: discard{},
				rate: newAutoRate(newForwardClock(), func() time.Duration { return 50 * time.Millisecond }), box: out, window: 4000, stats: new(Stats),
				serial: begin.serial, next: begin.symbol, base: begin.symbol, floor: begin.symbol, flushed: begin.symbol}
			s.rate.given = 50e6
			s.rate.clock.last = begin.serial
			go func() {
				if err := r.run(ctx, input); err != context.Canceled {
					t.Errorf("receiver: %v", err)
				}
			}()
			go func() {
				if err := s.run(ctx, reports); err != context.Canceled {
					t.Errorf("sender: %v", err)
				}
			}()
			reader := in.open(0)
			writer := out.open(0, func() {})
			data := noise(4_000_000, 9)
			go func() {
				writer.Write(data)
				writer.end()
			}()
			got := make([]byte, 0, len(data))
			reader.dead.set(time.Now().Add(20 * time.Second))
			for buf := make([]byte, 1<<16); ; {
				n, err := reader.Read(buf)
				got = append(got, buf[:n]...)
				if err != nil {
					break
				}
			}
			if !bytes.Equal(got, data) {
				t.Errorf("from %+v: %d of %d bytes", begin, len(got), len(data))
			}
		})
	}
}

func TestSpareRepairs(t *testing.T) {
	if n := bits.OnesCount(uint(spareRepairs(10, 0, false))); n != 0 {
		t.Errorf("%d spare checks on a path without loss", n)
	}
}

// TestWriterGoesOnSoon: Xray cuts a half-closed connection that shows no activity for a second,
// so on a slow line a writer must not wait until much of what it has written is gone.
func TestWriterGoesOnSoon(t *testing.T) {
	box := newOutbox(1<<30, 1<<30)
	s := box.open(0, func() {})
	s.Write(make([]byte, sendBuffer))
	wrote := make(chan struct{})
	go func() {
		s.Write(make([]byte, 8<<10))
		close(wrote)
	}()
	for sent := 0; sent < 64<<10; sent += symbolSize {
		box.fill(nil)
		select {
		case <-wrote:
			return
		case <-time.After(2 * time.Millisecond):
		}
	}
	t.Fatal("a write still waits after 64 KiB have gone out")
}
