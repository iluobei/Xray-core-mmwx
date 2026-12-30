package xwan

import (
	"bytes"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"flag"
	"math/rand/v2"
	"os"
	"slices"
	"testing"
	"time"
)

// testdata/vectors.json is for implementations in other languages: what they write and read has
// to be the same. go test -run TestVectors -update writes it.
var updateVectors = flag.Bool("update", false, "write testdata/vectors.json")

//go:embed testdata/vectors.json
var vectorFile []byte

type vectors struct {
	Varints []vecVarint `json:"varints"`
	Coefs   []vecCoef   `json:"coefficients"`
	Symbols []vecSymbol `json:"symbols"`
	Headers []vecHeader `json:"headers"`
	Reports []vecReport `json:"reports"`
	UDP     []vecUDP    `json:"udp"`

	Requests []vecRequest `json:"requests"`
	Decoder  []vecDecode  `json:"decoder"`
	Obfs     []vecObfs    `json:"obfuscation"`
}

// vecObfs: Bytes is what the obfuscation of a kind made of Packet.
type vecObfs struct {
	Kind     string `json:"kind"`
	Password string `json:"password"`
	Packet   string `json:"packet"`
	Bytes    string `json:"bytes"`
}

type vecVarint struct {
	Value uint64 `json:"value"`
	Bytes string `json:"bytes"`
}

type vecCoef struct {
	Serial   uint32 `json:"serial"`
	Distance int    `json:"distance"`
	Sparse   bool   `json:"sparse"`
	Coef     byte   `json:"coefficient"`
}

type vecRecord struct {
	Stream uint64 `json:"stream"`
	Kind   int    `json:"kind"`
	Offset uint64 `json:"offset"`
	Data   string `json:"data"`
}

type vecSymbol struct {
	Bytes   string      `json:"bytes"`
	Records []vecRecord `json:"records"`
}

// vecHeader: base is where the receiver is, serial, id, end and span what it has to read.
type vecHeader struct {
	Bytes  string `json:"bytes"`
	Kind   string `json:"kind"`
	Base   int    `json:"base"`
	Latest uint32 `json:"latest"` // the newest serial it knows
	Serial uint32 `json:"serial"`
	ID     int    `json:"id"` // of a check: the end, of a probe: the next symbol
	Span   int    `json:"span"`
	Sparse bool   `json:"sparse"`
}

type vecHole struct {
	Block int    `json:"block"`
	Mask  string `json:"mask"`
}

type vecReport struct {
	Bytes   string    `json:"bytes"`
	QuietMS int64     `json:"quiet_ms"`
	Base    int       `json:"base"`
	High    int       `json:"high"`
	Echo    uint32    `json:"echo"`
	Arrival uint32    `json:"arrival"`
	Total   uint32    `json:"total"`
	Loss    int       `json:"loss"`
	Run     int       `json:"run"`
	Reorder int       `json:"reorder"`
	Holes   []vecHole `json:"holes"`
}

type vecUDP struct {
	Bytes   string `json:"bytes"`
	Session uint32 `json:"session"`
	Packet  uint16 `json:"packet"`
	Part    int    `json:"part"`
	Parts   int    `json:"parts"`
	Addr    string `json:"address"`
	Data    string `json:"data"`
}

type vecRequest struct {
	Bytes  string `json:"bytes"`
	Stream uint64 `json:"stream"`
	Addr   string `json:"address"`
}

// vecDecode is a run of the receiving end: after each datagram, which symbols are new (sorted),
// and then base, high and what a report has to ask for. A symbol holds its number (4 bytes) and
// eight bytes that follow from it, the rest is zeros.
type vecDecode struct {
	Name  string    `json:"name"`
	Steps []vecStep `json:"steps"`
}

type vecStep struct {
	Bytes string    `json:"bytes"`
	New   []int     `json:"new"`
	Base  int       `json:"base"`
	High  int       `json:"high"`
	Holes []vecHole `json:"holes"`
}

func hexMask(m uint64) string { return hex.EncodeToString(be.AppendUint64(nil, m)) }

func vectorSymbol(id int) []byte {
	b := be.AppendUint32(nil, uint32(id))
	return be.AppendUint64(b, uint64(id)*0x9e3779b97f4a7c15|1)
}

func buildVectors(t *testing.T) (v vectors) {
	for _, n := range []uint64{0, 37, 63, 64, 15293, 16383, 16384, 494878333, 1<<30 - 1, 1 << 30, 151288809941952652, 1<<62 - 1} {
		v.Varints = append(v.Varints, vecVarint{n, hex.EncodeToString(appendVarint(nil, n))})
	}
	for _, serial := range []uint32{1, 2, 77, 65535, 1<<26 - 1, 1 << 26, 3_000_000_000} {
		for _, d := range []int{0, 1, 63, 64, 65, 300, 767, 768, 1500, 2303} {
			for _, sparse := range []bool{false, true} {
				v.Coefs = append(v.Coefs, vecCoef{serial, d, sparse, slidingCoeff(serial, d, sparse)})
			}
		}
	}
	for _, rs := range [][]vecRecord{
		{{0, recordData, 0, "00"}},
		{{3, recordData, 70000, "68656c6c6f"}, {16384, recordEnd, 1 << 33, ""}, {5, recordReset, 256, ""}, {62, recordEnd, 63, "ff"}},
	} {
		var b []byte
		for _, r := range rs {
			b = appendRecordHead(b, r.Stream, r.Kind, r.Offset)
			if r.Kind != recordReset {
				data, _ := hex.DecodeString(r.Data)
				b = append(be.AppendUint16(b, uint16(len(data))), data...)
			}
		}
		v.Symbols = append(v.Symbols, vecSymbol{hex.EncodeToString(b), rs})
	}
	header := func(h vecHeader) {
		b := make([]byte, engineHeader)
		switch h.Kind {
		case "original":
			putOriginal(b, h.Serial, h.ID)
		case "check":
			putCheck(b, h.Serial, h.ID, h.Span, h.Sparse)
		case "probe":
			b = be.AppendUint32(be.AppendUint32(nil, kindControl<<24|h.Serial&serialMask), uint32(h.ID))
		}
		h.Bytes = hex.EncodeToString(b)
		v.Headers = append(v.Headers, h)
	}
	header(vecHeader{Kind: "original", Serial: 1})
	header(vecHeader{Kind: "original", Base: 1<<24 - 10, Latest: 1<<26 + 5, Serial: 1<<26 + 6, ID: 1<<24 + 3})
	header(vecHeader{Kind: "original", Base: 1<<24 + 9, Latest: 1<<26 + 5, Serial: 1<<26 - 6, ID: 1<<24 + 3})
	header(vecHeader{Kind: "check", Base: 100, Latest: 400, Serial: 401, ID: 356, Span: 256})
	header(vecHeader{Kind: "check", Base: 1<<18 - 5, Latest: 1 << 20, Serial: 1<<20 + 1, ID: 1<<18 + 700, Span: 768})
	header(vecHeader{Kind: "check", Base: 1 << 18, Latest: 1 << 20, Serial: 1<<20 + 2, ID: 1<<18 + 700, Span: 3, Sparse: true})
	header(vecHeader{Kind: "check", Base: 3 << 18, Latest: 1 << 27, Serial: 1<<27 - 9, ID: 3<<18 + 765, Span: 768, Sparse: true})
	header(vecHeader{Kind: "probe", Base: 5, Latest: 9, Serial: 10, ID: 70000})
	report := func(r report) {
		p := vecReport{Bytes: hex.EncodeToString(r.encode(nil, 0)), QuietMS: r.quiet.Milliseconds(), Base: r.base, High: r.high, Echo: r.echo,
			Arrival: r.arrival, Total: r.total, Loss: r.loss, Run: r.run, Reorder: r.reorder, Holes: []vecHole{}}
		for _, h := range r.holes {
			p.Holes = append(p.Holes, vecHole{h.block, hexMask(h.mask)})
		}
		v.Reports = append(v.Reports, p)
	}
	report(report0(-1))
	report(report0(0))
	r := report0(213)
	r.base, r.high, r.run, r.reorder, r.quiet = 130, 700, 9, 4, 1234*time.Millisecond
	r.holes = []hole{{2, 1<<2 | 1<<63}, {3, ^uint64(0)}, {10, 1 << 59}}
	report(r)
	for _, u := range []vecUDP{{Session: 1, Packet: 7, Parts: 1, Addr: "example.com:53", Data: "0102"}, {Session: 1 << 31, Packet: 65535, Part: 2, Parts: 3, Addr: "[2001:db8::1]:443"}} {
		data, _ := hex.DecodeString(u.Data)
		b := be.AppendUint16(be.AppendUint32([]byte{kindUDP}, u.Session), u.Packet)
		b = append(appendVarint(append(b, byte(u.Part), byte(u.Parts)), uint64(len(u.Addr))), u.Addr...)
		u.Bytes = hex.EncodeToString(append(b, data...))
		v.UDP = append(v.UDP, u)
	}
	for _, r := range []vecRequest{{Stream: 1, Addr: "example.com:443"}, {Stream: 70000, Addr: "[2001:db8::1]:80"}} {
		r.Bytes = hex.EncodeToString(appendRequest(nil, r.Stream, r.Addr))
		v.Requests = append(v.Requests, r)
	}
	v.Decoder = []vecDecode{
		decoderVector(t, "20% lost, dense checks", 1, 260, 0.2, 350, 200, false),
		decoderVector(t, "40% lost, sparse checks, reordered", 2, 260, 0.4, 700, 252, true),
	}
	v.Obfs = obfsVectors(t)
	return v
}

func report0(loss int) report {
	return report{base: 64, high: 64, echo: 90, arrival: 123456789, total: 4000000000, loss: loss}
}

// decoderVector sends count symbols and perMille checks per thousand of them through a line
// that loses packets, and then repeats what is missing.
func decoderVector(t *testing.T, name string, seed uint64, count int, loss float64, perMille, span int, mixed bool) vecDecode {
	rnd := rand.New(rand.NewPCG(seed, 9))
	var out [][]byte
	send := &tx{path: vectorPath(func(b []byte) error { out = append(out, bytes.Clone(b)); return nil }), blocks: map[int]*txBlock{},
		rate: newAutoRate(newForwardClock(), func() time.Duration { return 100 * time.Millisecond }), box: newOutbox(1<<20, 1<<20), stats: new(Stats)}
	v := vecDecode{Name: name}
	var fresh []int
	r := newRx(vectorPath(func([]byte) error { return nil }), nil)
	r.deliver = func(b []byte) error {
		id := int(be.Uint32(b))
		if want := padded(vectorSymbol(id)); !bytes.Equal(b, want) {
			t.Fatalf("%s: symbol %d is wrong", name, id)
		}
		fresh = append(fresh, id)
		return nil
	}
	arrive := func(b []byte) {
		fresh = []int{}
		if err := r.take(b, time.Now()); err != nil {
			t.Fatal(name, err)
		}
		slices.Sort(fresh)
		s := vecStep{Bytes: hex.EncodeToString(b), New: fresh, Base: r.base, High: r.high, Holes: []vecHole{}}
		for g := r.base / blockSize; g*blockSize < r.high; g++ {
			mask := ^r.got[g%len(r.got)]
			if n := r.high - g*blockSize; n < blockSize {
				mask &= 1<<n - 1
			}
			if mask = r.dec.need(g, mask&^(1<<max(0, r.base-g*blockSize)-1)); mask != 0 {
				s.Holes = append(s.Holes, vecHole{g, hexMask(mask)})
			}
		}
		v.Steps = append(v.Steps, s)
	}
	flow := func(p float64) {
		if mixed {
			for i := 3; i < len(out); i += 4 {
				if j := i - rnd.IntN(4); j != i {
					out[i], out[j] = out[j], out[i]
				}
			}
		}
		for _, b := range out {
			if rnd.Float64() >= p {
				arrive(b)
			}
		}
		out = nil
	}
	credit := 0
	for id := range count {
		if send.blocks[id/blockSize] == nil {
			send.blocks[id/blockSize] = new(txBlock)
		}
		b := send.blocks[id/blockSize]
		b.sym[id%blockSize].size = uint16(copy(b.packet(id % blockSize)[engineHeader:], vectorSymbol(id)))
		send.next++
		if err := send.sendSymbol(id); err != nil {
			t.Fatal(err)
		}
		for credit += perMille; credit >= 1000; credit -= 1000 {
			if err := send.sendCheck(send.next, min(span, send.next), mixed && id%2 == 0); err != nil {
				t.Fatal(err)
			}
		}
	}
	flow(loss)
	for id := r.base; id < count; id++ {
		if !r.has(id) {
			if err := send.sendSymbol(id); err != nil {
				t.Fatal(err)
			}
		}
	}
	flow(0)
	if r.base != count {
		t.Fatalf("%s: ended at %d of %d", name, r.base, count)
	}
	return v
}

type vectorPath func([]byte) error

func (f vectorPath) SendDatagram(b []byte) error { return f(b) }
func (vectorPath) RTT() (least, smoothed, deviation time.Duration) {
	return 100 * time.Millisecond, 100 * time.Millisecond, 0
}

func TestVectors(t *testing.T) {
	b, err := json.MarshalIndent(buildVectors(t), "", " ")
	if err != nil {
		t.Fatal(err)
	}
	if *updateVectors {
		if err := os.WriteFile("testdata/vectors.json", b, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	if !bytes.Equal(b, bytes.ReplaceAll(vectorFile, []byte("\r\n"), []byte("\n"))) {
		t.Fatal("testdata/vectors.json is not what this version writes")
	}
	var v vectors
	if err := json.Unmarshal(vectorFile, &v); err != nil {
		t.Fatal(err)
	}
	for _, h := range v.Headers { // the reading end
		b, _ := hex.DecodeString(h.Bytes)
		r := &rx{base: h.Base}
		r.track.latest = h.Latest
		serial, id, span, sparse := r.wide(be.Uint32(b)&serialMask), 0, 0, false
		switch h.Kind {
		case "original":
			id = widen(int(b[4])<<16|int(b[5])<<8|int(b[6]), h.Base+maxWindow/2, symbolMask)
		case "check":
			var low uint32
			low, id, span, sparse = checkHeader(b, h.Base)
			serial = r.wide(low)
		case "probe":
			id = int(be.Uint32(b[4:]))
		}
		if serial != h.Serial || id != h.ID || span != h.Span || sparse != h.Sparse {
			t.Errorf("%+v reads as %d %d %d %v", h, serial, id, span, sparse)
		}
	}
	for _, r := range v.Reports {
		b, _ := hex.DecodeString(r.Bytes)
		got, err := parseReport(b, 1<<20, 1<<20)
		if err != nil || got.base != r.Base || got.high != r.High || got.loss != r.Loss || len(got.holes) != len(r.Holes) {
			t.Errorf("%+v reads as %+v, %v", r, got, err)
		}
	}
	for _, s := range v.Symbols {
		b, _ := hex.DecodeString(s.Bytes)
		for i := 0; ; i++ {
			r, rest, ok, err := nextRecord(b)
			if err != nil || ok != (i < len(s.Records)) {
				t.Fatalf("%s: record %d: %v %v", s.Bytes, i, ok, err)
			}
			if !ok {
				break
			}
			if got := (vecRecord{r.stream, r.kind, r.offset, hex.EncodeToString(r.data)}); got != s.Records[i] {
				t.Errorf("record %+v reads as %+v", s.Records[i], got)
			}
			b = rest
		}
	}
}
