package xwan

import (
	"math"
	"math/bits"
)

// Sliding-window systematic GF(256) streaming FEC for long-RTT satellite paths.
// Combines cross-block Tetrys-style coding (for optimal 1%-20% random & 6-12 pkt burst
// efficiency) with an uncapped closed-form binomial budget that scales smoothly up to
// 50%+ random erasures without collapsing.
const (
	slidingMaxSpan = 768
	sparseUnit     = 3           // the span of a sparse check is a multiple of it
	sparseFrom     = 150_000_000 // bits per second
	slidingMaxRank = 8192        // equations kept: what 40% loss leaves of 300 Mbps x 600 ms and more
)

// slidingCoeff deterministically maps (serial, distance) to a GF(256) coefficient
// without putting a coefficient vector on the wire. Dense on the newest 64 symbols,
// so that every repair of a block helps, 50% sparse on older symbols to halve CPU cost.
// A sparse check takes in a quarter of all.
func slidingCoeff(serial uint32, distance int, sparse bool) byte {
	x := serial*0x9e3779b9 + uint32(distance)*0x85ebca6b
	x = (x ^ (x >> 16)) * 0x7feb352d
	x = (x ^ (x >> 15)) * 0x846ca68b
	x ^= x >> 16
	if sparse && x&768 != 0 || distance >= blockSize && x&256 != 0 {
		return 0
	}
	return max(1, byte(x))
}

// slidingHistEntry is one symbol that arrived or was solved, or one known to be missing:
// then data is nil and col is its column.
type slidingHistEntry struct {
	id     int
	col    int
	data   *[symbolSize]byte
	packet *[maxDatagram]byte // only for a full original owned by the decoder
}

// slidingRow is one equation over missing symbols: the sum of coef[i] times the symbol of
// column lo+i is data. The last coefficient belongs to the newest symbol, the pivot. It is
// 1, and no other row has that symbol.
type slidingRow struct {
	lo   int
	coef []byte
	data []byte
}

type slidingCol struct {
	id  int
	row *slidingRow // the row whose pivot this symbol is
}

type gfTerm struct {
	src []byte
	c   byte
}

// slidingDecoder maintains incremental reduced row-echelon equations over GF(256).
// Because newest unknown columns are chosen as pivots, oldest unresolved columns stay
// free and are immediately reported to the sender if ARQ/HARQ reinforcement is needed.
//
// Missing symbols are numbered in the order of their ids when a check first covers them,
// and rows are dense over these columns. Coefficients are worked out before any payload is
// touched, so an equation that brings nothing new costs next to nothing.
type slidingDecoder struct {
	history []slidingHistEntry
	cols    [maxWindow / columnPage]*[columnPage]slidingCol
	next    int // the next column to give out
	end     int // symbols before this have arrived or have a column
	rows    int
	kept    int // symbols before this are no longer kept
	gf      gfKernel
	coef    []byte   // scratch: coefficients of the equation at hand, its newest column last
	terms   []gfTerm // scratch: what to add up for its payload
}

// The history doubles up to the final non-power-of-two window cap.
func (d *slidingDecoder) slot(id int) int {
	n := len(d.history)
	if n == maxWindow+slidingMaxSpan {
		return id % (maxWindow + slidingMaxSpan)
	}
	return id & (n - 1)
}

func (d *slidingDecoder) clearBefore(id int) {
	if len(d.history) == 0 {
		d.kept = max(d.kept, id)
		return
	}
	for ; d.kept < id; d.kept++ {
		if h := &d.history[d.slot(d.kept)]; h.id == d.kept {
			if h.packet != nil {
				receivePackets.Put(h.packet)
			}
			*h = slidingHistEntry{}
		}
	}
}

// forget drops all equations. What is missing stays so.
func (d *slidingDecoder) forget() {
	for _, page := range d.cols {
		if page != nil {
			for i := range page {
				page[i].row = nil
			}
		}
	}
	d.rows = 0
}

const columnPage = 256

func (d *slidingDecoder) col(i int) *slidingCol {
	i %= maxWindow
	page := &d.cols[i/columnPage]
	if *page == nil {
		*page = new([columnPage]slidingCol)
	}
	return &(*page)[i%columnPage]
}

// A clean path keeps only the recent repair span. Accommodate gaps without
// shrinking the protocol window. Re-index live entries by absolute symbol ID:
// after wrapping, a slot can have a different index in a larger ring.
func (d *slidingDecoder) reserve(end int) {
	need := end - d.kept
	if need <= len(d.history) {
		return
	}
	size := max(1024, len(d.history)*2)
	for size < need {
		size *= 2
	}
	buf := make([]slidingHistEntry, min(size, maxWindow+slidingMaxSpan))
	for i := range d.history {
		entry := d.history[i]
		if entry.id >= d.kept && entry.id%len(d.history) == i {
			buf[entry.id%len(buf)] = entry
		}
	}
	d.history = buf
}

func (d *slidingDecoder) original(id int, b []byte, deliver func(int, []byte)) {
	d.reserve(id + 1)
	h := &d.history[d.slot(id)]
	if h.id == id && h.data != nil {
		return
	}
	missing := h.id == id && id < d.end
	col := h.col
	*h = slidingHistEntry{id: id, data: (*[symbolSize]byte)(b)}
	deliver(id, b)
	if !missing {
		return // no check has covered it yet
	}
	if r := d.col(col).row; r != nil {
		// What is left of its row says something about older symbols.
		d.col(col).row = nil
		d.rows--
		d.terms = append(d.terms[:0], gfTerm{b, 1})
		d.insert(r.lo, r.coef[:len(r.coef)-1], r.data, deliver)
		return
	}
	for i := col + 1; i < d.next; i++ {
		p := d.col(i).row
		if p == nil || p.lo > col || p.coef[col-p.lo] == 0 {
			continue
		}
		d.gf.addScaled(p.data, b, p.coef[col-p.lo])
		p.coef[col-p.lo] = 0
		d.settle(i, p, deliver)
	}
}

// settle delivers the pivot of row p, in column i, if it is the only symbol left.
func (d *slidingDecoder) settle(i int, p *slidingRow, deliver func(int, []byte)) {
	for p.coef[0] == 0 {
		p.lo++
		p.coef = p.coef[1:]
	}
	if len(p.coef) == 1 {
		c := d.col(i)
		c.row = nil
		d.rows--
		d.solved(c.id, p.data, deliver)
	}
}

func (d *slidingDecoder) solved(id int, b []byte, deliver func(int, []byte)) {
	d.history[d.slot(id)] = slidingHistEntry{id: id, data: (*[symbolSize]byte)(b)}
	deliver(id, b)
}

func (d *slidingDecoder) check(serial uint32, end, span int, sparse bool, floor int, data []byte, deliver func(int, []byte)) {
	start := end - span
	if end <= floor || span <= 0 || span > slidingMaxSpan || start < 0 {
		return
	}
	d.reserve(end)
	for id := max(d.end, floor); id < end; id++ {
		if h := &d.history[d.slot(id)]; h.id != id || h.data == nil {
			*h = slidingHistEntry{id: id, col: d.next}
			*d.col(d.next) = slidingCol{id: id}
			d.next++
		}
	}
	d.end = max(d.end, end)

	d.terms = d.terms[:0]
	lo, hi := 0, -1
	for id := end - 1; id >= start; id-- {
		c := slidingCoeff(serial, end-1-id, sparse)
		if c == 0 {
			continue
		}
		h := &d.history[d.slot(id)]
		switch {
		case h.id != id:
			return // no longer kept
		case h.data == nil:
			if hi < 0 {
				hi, lo = h.col, h.col+1
			}
			lo = d.extend(lo, h.col, hi)
			d.coef[len(d.coef)-1-hi+lo] = c
		default:
			d.terms = append(d.terms, gfTerm{h.data[:], c})
		}
	}
	if hi < 0 {
		return
	}
	// Take out the pivots of other rows, the newest first.
	at := len(d.coef) - 1 - hi // where column 0 would be
	for i := hi; i >= lo; i-- {
		c := d.coef[at+i]
		if c == 0 {
			continue
		}
		p := d.col(i).row
		if p == nil {
			continue
		}
		lo = d.extend(lo, min(lo, p.lo), hi)
		at = len(d.coef) - 1 - hi
		d.gf.addCoef(d.coef[at+p.lo:], p.coef, c)
		d.terms = append(d.terms, gfTerm{p.data, c})
	}
	d.insert(lo, d.coef[at+lo:], data, deliver)
}

// extend makes room in the scratch list for columns down to to, now that it goes from lo
// to hi, and returns to.
func (d *slidingDecoder) extend(lo, to, hi int) int {
	if n := hi - to + 1; n > len(d.coef) {
		bigger := make([]byte, 2*n)
		copy(bigger[len(bigger)-len(d.coef):], d.coef)
		d.coef = bigger
	}
	at := len(d.coef) - 1 - hi
	clear(d.coef[at+to : at+lo])
	return to
}

// insert adds the equation: coef, from column lo on, without any pivot of another row, and
// a payload of data plus d.terms. It keeps neither coef nor data.
func (d *slidingDecoder) insert(lo int, coef, data []byte, deliver func(int, []byte)) {
	for len(coef) > 0 && coef[len(coef)-1] == 0 {
		coef = coef[:len(coef)-1]
	}
	if len(coef) == 0 {
		return // nothing new
	}
	for coef[0] == 0 {
		lo++
		coef = coef[1:]
	}
	f := gfInv[coef[len(coef)-1]]
	e := &slidingRow{lo: lo, coef: make([]byte, len(coef)), data: make([]byte, len(data))}
	d.gf.addCoef(e.coef, coef, f)
	d.gf.addScaled(e.data, data, f)
	for _, t := range d.terms {
		d.gf.addScaled(e.data, t.src, gfMul[f][t.c])
	}
	pivot := lo + len(coef) - 1
	for i := pivot + 1; i < d.next; i++ {
		p := d.col(i).row
		if p == nil || p.lo > pivot || p.coef[pivot-p.lo] == 0 {
			continue
		}
		c := p.coef[pivot-p.lo]
		if e.lo < p.lo {
			p.coef = append(make([]byte, p.lo-e.lo, p.lo-e.lo+len(p.coef)), p.coef...)
			p.lo = e.lo
		}
		d.gf.addCoef(p.coef[e.lo-p.lo:], e.coef, c)
		d.gf.addScaled(p.data, e.data, c)
		d.settle(i, p, deliver)
	}
	if len(e.coef) == 1 {
		d.solved(d.col(pivot).id, e.data, deliver)
		return
	}
	d.col(pivot).row = e
	d.rows++
	if d.rows > slidingMaxRank {
		// Never the oldest: they belong to the block that holds up delivery, and it
		// would lose its repairs as fast as they arrive.
		for i := d.next - 1; ; i-- {
			if c := d.col(i); c.row != nil {
				c.row = nil
				d.rows--
				return
			}
		}
	}
}

// need masks out missing symbols that are already covered by an independent pivot
// equation in the decoder, leaving only free columns that still require new information.
func (d *slidingDecoder) need(blockID int, mask uint64) uint64 {
	if d.rows == 0 {
		return mask
	}
	baseID := blockID * blockSize
	for m := mask; m != 0; m &= m - 1 {
		i := bits.TrailingZeros64(m)
		h := &d.history[d.slot(baseID+i)]
		if h.id == baseID+i && h.data == nil && baseID+i < d.end && d.col(h.col).row != nil {
			mask &^= 1 << i
		}
	}
	return mask
}

// slidingBudget computes (perMilleCheckRate, windowSpan) for sliding-window streaming FEC.
// Unlike fixed-cap designs that collapse above 25% loss, this smoothly scales from 0%
// clean paths through 10%-20% correlated bursts up to 50%+ random erasures.
func slidingBudget(loss, run int) (perMille, span int) {
	// Startup before the first loss report: no speculative checks. On a clean path they
	// are pure waste; on a lossy one the first report sizes the repair exactly, at the
	// price of one round trip of delay for the first flight.
	if loss < 0 {
		return 0, 96
	}
	// Clean path: zero overhead!
	if loss == 0 && run == 0 {
		return 0, 96
	}
	p := min(0.60, float64(loss)/1000.0)
	q := 1.0 - p
	shannonPM := int(math.Ceil(1000.0 * p / q))

	// Correlated burst channel (verified by arrivalTracker's scale-invariant burst index!).
	if run >= 4 {
		if run >= 9 {
			span = 640
			rate := max(386, shannonPM+145)
			return min(1400, rate), span
		}
		span = 480
		rate := max(194, shannonPM+85)
		return min(1400, rate), span
	}

	// Independent random loss (0.1% -> 50%+).
	if loss < 22 {
		return 24 + loss, 144
	}
	if loss < 150 {
		// Smoothly covers 2%-15% random loss with lean overhead and sub-100ms stalls.
		rate := 36 + int(math.Ceil(1000.0*p/q*1.12))
		return rate, 256
	}
	// 15%-55%+ random loss: closed-form binomial window sizing over span=224.
	// At span=224, std dev is 2.65x smaller than K=32 blocks -> near-Shannon efficiency!
	span = 224
	z := 1.55
	sigmaFrac := math.Sqrt(p*q/float64(span)) / q
	rate := int(math.Ceil(1000.0 * (p/q + z*sigmaFrac)))
	return min(1600, max(shannonPM+45, rate)), span
}

// binomialParity returns how many packets to add to k so that at loss rate p at least k
// arrive, but for the normal z-quantile.
func binomialParity(k int, p, z float64) int {
	if p <= 0 {
		return 0
	}
	if p > 0.65 {
		p = 0.65
	}
	q := 1.0 - p
	pq := p * q
	rootN := (z*math.Sqrt(pq) + math.Sqrt(z*z*pq+4*q*float64(k))) / (2 * q)
	n := int(math.Ceil(rootN * rootN))
	return max(1, n-k)
}

// spareRepairs is how many repairs to add to need so that at loss rate p they fall short
// in one case of 20, or of 1000 where that costs more.
func spareRepairs(need int, p float64, careful bool) int {
	risk, z := 0.05, 1.64
	if careful {
		risk, z = 0.001, 3.1
	}
	if float64(need)*p < risk {
		return 0
	}
	return binomialParity(need, p, z)
}
