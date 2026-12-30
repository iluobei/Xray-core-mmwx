package xwan

import (
	"encoding/binary"
	"errors"
	"math/bits"
	"time"
)

// The format is described in DESIGN.md. Every number is big-endian; varints are those of QUIC.
const (
	symbolSize    = 1152 // what fits in a QUIC packet of 1200 bytes, the smallest a path must carry
	blockSize     = 64   // symbols one entry of a report stands for
	maxWindow     = 1 << 16
	engineHeader  = 7
	probeHeader   = 8
	udpHeader     = 9
	reportHeader  = 28
	reportHole    = 10
	maxHoles      = 112
	maxDatagram   = engineHeader + symbolSize
	serialMask    = 1<<26 - 1
	symbolMask    = 1<<24 - 1
	endMask       = 1<<18 - 1
	kindOriginal  = 0x00 // the top two bits of a datagram's first byte
	kindCheck     = 0x40
	kindControl   = 0x80 // a probe from the sender, a report from the receiver
	kindUDP       = 0xc0
	kindRequest   = 0xc1 // a copy of what begins a stream: number, address
	kindMask      = 0xc0
	maxSerial     = 1<<32 - 1<<20 // a connection ends before its numbers go round
	maxSymbol     = 1<<31 - 1<<20 // or no longer fit in an int of 32 bits
	minPad        = 16
	maxPad        = 128
	recordData    = 0
	recordEnd     = 1 // data, the last of its stream
	recordReset   = 2
	maxRecordHead = 8 + 8 + 2
)

var (
	be         = binary.BigEndian
	errFrame   = errors.New("xwan: malformed frame")
	errUsedUp  = errors.New("xwan: connection used up")
	errTooLong = errors.New("xwan: datagram too long")
)

// widen returns the number closest to near whose low bits are those of low.
func widen(low, near, mask int) int {
	half := (mask + 1) / 2
	return near - half + (low-near+half)&mask
}

// putOriginal writes the header of an original: 0, 0, four zeros, serial(26), symbol(24).
func putOriginal(b []byte, serial uint32, id int) {
	be.PutUint32(b, serial&serialMask)
	b[4], b[5], b[6] = byte(id>>16), byte(id>>8), byte(id)
}

// putCheck writes that of a check over the span symbols before end: 0, 1, serial(26), end(18),
// span-1(10), which for a sparse check is span/3+767.
func putCheck(b []byte, serial uint32, end, span int, sparse bool) {
	if sparse {
		span = slidingMaxSpan + span/sparseUnit
	}
	v := uint64(kindCheck)<<48 | uint64(serial&serialMask)<<28 | uint64(end&endMask)<<10 | uint64(span-1)
	be.PutUint32(b, uint32(v>>24))
	b[4], b[5], b[6] = byte(v>>16), byte(v>>8), byte(v)
}

func checkHeader(b []byte, base int) (serial uint32, end, span int, sparse bool) {
	v := uint64(be.Uint32(b))<<24 | uint64(b[4])<<16 | uint64(b[5])<<8 | uint64(b[6])
	serial, end, span = uint32(v>>28)&serialMask, widen(int(v>>10)&endMask, base+maxWindow/2, endMask), int(v&1023)+1
	if sparse = span > slidingMaxSpan; sparse {
		span = (span - slidingMaxSpan) * sparseUnit
	}
	return serial, end, span, sparse
}

// hole tells which symbols of a block are missing.
type hole struct {
	block int
	mask  uint64
}

// report is what the receiver has. Layout, 28 bytes and 10 per hole; zeros may follow:
//
//	[0]     0x80
//	[1]     number of holes
//	[2:4]   ms since the last packet came in
//	[4:8]   base: every symbol before this has arrived
//	[8:12]  high: a symbol before this has arrived, or one is known to have been sent
//	[12:16] the newest serial seen
//	[16:20] when that came in, µs on the receiver's clock
//	[20:24] bytes that have arrived
//	[24:26] loss per mille + 1, 0 while it is not known
//	[26]    how many packets are lost in a row, at most 64
//	[27]    by how many places packets are reordered, at most 255
//	hole:   block - base/64 (2), mask of the missing symbols (8)
type report struct {
	base, high           int
	echo, arrival, total uint32
	quiet                time.Duration
	loss, run, reorder   int
	holes                []hole
}

func (r *report) encode(b []byte, pad int) []byte {
	b = append(b[:0], make([]byte, reportHeader)...)
	b[0], b[1] = kindControl, byte(len(r.holes))
	be.PutUint16(b[2:], uint16(min(65535, max(0, r.quiet.Milliseconds()))))
	be.PutUint32(b[4:], uint32(r.base))
	be.PutUint32(b[8:], uint32(r.high))
	be.PutUint32(b[12:], r.echo)
	be.PutUint32(b[16:], r.arrival)
	be.PutUint32(b[20:], r.total)
	be.PutUint16(b[24:], uint16(r.loss+1))
	b[26], b[27] = byte(min(64, max(0, r.run))), byte(min(255, max(0, r.reorder)))
	for _, h := range r.holes {
		b = be.AppendUint16(b, uint16(h.block-r.base/blockSize))
		b = be.AppendUint64(b, h.mask)
	}
	return append(b, make([]byte, min(pad, maxDatagram-len(b)))...)
}

// parseReport checks a report against what has been sent: symbols before next, and serials up
// to newest.
func parseReport(b []byte, next int, newest uint32) (report, error) {
	return parseReportInto(b, next, newest, nil)
}

// Only one report is processed at a time. Reuse its hole list on the next call.
func parseReportInto(b []byte, next int, newest uint32, buf []hole) (report, error) {
	var r report
	if len(b) < reportHeader || b[1] > maxHoles || len(b) < reportHeader+reportHole*int(b[1]) {
		return r, errFrame
	}
	r = report{
		holes: buf[:0],
		quiet: time.Duration(be.Uint16(b[2:])) * time.Millisecond,
		base:  int(be.Uint32(b[4:])), high: int(be.Uint32(b[8:])),
		echo: be.Uint32(b[12:]), arrival: be.Uint32(b[16:]), total: be.Uint32(b[20:]),
		loss: int(be.Uint16(b[24:])) - 1, run: int(b[26]), reorder: int(b[27]),
	}
	if r.high < r.base || r.high > next || r.echo > newest || r.loss > 1000 || r.run > 64 {
		return r, errFrame
	}
	first := r.base / blockSize
	last := first - 1
	for i := range int(b[1]) {
		p := b[reportHeader+reportHole*i:]
		h := hole{first + int(be.Uint16(p)), be.Uint64(p[2:])}
		if h.block <= last || h.mask == 0 || h.block*blockSize+bits.Len64(h.mask) > r.high {
			return r, errFrame
		}
		last = h.block
		r.holes = append(r.holes, h)
	}
	return r, nil
}

// A symbol holds records, one after the other, and then zeros:
//
//	varint  (stream + 1) << 2 | kind; 0: the rest is zeros
//	varint  offset in the stream, for a reset its error code
//	2 bytes length, then the data; not for a reset
type record struct {
	stream, offset uint64
	kind           int
	data           []byte
}

func appendRecordHead(b []byte, stream uint64, kind int, offset uint64) []byte {
	return appendVarint(appendVarint(b, (stream+1)<<2|uint64(kind)), offset)
}

// nextRecord takes the first record off a symbol. ok is false at its end.
func nextRecord(b []byte) (r record, rest []byte, ok bool, err error) {
	if len(b) == 0 || b[0] == 0 {
		return r, nil, false, nil
	}
	v, n := varint(b)
	if n == 0 || v < 4 {
		return r, nil, false, errFrame
	}
	r.stream, r.kind, b = v>>2-1, int(v&3), b[n:]
	if r.offset, n = varint(b); n == 0 || r.kind > recordReset {
		return r, nil, false, errFrame
	}
	if b = b[n:]; r.kind == recordReset {
		return r, b, true, nil
	}
	if len(b) < 2 || len(b)-2 < int(be.Uint16(b)) {
		return r, nil, false, errFrame
	}
	n = int(be.Uint16(b))
	r.data = b[2 : 2+n : 2+n]
	return r, b[2+n:], true, nil
}

func appendVarint(b []byte, v uint64) []byte {
	switch {
	case v < 1<<6:
		return append(b, byte(v))
	case v < 1<<14:
		return be.AppendUint16(b, uint16(v)|1<<14)
	case v < 1<<30:
		return be.AppendUint32(b, uint32(v)|2<<30)
	}
	return be.AppendUint64(b, v|3<<62)
}

// varint reads one from the front of b. n is its length, 0 if b is too short.
func varint(b []byte) (v uint64, n int) {
	if len(b) == 0 || len(b) < 1<<(b[0]>>6) {
		return 0, 0
	}
	n = 1 << (b[0] >> 6)
	v = uint64(b[0] & 0x3f)
	for _, c := range b[1:n] {
		v = v<<8 | uint64(c)
	}
	return v, n
}
