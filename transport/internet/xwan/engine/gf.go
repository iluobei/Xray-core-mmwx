package xwan

import "github.com/klauspost/reedsolomon"

var gfMul, gfInv = initGFTables()

// GF(256) with primitive polynomial x^8 + x^4 + x^3 + x^2 + 1 (0x11d).
func initGFTables() ([256][256]byte, [256]byte) {
	var p [256][256]byte
	var inv [256]byte
	for a := 1; a < 256; a++ {
		for b := 1; b < 256; b++ {
			x, y := a, b
			var v byte
			for y != 0 {
				if y&1 != 0 {
					v ^= byte(x)
				}
				y >>= 1
				x <<= 1
				if x >= 256 {
					x ^= 0x11d
				}
			}
			p[a][b] = v
			if v == 1 {
				inv[a] = byte(b)
			}
		}
	}
	return p, inv
}

// gfAddScaled computes dst[i] ^= c*src[i] with tables: for short coefficient lists, and
// the reference the SIMD path is tested against.
func gfAddScaled(dst, src []byte, c byte) {
	dst = dst[:len(src)]
	tbl := &gfMul[c]
	for i, x := range src {
		dst[i] ^= tbl[x]
	}
}

// gfSIMD reaches reedsolomon's assembly (AVX2, SSSE3, NEON; tables elsewhere) for
// dst ^= c*src: the only parity row of this encoder is 1, 2, ... 255, so data shard c-1
// is multiplied by c. Both packages use the polynomial 0x11d.
var gfSIMD = func() reedsolomon.Encoder {
	row := make([]byte, 255)
	for i := range row {
		row[i] = byte(i + 1)
	}
	enc, err := reedsolomon.New(255, 1, reedsolomon.WithCustomMatrix([][]byte{row}),
		reedsolomon.WithMaxGoroutines(1), reedsolomon.WithInversionCache(false))
	if err != nil {
		panic(err)
	}
	return enc
}()

// gfKernel holds the one-element slice list EncodeIdx takes. It escapes, so a list per
// call would be an allocation per symbol. Not for concurrent use.
type gfKernel struct{ out [1][]byte }

// addScaled computes dst ^= c*src.
func (k *gfKernel) addScaled(dst, src []byte, c byte) {
	if c == 0 || len(src) == 0 {
		return
	}
	k.out[0] = dst[:len(src)]
	_ = gfSIMD.EncodeIdx(src, int(c)-1, k.out[:])
}

// addCoef is addScaled for coefficient lists, most of which are too short for a call into
// the encoder to pay.
func (k *gfKernel) addCoef(dst, src []byte, c byte) {
	if len(src) < 48 {
		gfAddScaled(dst, src, c)
		return
	}
	k.addScaled(dst, src, c)
}
