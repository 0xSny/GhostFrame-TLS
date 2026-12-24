package gftrtc

const (
	fecRLCParityFlag uint8 = 0x80
	fecMaxR                = 6
	fecMaxTotalR           = 12    // rows 0..5 first-shot RLC, rows 6..11 on-demand HARQ fresh repairs
	gfPoly                 = 0x11D // x^8 + x^4 + x^3 + x^2 + 1
)

var (
	gfMulTable  [256][256]byte
	gfInvTable  [256]byte
	gfLowTable  [256][16]byte
	gfHighTable [256][16]byte
	cauchyCoeff [fecMaxTotalR][fecMaxK]byte
)

func gfMulSlow(a, b byte) byte {
	var p byte
	for i := 0; i < 8; i++ {
		if b&1 != 0 {
			p ^= a
		}
		hi := a & 0x80
		a <<= 1
		if hi != 0 {
			a ^= byte(gfPoly & 0xFF)
		}
		b >>= 1
	}
	return p
}

func init() {
	for a := 0; a < 256; a++ {
		for b := 0; b < 256; b++ {
			gfMulTable[a][b] = gfMulSlow(byte(a), byte(b))
		}
		for n := 0; n < 16; n++ {
			gfLowTable[a][n] = gfMulTable[a][n]
			gfHighTable[a][n] = gfMulTable[a][n<<4]
		}
	}
	// Compute multiplicative inverses via Fermat's little theorem: a^-1 = a^254 in GF(256).
	for a := 1; a < 256; a++ {
		r := byte(1)
		base := byte(a)
		exp := 254
		for exp > 0 {
			if exp&1 != 0 {
				r = gfMulTable[r][base]
			}
			base = gfMulTable[base][base]
			exp >>= 1
		}
		gfInvTable[a] = r
	}
	// Column-scaled Cauchy matrix:
	//   cauchyCoeff[i][j] = (x_0 ^ y_j) / (x_i ^ y_j)
	// Row 0 is strictly all 1s (pure XOR fast path).
	// Rows 0..5 use x_i = 0..5 and y_j = 6..17 (byte-identical with legacy FlagRLCFEC peers).
	// HARQ rows 6..11 use x_i = 18..23 (strictly disjoint from y_j), preserving full 12x12 MDS invertibility.
	for i := 0; i < fecMaxTotalR; i++ {
		xi := byte(i)
		if i >= fecMaxR {
			xi = byte(fecMaxR + fecMaxK + (i - fecMaxR))
		}
		for j := 0; j < fecMaxK; j++ {
			yj := byte(fecMaxR + j)
			num := byte(0) ^ yj
			den := xi ^ yj
			cauchyCoeff[i][j] = gfMulTable[num][gfInvTable[den]]
		}
	}
}

// gfMulAdd computes dst[i] ^= coeff * src[i] in GF(256).
func gfMulAdd(dst, src []byte, coeff byte) {
	if coeff == 0 || len(src) == 0 {
		return
	}
	if coeff == 1 {
		xorBytes64(dst, src)
		return
	}
	gfMulAddArch(dst, src, coeff)
}

func gfMulAddScalar(dst, src []byte, coeff byte) {
	row := &gfMulTable[coeff]
	n := len(src)
	i := 0
	for ; i+8 <= n; i += 8 {
		dst[i] ^= row[src[i]]
		dst[i+1] ^= row[src[i+1]]
		dst[i+2] ^= row[src[i+2]]
		dst[i+3] ^= row[src[i+3]]
		dst[i+4] ^= row[src[i+4]]
		dst[i+5] ^= row[src[i+5]]
		dst[i+6] ^= row[src[i+6]]
		dst[i+7] ^= row[src[i+7]]
	}
	for ; i < n; i++ {
		dst[i] ^= row[src[i]]
	}
}

// gfScale computes dst[i] = coeff * dst[i] in GF(256).
func gfScale(dst []byte, coeff byte) {
	if coeff == 1 || len(dst) == 0 {
		return
	}
	if coeff == 0 {
		clear(dst)
		return
	}
	gfScaleArch(dst, coeff)
}

func gfScaleScalar(dst []byte, coeff byte) {
	row := &gfMulTable[coeff]
	n := len(dst)
	i := 0
	for ; i+8 <= n; i += 8 {
		dst[i] = row[dst[i]]
		dst[i+1] = row[dst[i+1]]
		dst[i+2] = row[dst[i+2]]
		dst[i+3] = row[dst[i+3]]
		dst[i+4] = row[dst[i+4]]
		dst[i+5] = row[dst[i+5]]
		dst[i+6] = row[dst[i+6]]
		dst[i+7] = row[dst[i+7]]
	}
	for ; i < n; i++ {
		dst[i] = row[dst[i]]
	}
}

// SelectRLCFECParams chooses (k, r) for GF(256) multi-repair Cauchy-MDS FEC from the live loss rate.
// Returns (0, 0) on clean paths to keep overhead at zero.
func SelectRLCFECParams(lossRate float64, interactiveUDP bool) (k uint8, r uint8) {
	if (!interactiveUDP && lossRate < 0.008) || (interactiveUDP && lossRate < 0.002) {
		return 0, 0
	}
	k = 10
	target := 0.004
	if interactiveUDP {
		k = 8
		target = 0.0015
	} else if lossRate >= 0.15 {
		k = 8
	}

	pEff := lossRate * 1.15
	if pEff > 0.45 {
		pEff = 0.45
	}

	for cand := 1; cand <= fecMaxR; cand++ {
		if rlcResidualLoss(int(k), cand, pEff) <= target {
			return k, uint8(cand)
		}
	}
	return k, fecMaxR
}

// rlcResidualLoss computes the expected fraction of unrecovered packets for an (n=k+r, k) MDS block
// under independent packet loss probability p:
//
//	residual = (1/n) * sum_{i=r+1..n} i * C(n, i) * p^i * (1-p)^(n-i)
func rlcResidualLoss(k, r int, p float64) float64 {
	n := k + r
	if n <= 0 || p <= 0 {
		return 0
	}
	if p >= 1 {
		return 1
	}
	q := 1.0 - p
	ratio := p / q
	term := 1.0
	for i := 0; i < n; i++ {
		term *= q
	}
	var sum float64
	for i := 1; i <= n; i++ {
		term *= float64(n-i+1) / float64(i) * ratio
		if i > r {
			sum += float64(i) * term
		}
	}
	return sum / float64(n)
}
