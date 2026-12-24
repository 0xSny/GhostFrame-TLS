//go:build arm64 && !purego

package gftrtc

//go:noescape
func gfMulAddNEON(dst, src *byte, n int, loTbl, hiTbl *byte)

//go:noescape
func gfScaleNEON(dst *byte, n int, loTbl, hiTbl *byte)

// FECKernelName returns the active GF(256) RLC-FEC arithmetic backend name.
func FECKernelName() string {
	return "neon"
}

func gfMulAddArch(dst, src []byte, coeff byte) {
	n := len(src)
	if len(dst) < n {
		n = len(dst)
	}
	if n == 0 {
		return
	}
	lo := &gfLowTable[coeff][0]
	hi := &gfHighTable[coeff][0]
	done := 0
	if n >= 16 {
		vec := n &^ 15
		gfMulAddNEON(&dst[0], &src[0], vec, lo, hi)
		done = vec
	}
	if done < n {
		gfMulAddScalar(dst[done:n], src[done:n], coeff)
	}
}

func gfScaleArch(dst []byte, coeff byte) {
	n := len(dst)
	if n == 0 {
		return
	}
	lo := &gfLowTable[coeff][0]
	hi := &gfHighTable[coeff][0]
	done := 0
	if n >= 16 {
		vec := n &^ 15
		gfScaleNEON(&dst[0], vec, lo, hi)
		done = vec
	}
	if done < n {
		gfScaleScalar(dst[done:n], coeff)
	}
}
