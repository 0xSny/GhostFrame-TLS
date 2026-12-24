//go:build amd64 && !purego

package gftrtc

import "golang.org/x/sys/cpu"

var (
	hasAVX2  = cpu.X86.HasAVX2
	hasSSSE3 = cpu.X86.HasSSSE3
)

//go:noescape
func gfMulAddAVX2(dst, src *byte, n int, loTbl, hiTbl *byte)

//go:noescape
func gfScaleAVX2(dst *byte, n int, loTbl, hiTbl *byte)

//go:noescape
func gfMulAddSSSE3(dst, src *byte, n int, loTbl, hiTbl *byte)

//go:noescape
func gfScaleSSSE3(dst *byte, n int, loTbl, hiTbl *byte)

// FECKernelName returns the active GF(256) RLC-FEC arithmetic backend name.
func FECKernelName() string {
	if hasAVX2 {
		return "avx2"
	}
	if hasSSSE3 {
		return "ssse3"
	}
	return "generic"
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
	if hasAVX2 && n >= 32 {
		vec := n &^ 31
		gfMulAddAVX2(&dst[0], &src[0], vec, lo, hi)
		done = vec
	}
	if hasSSSE3 && n-done >= 16 {
		vec := (n - done) &^ 15
		gfMulAddSSSE3(&dst[done], &src[done], vec, lo, hi)
		done += vec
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
	if hasAVX2 && n >= 32 {
		vec := n &^ 31
		gfScaleAVX2(&dst[0], vec, lo, hi)
		done = vec
	}
	if hasSSSE3 && n-done >= 16 {
		vec := (n - done) &^ 15
		gfScaleSSSE3(&dst[done], vec, lo, hi)
		done += vec
	}
	if done < n {
		gfScaleScalar(dst[done:n], coeff)
	}
}
