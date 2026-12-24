//go:build (!amd64 && !arm64) || purego

package gftrtc

// FECKernelName returns the active GF(256) RLC-FEC arithmetic backend name.
func FECKernelName() string {
	return "generic"
}

func gfMulAddArch(dst, src []byte, coeff byte) {
	gfMulAddScalar(dst, src, coeff)
}

func gfScaleArch(dst []byte, coeff byte) {
	gfScaleScalar(dst, coeff)
}
