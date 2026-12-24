package gftrtc

import (
	"bytes"
	"testing"
)

func TestGFSIMDEquivalenceAllCoeffsAndLengths(t *testing.T) {
	lengths := []int{0, 1, 2, 7, 8, 15, 16, 17, 31, 32, 33, 47, 48, 63, 64, 65, 127, 128, 1316, 1318}
	t.Logf("active FEC kernel: %s", FECKernelName())

	for _, n := range lengths {
		src := make([]byte, n)
		baseDst := make([]byte, n)
		for i := range src {
			src[i] = byte((i*73 + 19) & 0xff)
			baseDst[i] = byte((i*41 + 7) & 0xff)
		}

		for c := 0; c < 256; c++ {
			coeff := byte(c)

			wantAdd := append([]byte(nil), baseDst...)
			if coeff == 1 {
				xorBytes64(wantAdd, src)
			} else if coeff != 0 {
				gfMulAddScalar(wantAdd, src, coeff)
			}
			gotAdd := append([]byte(nil), baseDst...)
			gfMulAdd(gotAdd, src, coeff)
			if !bytes.Equal(gotAdd, wantAdd) {
				t.Fatalf("gfMulAdd mismatch len=%d coeff=0x%02x kernel=%s", n, coeff, FECKernelName())
			}

			wantScale := append([]byte(nil), baseDst...)
			if coeff == 0 {
				clear(wantScale)
			} else if coeff != 1 {
				gfScaleScalar(wantScale, coeff)
			}
			gotScale := append([]byte(nil), baseDst...)
			gfScale(gotScale, coeff)
			if !bytes.Equal(gotScale, wantScale) {
				t.Fatalf("gfScale mismatch len=%d coeff=0x%02x kernel=%s", n, coeff, FECKernelName())
			}
		}
	}
}

func BenchmarkGFMulAdd1316_SIMD(b *testing.B) {
	dst := make([]byte, 1316)
	src := make([]byte, 1316)
	for i := range src {
		src[i] = byte(i * 31)
	}
	b.SetBytes(1316)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		gfMulAdd(dst, src, 0x57)
	}
}

func BenchmarkGFMulAdd1316_Scalar(b *testing.B) {
	dst := make([]byte, 1316)
	src := make([]byte, 1316)
	for i := range src {
		src[i] = byte(i * 31)
	}
	b.SetBytes(1316)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		gfMulAddScalar(dst, src, 0x57)
	}
}

func BenchmarkGFScale1316_SIMD(b *testing.B) {
	dst := make([]byte, 1316)
	for i := range dst {
		dst[i] = byte(i * 17)
	}
	b.SetBytes(1316)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		gfScale(dst, 0xA3)
	}
}

func BenchmarkGFScale1316_Scalar(b *testing.B) {
	dst := make([]byte, 1316)
	for i := range dst {
		dst[i] = byte(i * 17)
	}
	b.SetBytes(1316)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		gfScaleScalar(dst, 0xA3)
	}
}
