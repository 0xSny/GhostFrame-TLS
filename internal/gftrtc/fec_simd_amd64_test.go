//go:build amd64 && !purego

package gftrtc

import (
	"bytes"
	"testing"
)

func TestGFSSSE3DirectEquivalence(t *testing.T) {
	if !hasSSSE3 {
		t.Skip("CPU lacks SSSE3")
	}
	for _, n := range []int{16, 32, 48, 1296, 1312} {
		src := make([]byte, n)
		baseDst := make([]byte, n)
		for i := range src {
			src[i] = byte((i*53 + 11) & 0xff)
			baseDst[i] = byte((i*29 + 3) & 0xff)
		}
		for c := 1; c < 256; c++ {
			coeff := byte(c)
			wantAdd := append([]byte(nil), baseDst...)
			gfMulAddScalar(wantAdd, src, coeff)
			gotAdd := append([]byte(nil), baseDst...)
			gfMulAddSSSE3(&gotAdd[0], &src[0], n, &gfLowTable[coeff][0], &gfHighTable[coeff][0])
			if !bytes.Equal(gotAdd, wantAdd) {
				t.Fatalf("SSSE3 gfMulAdd mismatch len=%d coeff=0x%02x", n, coeff)
			}

			wantScale := append([]byte(nil), baseDst...)
			gfScaleScalar(wantScale, coeff)
			gotScale := append([]byte(nil), baseDst...)
			gfScaleSSSE3(&gotScale[0], n, &gfLowTable[coeff][0], &gfHighTable[coeff][0])
			if !bytes.Equal(gotScale, wantScale) {
				t.Fatalf("SSSE3 gfScale mismatch len=%d coeff=0x%02x", n, coeff)
			}
		}
	}
}
