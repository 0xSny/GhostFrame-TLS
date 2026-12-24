//go:build arm64 && !purego

#include "textflag.h"

// func gfMulAddNEON(dst, src *byte, n int, loTbl, hiTbl *byte)
// Computes dst[i] ^= loTbl[src[i]&0x0f] ^ hiTbl[src[i]>>4] for n bytes (n >= 16, multiple of 16).
TEXT ·gfMulAddNEON(SB), NOSPLIT, $0-40
	MOVD dst+0(FP), R0
	MOVD src+8(FP), R1
	MOVD n+16(FP), R2
	MOVD loTbl+24(FP), R3
	MOVD hiTbl+32(FP), R4

	CMP $16, R2
	BLT done

	VLD1  (R3), [V0.B16]
	VLD1  (R4), [V1.B16]
	VMOVI $0x0f, V2.B16

loop:
	VLD1.P 16(R1), [V3.B16]
	VAND   V2.B16, V3.B16, V4.B16
	VUSHR  $4, V3.B16, V5.B16
	VTBL   V4.B16, [V0.B16], V4.B16
	VTBL   V5.B16, [V1.B16], V5.B16
	VEOR   V4.B16, V5.B16, V4.B16
	VLD1   (R0), [V6.B16]
	VEOR   V4.B16, V6.B16, V6.B16
	VST1.P [V6.B16], 16(R0)

	SUB $16, R2, R2
	CMP $16, R2
	BGE loop

done:
	RET

// func gfScaleNEON(dst *byte, n int, loTbl, hiTbl *byte)
// Computes dst[i] = loTbl[dst[i]&0x0f] ^ hiTbl[dst[i]>>4] for n bytes (n >= 16, multiple of 16).
TEXT ·gfScaleNEON(SB), NOSPLIT, $0-32
	MOVD dst+0(FP), R0
	MOVD n+8(FP), R2
	MOVD loTbl+16(FP), R3
	MOVD hiTbl+24(FP), R4

	CMP $16, R2
	BLT done

	VLD1  (R3), [V0.B16]
	VLD1  (R4), [V1.B16]
	VMOVI $0x0f, V2.B16

loop:
	VLD1   (R0), [V3.B16]
	VAND   V2.B16, V3.B16, V4.B16
	VUSHR  $4, V3.B16, V5.B16
	VTBL   V4.B16, [V0.B16], V4.B16
	VTBL   V5.B16, [V1.B16], V5.B16
	VEOR   V4.B16, V5.B16, V4.B16
	VST1.P [V4.B16], 16(R0)

	SUB $16, R2, R2
	CMP $16, R2
	BGE loop

done:
	RET
