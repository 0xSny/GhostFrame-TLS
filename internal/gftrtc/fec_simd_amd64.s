//go:build amd64 && !purego

#include "textflag.h"

// func gfMulAddAVX2(dst, src *byte, n int, loTbl, hiTbl *byte)
// Computes dst[i] ^= loTbl[src[i]&0x0f] ^ hiTbl[src[i]>>4] for n bytes (n >= 32, multiple of 32).
TEXT ·gfMulAddAVX2(SB), NOSPLIT, $0-40
	MOVQ dst+0(FP), DI
	MOVQ src+8(FP), SI
	MOVQ n+16(FP), CX
	MOVQ loTbl+24(FP), R8
	MOVQ hiTbl+32(FP), R9

	CMPQ CX, $32
	JL   done

	VBROADCASTI128 (R8), Y0
	VBROADCASTI128 (R9), Y1
	MOVQ           $0x0f0f0f0f0f0f0f0f, AX
	MOVQ           AX, X2
	VPBROADCASTQ   X2, Y2

loop:
	VMOVDQU (SI), Y3
	VPAND   Y2, Y3, Y4
	VPSRLW  $4, Y3, Y5
	VPAND   Y2, Y5, Y5
	VPSHUFB Y4, Y0, Y4
	VPSHUFB Y5, Y1, Y5
	VPXOR   Y4, Y5, Y4
	VMOVDQU (DI), Y6
	VPXOR   Y4, Y6, Y6
	VMOVDQU Y6, (DI)

	ADDQ $32, SI
	ADDQ $32, DI
	SUBQ $32, CX
	CMPQ CX, $32
	JGE  loop

done:
	VZEROUPPER
	RET

// func gfScaleAVX2(dst *byte, n int, loTbl, hiTbl *byte)
// Computes dst[i] = loTbl[dst[i]&0x0f] ^ hiTbl[dst[i]>>4] for n bytes (n >= 32, multiple of 32).
TEXT ·gfScaleAVX2(SB), NOSPLIT, $0-32
	MOVQ dst+0(FP), DI
	MOVQ n+8(FP), CX
	MOVQ loTbl+16(FP), R8
	MOVQ hiTbl+24(FP), R9

	CMPQ CX, $32
	JL   done

	VBROADCASTI128 (R8), Y0
	VBROADCASTI128 (R9), Y1
	MOVQ           $0x0f0f0f0f0f0f0f0f, AX
	MOVQ           AX, X2
	VPBROADCASTQ   X2, Y2

loop:
	VMOVDQU (DI), Y3
	VPAND   Y2, Y3, Y4
	VPSRLW  $4, Y3, Y5
	VPAND   Y2, Y5, Y5
	VPSHUFB Y4, Y0, Y4
	VPSHUFB Y5, Y1, Y5
	VPXOR   Y4, Y5, Y4
	VMOVDQU Y4, (DI)

	ADDQ $32, DI
	SUBQ $32, CX
	CMPQ CX, $32
	JGE  loop

done:
	VZEROUPPER
	RET

// func gfMulAddSSSE3(dst, src *byte, n int, loTbl, hiTbl *byte)
// Computes dst[i] ^= loTbl[src[i]&0x0f] ^ hiTbl[src[i]>>4] for n bytes (n >= 16, multiple of 16).
TEXT ·gfMulAddSSSE3(SB), NOSPLIT, $0-40
	MOVQ dst+0(FP), DI
	MOVQ src+8(FP), SI
	MOVQ n+16(FP), CX
	MOVQ loTbl+24(FP), R8
	MOVQ hiTbl+32(FP), R9

	CMPQ CX, $16
	JL   done

	MOVOU      (R8), X0
	MOVOU      (R9), X1
	MOVQ       $0x0f0f0f0f0f0f0f0f, AX
	MOVQ       AX, X2
	PUNPCKLQDQ X2, X2

loop:
	MOVOU  (SI), X3
	MOVOU  X3, X4
	PAND   X2, X4
	PSRLW  $4, X3
	PAND   X2, X3
	MOVOU  X0, X5
	PSHUFB X4, X5
	MOVOU  X1, X6
	PSHUFB X3, X6
	PXOR   X6, X5
	MOVOU  (DI), X7
	PXOR   X5, X7
	MOVOU  X7, (DI)

	ADDQ $16, SI
	ADDQ $16, DI
	SUBQ $16, CX
	CMPQ CX, $16
	JGE  loop

done:
	RET

// func gfScaleSSSE3(dst *byte, n int, loTbl, hiTbl *byte)
// Computes dst[i] = loTbl[dst[i]&0x0f] ^ hiTbl[dst[i]>>4] for n bytes (n >= 16, multiple of 16).
TEXT ·gfScaleSSSE3(SB), NOSPLIT, $0-32
	MOVQ dst+0(FP), DI
	MOVQ n+8(FP), CX
	MOVQ loTbl+16(FP), R8
	MOVQ hiTbl+24(FP), R9

	CMPQ CX, $16
	JL   done

	MOVOU      (R8), X0
	MOVOU      (R9), X1
	MOVQ       $0x0f0f0f0f0f0f0f0f, AX
	MOVQ       AX, X2
	PUNPCKLQDQ X2, X2

loop:
	MOVOU  (DI), X3
	MOVOU  X3, X4
	PAND   X2, X4
	PSRLW  $4, X3
	PAND   X2, X3
	MOVOU  X0, X5
	PSHUFB X4, X5
	MOVOU  X1, X6
	PSHUFB X3, X6
	PXOR   X6, X5
	MOVOU  X5, (DI)

	ADDQ $16, DI
	SUBQ $16, CX
	CMPQ CX, $16
	JGE  loop

done:
	RET
