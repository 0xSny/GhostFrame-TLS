package gft

import (
	"crypto/rand"
	"testing"
	"time"
)

func TestStegoVerifierClockSkewBucketBoundary(t *testing.T) {
	psk := []byte("0123456789abcdef0123456789abcdef")
	serverNow := time.Unix(300, 0) // exact 30s bucket boundary (bucket 10)
	v := NewStegoVerifier(psk)
	v.nowFn = func() time.Time { return serverNow }

	var cliRand [32]byte
	if _, err := rand.Read(cliRand[:]); err != nil {
		t.Fatal(err)
	}

	// Client skewed -35s (bucket 8, delta -2) and -85s (bucket 7, delta -3)
	for _, skew := range []time.Duration{-35 * time.Second, -85 * time.Second, 85 * time.Second} {
		cliTime := serverNow.Add(skew)
		sid, err := MakeStegoSessionID(psk, cliRand[:], cliTime)
		if err != nil {
			t.Fatalf("MakeStegoSessionID(%v): %v", skew, err)
		}
		if !v.VerifySessionID(sid[:], cliRand[:]) {
			t.Fatalf("expected VerifySessionID to tolerate skew %v across bucket boundary", skew)
		}
		// Replay of the exact same salt must be rejected.
		if v.VerifySessionID(sid[:], cliRand[:]) {
			t.Fatalf("expected replay VerifySessionID(%v) to fail", skew)
		}

		cid, err := MakeStegoQUICCID(psk, cliTime)
		if err != nil {
			t.Fatalf("MakeStegoQUICCID(%v): %v", skew, err)
		}
		if !v.VerifyQUICCID(cid[:]) {
			t.Fatalf("expected VerifyQUICCID to tolerate skew %v across bucket boundary", skew)
		}
		if v.VerifyQUICCID(cid[:]) {
			t.Fatalf("expected replay VerifyQUICCID(%v) to fail", skew)
		}
	}

	// Client skewed +-150s must be rejected.
	for _, badSkew := range []time.Duration{-150 * time.Second, 150 * time.Second} {
		cliTime := serverNow.Add(badSkew)
		sid, err := MakeStegoSessionID(psk, cliRand[:], cliTime)
		if err != nil {
			t.Fatal(err)
		}
		if v.VerifySessionID(sid[:], cliRand[:]) {
			t.Fatalf("expected VerifySessionID to reject excessive skew %v", badSkew)
		}
		cid, err := MakeStegoQUICCID(psk, cliTime)
		if err != nil {
			t.Fatal(err)
		}
		if v.VerifyQUICCID(cid[:]) {
			t.Fatalf("expected VerifyQUICCID to reject excessive skew %v", badSkew)
		}
	}
}
