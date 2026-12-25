package main

import (
	"bytes"
	"testing"
)

func TestPackAndUnpackRoundTrip(t *testing.T) {
	stub := []byte("MZ-FAKE-PE-STUB-BYTES-1234567890")
	entries := []packageEntry{
		{Name: "Kestrel-Max.exe", Data: bytes.Repeat([]byte("GUI"), 1024)},
		{Name: "kestrel-max-core.exe", Data: bytes.Repeat([]byte("CORE"), 2048)},
		{Name: "kestrel-max-svc.exe", Data: bytes.Repeat([]byte("SVC"), 1536)},
		{Name: "wintun.dll", Data: bytes.Repeat([]byte("WINTUN"), 512)},
	}
	pkg, err := packInstallerBytes(stub, entries, "4.2.18")
	if err != nil {
		t.Fatalf("packInstallerBytes failed: %v", err)
	}

	gotStub, tr, gotEntries, err := unpackAndVerify(pkg)
	if err != nil {
		t.Fatalf("unpackAndVerify failed: %v", err)
	}
	if !bytes.Equal(gotStub, stub) {
		t.Fatalf("stub mismatch: got %d bytes, want %d bytes", len(gotStub), len(stub))
	}
	if tr.Version != "4.2.18" {
		t.Fatalf("version mismatch: got %q, want %q", tr.Version, "4.2.18")
	}
	if len(gotEntries) != len(entries) {
		t.Fatalf("entry count mismatch: got %d, want %d", len(gotEntries), len(entries))
	}
	for i := range entries {
		if gotEntries[i].Name != entries[i].Name {
			t.Fatalf("entry[%d] name = %q, want %q", i, gotEntries[i].Name, entries[i].Name)
		}
		if !bytes.Equal(gotEntries[i].Data, entries[i].Data) {
			t.Fatalf("entry[%d] data mismatch", i)
		}
	}
}

func TestUnpackRejectsTamperedPayload(t *testing.T) {
	stub := []byte("MZ-STUB")
	entries := []packageEntry{
		{Name: "Kestrel-Max.exe", Data: []byte("hello-kestrel-max")},
	}
	pkg, err := packInstallerBytes(stub, entries, "4.2.18")
	if err != nil {
		t.Fatalf("packInstallerBytes failed: %v", err)
	}
	// Flip one byte in the compressed payload (right after stub).
	pkg[len(stub)+2] ^= 0xFF
	if _, _, _, err := unpackAndVerify(pkg); err == nil {
		t.Fatalf("expected error on tampered payload, got nil")
	}
}
