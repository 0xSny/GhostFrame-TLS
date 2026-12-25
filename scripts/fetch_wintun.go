//go:build ignore

// Downloads official wintun-0.14.1.zip, verifies its SHA-256 checksum,
// extracts wintun/bin/amd64/wintun.dll, verifies the DLL SHA-256, and writes
// the signed DLL directly to the output path (default: dist/wintun.dll).
package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	wintunZipURL      = "https://www.wintun.net/builds/wintun-0.14.1.zip"
	wintunZipSHA256   = "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51"
	wintunDLLPath     = "wintun/bin/amd64/wintun.dll"
	wintunAMD64SHA256 = "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce"
)

func main() {
	outPath := flag.String("out", filepath.Join("dist", "wintun.dll"), "output path for signed amd64 wintun.dll")
	flag.Parse()

	if existing, err := os.ReadFile(*outPath); err == nil {
		sum := sha256.Sum256(existing)
		if strings.EqualFold(hex.EncodeToString(sum[:]), wintunAMD64SHA256) {
			fmt.Printf("wintun.dll already present and verified: %s (%d bytes)\n", *outPath, len(existing))
			return
		}
	}

	client := &http.Client{Timeout: 45 * time.Second}
	resp, err := client.Get(wintunZipURL)
	if err != nil {
		fmt.Fprintf(os.Stderr, "download %s: %v\n", wintunZipURL, err)
		os.Exit(1)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		fmt.Fprintf(os.Stderr, "download %s: HTTP %d\n", wintunZipURL, resp.StatusCode)
		os.Exit(1)
	}
	zipRaw, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		fmt.Fprintf(os.Stderr, "read zip: %v\n", err)
		os.Exit(1)
	}

	sum := sha256.Sum256(zipRaw)
	gotHash := hex.EncodeToString(sum[:])
	if gotHash != wintunZipSHA256 {
		fmt.Fprintf(os.Stderr, "wintun zip sha256 mismatch: got %s want %s\n", gotHash, wintunZipSHA256)
		os.Exit(1)
	}

	zr, err := zip.NewReader(bytes.NewReader(zipRaw), int64(len(zipRaw)))
	if err != nil {
		fmt.Fprintf(os.Stderr, "open zip: %v\n", err)
		os.Exit(1)
	}

	var dllBytes []byte
	for _, f := range zr.File {
		if f.Name == wintunDLLPath {
			rc, oerr := f.Open()
			if oerr != nil {
				fmt.Fprintf(os.Stderr, "open %s: %v\n", f.Name, oerr)
				os.Exit(1)
			}
			dllBytes, err = io.ReadAll(io.LimitReader(rc, 8<<20))
			_ = rc.Close()
			if err != nil {
				fmt.Fprintf(os.Stderr, "read %s: %v\n", f.Name, err)
				os.Exit(1)
			}
			break
		}
	}
	if len(dllBytes) < 1024 || dllBytes[0] != 'M' || dllBytes[1] != 'Z' {
		fmt.Fprintf(os.Stderr, "invalid or missing %s in zip\n", wintunDLLPath)
		os.Exit(1)
	}
	dllSum := sha256.Sum256(dllBytes)
	gotDLLHash := hex.EncodeToString(dllSum[:])
	if !strings.EqualFold(gotDLLHash, wintunAMD64SHA256) {
		fmt.Fprintf(os.Stderr, "wintun.dll sha256 mismatch: got %s want %s\n", gotDLLHash, wintunAMD64SHA256)
		os.Exit(1)
	}

	if err := os.MkdirAll(filepath.Dir(*outPath), 0o755); err != nil {
		fmt.Fprintf(os.Stderr, "mkdir: %v\n", err)
		os.Exit(1)
	}
	if err := os.WriteFile(*outPath, dllBytes, 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "write %s: %v\n", *outPath, err)
		os.Exit(1)
	}
	fmt.Printf("Extracted %s (%d bytes, sha256=%s) -> %s\n", wintunDLLPath, len(dllBytes), gotDLLHash, *outPath)
}
