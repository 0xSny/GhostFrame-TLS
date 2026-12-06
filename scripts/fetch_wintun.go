//go:build ignore

// Downloads official wintun-0.14.1.zip, verifies its SHA-256 checksum,
// extracts wintun/bin/amd64/wintun.dll, and writes zlib-compressed payload
// to internal/wintun/wintun_amd64.zlib for -tags wintun_embed builds.
package main

import (
	"archive/zip"
	"bytes"
	"compress/zlib"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

const (
	wintunZipURL    = "https://www.wintun.net/builds/wintun-0.14.1.zip"
	wintunZipSHA256 = "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51"
	wintunDLLPath   = "wintun/bin/amd64/wintun.dll"
)

func main() {
	outPath := filepath.Join("internal", "wintun", "wintun_amd64.zlib")
	if info, err := os.Stat(outPath); err == nil && info.Size() > 100*1024 {
		fmt.Printf("wintun payload already present: %s (%d bytes)\n", outPath, info.Size())
		return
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

	var comp bytes.Buffer
	zw, err := zlib.NewWriterLevel(&comp, zlib.BestCompression)
	if err != nil {
		fmt.Fprintf(os.Stderr, "zlib init: %v\n", err)
		os.Exit(1)
	}
	if _, err := zw.Write(dllBytes); err != nil {
		fmt.Fprintf(os.Stderr, "zlib write: %v\n", err)
		os.Exit(1)
	}
	if err := zw.Close(); err != nil {
		fmt.Fprintf(os.Stderr, "zlib close: %v\n", err)
		os.Exit(1)
	}

	if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
		fmt.Fprintf(os.Stderr, "mkdir: %v\n", err)
		os.Exit(1)
	}
	if err := os.WriteFile(outPath, comp.Bytes(), 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "write %s: %v\n", outPath, err)
		os.Exit(1)
	}
	fmt.Printf("Extracted %s (%d bytes, sha256=%x) -> %s (%d bytes)\n",
		wintunDLLPath, len(dllBytes), dllSum, outPath, comp.Len())
}
