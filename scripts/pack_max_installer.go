package main

import (
	"bytes"
	"compress/zlib"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const (
	archiveMagic = "KSLA"
	trailerMagic = "KSLMPKG1"
	trailerSize  = 72
)

type packageEntry struct {
	Name   string
	Data   []byte
	SHA256 [32]byte
}

type trailerFooter struct {
	StubLen       uint64
	PayloadLen    uint64
	PayloadSHA256 [32]byte
	Version       string
}

func buildArchiveAndCompress(entries []packageEntry) ([]byte, [32]byte, error) {
	var raw bytes.Buffer
	raw.WriteString(archiveMagic)
	if err := binary.Write(&raw, binary.LittleEndian, uint32(len(entries))); err != nil {
		return nil, [32]byte{}, err
	}
	for _, ent := range entries {
		nameBytes := []byte(ent.Name)
		if len(nameBytes) == 0 || len(nameBytes) > 0xFFFF {
			return nil, [32]byte{}, fmt.Errorf("invalid entry name length for %q", ent.Name)
		}
		if err := binary.Write(&raw, binary.LittleEndian, uint16(len(nameBytes))); err != nil {
			return nil, [32]byte{}, err
		}
		raw.Write(nameBytes)
		if err := binary.Write(&raw, binary.LittleEndian, uint64(len(ent.Data))); err != nil {
			return nil, [32]byte{}, err
		}
		sum := sha256.Sum256(ent.Data)
		raw.Write(sum[:])
		raw.Write(ent.Data)
	}

	var compressed bytes.Buffer
	zw, err := zlib.NewWriterLevel(&compressed, zlib.BestCompression)
	if err != nil {
		return nil, [32]byte{}, err
	}
	if _, err := zw.Write(raw.Bytes()); err != nil {
		_ = zw.Close()
		return nil, [32]byte{}, err
	}
	if err := zw.Close(); err != nil {
		return nil, [32]byte{}, err
	}
	payload := compressed.Bytes()
	payloadSum := sha256.Sum256(payload)
	return payload, payloadSum, nil
}

func encodeTrailer(t trailerFooter) [trailerSize]byte {
	var buf [trailerSize]byte
	copy(buf[0:8], trailerMagic)
	binary.LittleEndian.PutUint64(buf[8:16], t.StubLen)
	binary.LittleEndian.PutUint64(buf[16:24], t.PayloadLen)
	copy(buf[24:56], t.PayloadSHA256[:])
	ver := strings.TrimSpace(t.Version)
	if len(ver) > 16 {
		ver = ver[:16]
	}
	copy(buf[56:72], ver)
	return buf
}

func packInstallerBytes(stub []byte, entries []packageEntry, version string) ([]byte, error) {
	if len(stub) == 0 {
		return nil, errors.New("stub binary is empty")
	}
	payload, payloadSum, err := buildArchiveAndCompress(entries)
	if err != nil {
		return nil, err
	}
	footer := encodeTrailer(trailerFooter{
		StubLen:       uint64(len(stub)),
		PayloadLen:    uint64(len(payload)),
		PayloadSHA256: payloadSum,
		Version:       version,
	})
	out := make([]byte, 0, len(stub)+len(payload)+trailerSize)
	out = append(out, stub...)
	out = append(out, payload...)
	out = append(out, footer[:]...)
	return out, nil
}

func unpackAndVerify(pkg []byte) (stub []byte, trailer trailerFooter, entries []packageEntry, err error) {
	if len(pkg) < trailerSize {
		return nil, trailerFooter{}, nil, errors.New("package smaller than trailer")
	}
	ftr := pkg[len(pkg)-trailerSize:]
	if string(ftr[0:8]) != trailerMagic {
		return nil, trailerFooter{}, nil, errors.New("missing trailer magic")
	}
	trailer.StubLen = binary.LittleEndian.Uint64(ftr[8:16])
	trailer.PayloadLen = binary.LittleEndian.Uint64(ftr[16:24])
	copy(trailer.PayloadSHA256[:], ftr[24:56])
	trailer.Version = strings.TrimRight(string(ftr[56:72]), "\x00")

	if trailer.StubLen+trailer.PayloadLen+trailerSize != uint64(len(pkg)) {
		return nil, trailerFooter{}, nil, fmt.Errorf("size mismatch: stub(%d)+payload(%d)+72 != total(%d)",
			trailer.StubLen, trailer.PayloadLen, len(pkg))
	}
	stub = pkg[:trailer.StubLen]
	payload := pkg[trailer.StubLen : trailer.StubLen+trailer.PayloadLen]
	if sha256.Sum256(payload) != trailer.PayloadSHA256 {
		return nil, trailerFooter{}, nil, errors.New("payload sha256 mismatch")
	}

	zr, err := zlib.NewReader(bytes.NewReader(payload))
	if err != nil {
		return nil, trailerFooter{}, nil, err
	}
	defer zr.Close()
	raw, err := io.ReadAll(zr)
	if err != nil {
		return nil, trailerFooter{}, nil, err
	}
	r := bytes.NewReader(raw)
	var magic [4]byte
	if _, err := io.ReadFull(r, magic[:]); err != nil {
		return nil, trailerFooter{}, nil, err
	}
	if string(magic[:]) != archiveMagic {
		return nil, trailerFooter{}, nil, errors.New("invalid archive magic")
	}
	var count uint32
	if err := binary.Read(r, binary.LittleEndian, &count); err != nil {
		return nil, trailerFooter{}, nil, err
	}
	entries = make([]packageEntry, 0, count)
	for i := uint32(0); i < count; i++ {
		var nameLen uint16
		if err := binary.Read(r, binary.LittleEndian, &nameLen); err != nil {
			return nil, trailerFooter{}, nil, err
		}
		nameBuf := make([]byte, nameLen)
		if _, err := io.ReadFull(r, nameBuf); err != nil {
			return nil, trailerFooter{}, nil, err
		}
		var rawLen uint64
		if err := binary.Read(r, binary.LittleEndian, &rawLen); err != nil {
			return nil, trailerFooter{}, nil, err
		}
		var sum [32]byte
		if _, err := io.ReadFull(r, sum[:]); err != nil {
			return nil, trailerFooter{}, nil, err
		}
		data := make([]byte, rawLen)
		if _, err := io.ReadFull(r, data); err != nil {
			return nil, trailerFooter{}, nil, err
		}
		if sha256.Sum256(data) != sum {
			return nil, trailerFooter{}, nil, fmt.Errorf("entry %q sha256 mismatch", string(nameBuf))
		}
		entries = append(entries, packageEntry{
			Name:   string(nameBuf),
			Data:   data,
			SHA256: sum,
		})
	}
	return stub, trailer, entries, nil
}

func readVersion(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return "0.0.0"
	}
	v := strings.TrimSpace(string(b))
	v = strings.TrimPrefix(v, "v")
	if v == "" {
		return "0.0.0"
	}
	return v
}

func main() {
	stubPath := flag.String("stub", filepath.Join("desktop-max-installer", "target", "release", "kestrel-max-installer.exe"), "path to compiled installer stub exe")
	guiPath := flag.String("gui", filepath.Join("dist", "Kestrel-Max.exe"), "path to Kestrel-Max.exe")
	corePath := flag.String("core", filepath.Join("dist", "kestrel-max-core.exe"), "path to kestrel-max-core.exe")
	svcPath := flag.String("svc", filepath.Join("dist", "kestrel-max-svc.exe"), "path to kestrel-max-svc.exe")
	wintunPath := flag.String("wintun", filepath.Join("dist", "wintun.dll"), "path to official signed wintun.dll")
	verFlag := flag.String("version", "", "version string (defaults to VERSION file)")
	outPath := flag.String("out", filepath.Join("dist", "Kestrel-Max-Setup.exe"), "output setup executable path")
	flag.Parse()

	version := strings.TrimSpace(*verFlag)
	if version == "" {
		version = readVersion("VERSION")
	}

	stub, err := os.ReadFile(*stubPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "read stub %s: %v\n", *stubPath, err)
		os.Exit(1)
	}

	sources := []struct {
		name string
		path string
	}{
		{"Kestrel-Max.exe", *guiPath},
		{"kestrel-max-core.exe", *corePath},
		{"kestrel-max-svc.exe", *svcPath},
		{"wintun.dll", *wintunPath},
	}

	entries := make([]packageEntry, 0, len(sources))
	var rawTotal int
	for _, src := range sources {
		data, err := os.ReadFile(src.path)
		if err != nil {
			fmt.Fprintf(os.Stderr, "read component %s (%s): %v\n", src.name, src.path, err)
			os.Exit(1)
		}
		rawTotal += len(data)
		entries = append(entries, packageEntry{
			Name: src.name,
			Data: data,
		})
	}

	pkg, err := packInstallerBytes(stub, entries, version)
	if err != nil {
		fmt.Fprintf(os.Stderr, "pack failed: %v\n", err)
		os.Exit(1)
	}
	if _, tr, unpacked, err := unpackAndVerify(pkg); err != nil || len(unpacked) != len(entries) {
		fmt.Fprintf(os.Stderr, "self-verify failed: %v\n", err)
		os.Exit(1)
	} else {
		fmt.Printf("Verified trailer KSLMPKG1 v%s: stub=%d B, payload=%d B (raw=%d B -> %.1f%%), total=%d B\n",
			tr.Version, tr.StubLen, tr.PayloadLen, rawTotal, float64(tr.PayloadLen)*100/float64(rawTotal), len(pkg))
	}

	if err := os.MkdirAll(filepath.Dir(*outPath), 0o755); err != nil {
		fmt.Fprintf(os.Stderr, "mkdir %s: %v\n", filepath.Dir(*outPath), err)
		os.Exit(1)
	}
	tmpOut := *outPath + ".tmp"
	if err := os.WriteFile(tmpOut, pkg, 0o755); err != nil {
		fmt.Fprintf(os.Stderr, "write %s: %v\n", tmpOut, err)
		os.Exit(1)
	}
	if err := os.Rename(tmpOut, *outPath); err != nil {
		_ = os.Remove(tmpOut)
		fmt.Fprintf(os.Stderr, "rename %s: %v\n", *outPath, err)
		os.Exit(1)
	}
	fmt.Printf("Generated %s\n", *outPath)
}
