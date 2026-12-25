//go:build ignore

// Generates Windows amd64 COFF .syso resource files containing standard
// VS_VERSION_INFO (RT_VERSION=16) and application manifest (RT_MANIFEST=24)
// for cmd/kestrel-max-svc and cmd/kestrel-max. Zero external dependencies.
package main

import (
	"bytes"
	"encoding/binary"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
)

type rsrcEntry struct {
	typeID uint32
	id     uint32
	langID uint32
	data   []byte
}

func align4(b *bytes.Buffer) {
	for b.Len()%4 != 0 {
		b.WriteByte(0)
	}
}

func encodeUTF16Z(s string) []byte {
	u := utf16.Encode([]rune(s + "\x00"))
	out := make([]byte, len(u)*2)
	for i, c := range u {
		binary.LittleEndian.PutUint16(out[i*2:], c)
	}
	return out
}

func buildNode(key string, wType uint16, value []byte, valueLenField uint16, children ...[]byte) []byte {
	var out bytes.Buffer
	_ = binary.Write(&out, binary.LittleEndian, uint16(0)) // placeholder for wLength
	_ = binary.Write(&out, binary.LittleEndian, valueLenField)
	_ = binary.Write(&out, binary.LittleEndian, wType)
	out.Write(encodeUTF16Z(key))
	if len(value) > 0 {
		align4(&out)
		out.Write(value)
	}
	for _, ch := range children {
		align4(&out)
		out.Write(ch)
	}
	b := out.Bytes()
	binary.LittleEndian.PutUint16(b[0:2], uint16(len(b)))
	return b
}

func buildStringEntry(key, val string) []byte {
	u16 := encodeUTF16Z(val)
	charLen := uint16(len(u16) / 2)
	return buildNode(key, 1, u16, charLen)
}

func buildVersionInfo(maj, min, patch uint16, verStr, desc, internalName, origFilename string) []byte {
	var fixed bytes.Buffer
	_ = binary.Write(&fixed, binary.LittleEndian, uint32(0xFEEF04BD)) // dwSignature
	_ = binary.Write(&fixed, binary.LittleEndian, uint32(0x00010000)) // dwStrucVersion
	_ = binary.Write(&fixed, binary.LittleEndian, uint32(maj)<<16|uint32(min))
	_ = binary.Write(&fixed, binary.LittleEndian, uint32(patch)<<16|0)
	_ = binary.Write(&fixed, binary.LittleEndian, uint32(maj)<<16|uint32(min))
	_ = binary.Write(&fixed, binary.LittleEndian, uint32(patch)<<16|0)
	_ = binary.Write(&fixed, binary.LittleEndian, uint32(0x0000003F)) // dwFileFlagsMask
	_ = binary.Write(&fixed, binary.LittleEndian, uint32(0))          // dwFileFlags
	_ = binary.Write(&fixed, binary.LittleEndian, uint32(0x00040004)) // VOS_NT_WINDOWS32
	_ = binary.Write(&fixed, binary.LittleEndian, uint32(0x00000001)) // VFT_APP
	_ = binary.Write(&fixed, binary.LittleEndian, uint32(0))          // dwFileSubtype
	_ = binary.Write(&fixed, binary.LittleEndian, uint32(0))          // dwFileDateMS
	_ = binary.Write(&fixed, binary.LittleEndian, uint32(0))          // dwFileDateLS

	stringsBlock := [][]byte{
		buildStringEntry("CompanyName", "Kestrel Project"),
		buildStringEntry("FileDescription", desc),
		buildStringEntry("FileVersion", verStr),
		buildStringEntry("InternalName", internalName),
		buildStringEntry("OriginalFilename", origFilename),
		buildStringEntry("ProductName", "Kestrel Max"),
		buildStringEntry("ProductVersion", verStr),
	}
	strTable := buildNode("040904B0", 1, nil, 0, stringsBlock...)
	strFileInfo := buildNode("StringFileInfo", 1, nil, 0, strTable)

	var transVal bytes.Buffer
	_ = binary.Write(&transVal, binary.LittleEndian, uint16(0x0409)) // English (US)
	_ = binary.Write(&transVal, binary.LittleEndian, uint16(0x04B0)) // Unicode (1200)
	varEntry := buildNode("Translation", 0, transVal.Bytes(), uint16(transVal.Len()))
	varFileInfo := buildNode("VarFileInfo", 1, nil, 0, varEntry)

	return buildNode("VS_VERSION_INFO", 0, fixed.Bytes(), uint16(fixed.Len()), strFileInfo, varFileInfo)
}

func buildManifest(maj, min, patch uint16, name, desc string) []byte {
	xml := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity version="%d.%d.%d.0" processorArchitecture="amd64" name="%s" type="win32"/>
  <description>%s</description>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="asInvoker" uiAccess="false"/>
      </requestedPrivileges>
    </security>
  </trustInfo>
  <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1">
    <application>
      <supportedOS Id="{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}"/>
    </application>
  </compatibility>
</assembly>
`, maj, min, patch, name, desc)
	return []byte(xml)
}

func buildCOFFResourceAMD64(entries []rsrcEntry) ([]byte, error) {
	typeMap := map[uint32]map[uint32][]rsrcEntry{}
	for _, e := range entries {
		if typeMap[e.typeID] == nil {
			typeMap[e.typeID] = map[uint32][]rsrcEntry{}
		}
		typeMap[e.typeID][e.id] = append(typeMap[e.typeID][e.id], e)
	}

	var typeIDs []uint32
	for k := range typeMap {
		typeIDs = append(typeIDs, k)
	}
	sort.Slice(typeIDs, func(i, j int) bool { return typeIDs[i] < typeIDs[j] })

	dirSize := 16 + 8*len(typeIDs)
	typeDirOffsets := make(map[uint32]uint32)
	idDirOffsets := make(map[[2]uint32]uint32)
	for _, tid := range typeIDs {
		typeDirOffsets[tid] = uint32(dirSize)
		var ids []uint32
		for id := range typeMap[tid] {
			ids = append(ids, id)
		}
		sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
		dirSize += 16 + 8*len(ids)
	}
	for _, tid := range typeIDs {
		var ids []uint32
		for id := range typeMap[tid] {
			ids = append(ids, id)
		}
		sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
		for _, id := range ids {
			idDirOffsets[[2]uint32{tid, id}] = uint32(dirSize)
			dirSize += 16 + 8*len(typeMap[tid][id])
		}
	}

	dataEntriesStart := uint32(dirSize)
	totalItems := 0
	for _, tid := range typeIDs {
		for _, langs := range typeMap[tid] {
			totalItems += len(langs)
		}
	}
	payloadStart := dataEntriesStart + uint32(totalItems*16)

	var rsrc bytes.Buffer
	writeDirHeader := func(idCount uint16) {
		_ = binary.Write(&rsrc, binary.LittleEndian, uint32(0))
		_ = binary.Write(&rsrc, binary.LittleEndian, uint32(0))
		_ = binary.Write(&rsrc, binary.LittleEndian, uint16(0))
		_ = binary.Write(&rsrc, binary.LittleEndian, uint16(0))
		_ = binary.Write(&rsrc, binary.LittleEndian, uint16(0))
		_ = binary.Write(&rsrc, binary.LittleEndian, idCount)
	}

	writeDirHeader(uint16(len(typeIDs)))
	for _, tid := range typeIDs {
		_ = binary.Write(&rsrc, binary.LittleEndian, tid)
		_ = binary.Write(&rsrc, binary.LittleEndian, uint32(0x80000000)|typeDirOffsets[tid])
	}
	for _, tid := range typeIDs {
		var ids []uint32
		for id := range typeMap[tid] {
			ids = append(ids, id)
		}
		sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
		writeDirHeader(uint16(len(ids)))
		for _, id := range ids {
			_ = binary.Write(&rsrc, binary.LittleEndian, id)
			_ = binary.Write(&rsrc, binary.LittleEndian, uint32(0x80000000)|idDirOffsets[[2]uint32{tid, id}])
		}
	}

	itemIdx := uint32(0)
	var ordered []rsrcEntry
	for _, tid := range typeIDs {
		var ids []uint32
		for id := range typeMap[tid] {
			ids = append(ids, id)
		}
		sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
		for _, id := range ids {
			langs := typeMap[tid][id]
			sort.Slice(langs, func(i, j int) bool { return langs[i].langID < langs[j].langID })
			writeDirHeader(uint16(len(langs)))
			for _, ent := range langs {
				deOff := dataEntriesStart + itemIdx*16
				_ = binary.Write(&rsrc, binary.LittleEndian, ent.langID)
				_ = binary.Write(&rsrc, binary.LittleEndian, deOff)
				ordered = append(ordered, ent)
				itemIdx++
			}
		}
	}
	if uint32(rsrc.Len()) != dataEntriesStart {
		return nil, fmt.Errorf("dir layout mismatch: got %d want %d", rsrc.Len(), dataEntriesStart)
	}

	type relocRec struct {
		virtualAddr uint32
		symbolIdx   uint32
		relocType   uint16
	}
	var relocs []relocRec
	curPayload := payloadStart
	var payloads bytes.Buffer
	for _, ent := range ordered {
		deOff := uint32(rsrc.Len())
		_ = binary.Write(&rsrc, binary.LittleEndian, curPayload)
		_ = binary.Write(&rsrc, binary.LittleEndian, uint32(len(ent.data)))
		_ = binary.Write(&rsrc, binary.LittleEndian, uint32(0))
		_ = binary.Write(&rsrc, binary.LittleEndian, uint32(0))
		relocs = append(relocs, relocRec{
			virtualAddr: deOff,
			symbolIdx:   0,
			relocType:   3, // IMAGE_REL_AMD64_ADDR32NB
		})
		payloads.Write(ent.data)
		align4(&payloads)
		curPayload = payloadStart + uint32(payloads.Len())
	}
	rsrc.Write(payloads.Bytes())
	align4(&rsrc)

	const (
		coffHdrSize  = 20
		secHdrSize   = 40
		machineAMD64 = 0x8664
		secFlagsRsrc = 0x40000040 // IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ
	)
	rawOff := uint32(coffHdrSize + secHdrSize)
	relocOff := rawOff + uint32(rsrc.Len())
	symOff := relocOff + uint32(len(relocs)*10)

	var out bytes.Buffer
	_ = binary.Write(&out, binary.LittleEndian, uint16(machineAMD64))
	_ = binary.Write(&out, binary.LittleEndian, uint16(1))
	_ = binary.Write(&out, binary.LittleEndian, uint32(0))
	_ = binary.Write(&out, binary.LittleEndian, symOff)
	_ = binary.Write(&out, binary.LittleEndian, uint32(1))
	_ = binary.Write(&out, binary.LittleEndian, uint16(0))
	_ = binary.Write(&out, binary.LittleEndian, uint16(0))

	var secName [8]byte
	copy(secName[:], ".rsrc")
	out.Write(secName[:])
	_ = binary.Write(&out, binary.LittleEndian, uint32(0))
	_ = binary.Write(&out, binary.LittleEndian, uint32(0))
	_ = binary.Write(&out, binary.LittleEndian, uint32(rsrc.Len()))
	_ = binary.Write(&out, binary.LittleEndian, rawOff)
	_ = binary.Write(&out, binary.LittleEndian, relocOff)
	_ = binary.Write(&out, binary.LittleEndian, uint32(0))
	_ = binary.Write(&out, binary.LittleEndian, uint16(len(relocs)))
	_ = binary.Write(&out, binary.LittleEndian, uint16(0))
	_ = binary.Write(&out, binary.LittleEndian, uint32(secFlagsRsrc))

	out.Write(rsrc.Bytes())
	for _, r := range relocs {
		_ = binary.Write(&out, binary.LittleEndian, r.virtualAddr)
		_ = binary.Write(&out, binary.LittleEndian, r.symbolIdx)
		_ = binary.Write(&out, binary.LittleEndian, r.relocType)
	}

	out.Write(secName[:])
	_ = binary.Write(&out, binary.LittleEndian, uint32(0))
	_ = binary.Write(&out, binary.LittleEndian, int16(1))
	_ = binary.Write(&out, binary.LittleEndian, uint16(0))
	out.WriteByte(3) // IMAGE_SYM_CLASS_STATIC
	out.WriteByte(0)
	_ = binary.Write(&out, binary.LittleEndian, uint32(4))

	return out.Bytes(), nil
}

func parseVersion(raw string) (uint16, uint16, uint16, string) {
	v := strings.TrimSpace(strings.TrimPrefix(raw, "v"))
	parts := strings.Split(v, ".")
	var nums [3]uint16
	for i := 0; i < 3 && i < len(parts); i++ {
		if n, err := strconv.Atoi(parts[i]); err == nil && n >= 0 && n <= 65535 {
			nums[i] = uint16(n)
		}
	}
	return nums[0], nums[1], nums[2], fmt.Sprintf("%d.%d.%d.0", nums[0], nums[1], nums[2])
}

func main() {
	verFlag := flag.String("version", "", "version string (defaults to VERSION file)")
	flag.Parse()

	verRaw := strings.TrimSpace(*verFlag)
	if verRaw == "" {
		b, err := os.ReadFile("VERSION")
		if err != nil {
			fmt.Fprintf(os.Stderr, "read VERSION: %v\n", err)
			os.Exit(1)
		}
		verRaw = string(b)
	}
	maj, min, patch, verStr := parseVersion(verRaw)

	targets := []struct {
		outDir       string
		desc         string
		internalName string
		origFilename string
	}{
		{
			outDir:       filepath.Join("cmd", "kestrel-max-svc"),
			desc:         "Kestrel Max TUN Network Service",
			internalName: "kestrel-max-svc",
			origFilename: "kestrel-max-svc.exe",
		},
		{
			outDir:       filepath.Join("cmd", "kestrel-max"),
			desc:         "Kestrel Max Proxy Core",
			internalName: "kestrel-max-core",
			origFilename: "kestrel-max-core.exe",
		},
	}

	const (
		rtVersion  = 16
		rtManifest = 24
		langENUS   = 0x0409
	)

	for _, t := range targets {
		entries := []rsrcEntry{
			{
				typeID: rtVersion,
				id:     1,
				langID: langENUS,
				data:   buildVersionInfo(maj, min, patch, verStr, t.desc, t.internalName, t.origFilename),
			},
			{
				typeID: rtManifest,
				id:     1,
				langID: langENUS,
				data:   buildManifest(maj, min, patch, t.internalName, t.desc),
			},
		}
		coff, err := buildCOFFResourceAMD64(entries)
		if err != nil {
			fmt.Fprintf(os.Stderr, "build coff for %s: %v\n", t.internalName, err)
			os.Exit(1)
		}
		outPath := filepath.Join(t.outDir, "rsrc_windows_amd64.syso")
		if err := os.WriteFile(outPath, coff, 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "write %s: %v\n", outPath, err)
			os.Exit(1)
		}
		fmt.Printf("Generated %s (%d bytes, version %s)\n", outPath, len(coff), verStr)
	}
}
