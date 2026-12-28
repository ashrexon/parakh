package officecheck

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"strings"
	"testing"
)

func TestFindsMacroExternalRelationshipAndAutomaticAction(t *testing.T) {
	data := makeOfficeZip(t, map[string]string{
		"word/vbaProject.bin":          "harmless macro fixture",
		"word/_rels/document.xml.rels": `<Relationships><Relationship TargetMode="External" Target="https://example.invalid"/></Relationships>`,
		"word/document.xml":            `<w:document><w:instrText>DDEAUTO</w:instrText></w:document>`,
		"word/embeddings/object.bin":   "harmless embedded fixture",
		"word/.hidden/custom.xml":      `<custom/>`,
	})
	findings, err := Inspect(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatalf("Inspect() error = %v", err)
	}
	got := make(map[string]bool)
	for _, finding := range findings {
		got[finding.Code] = true
	}
	for _, code := range []string{"office-macro-project", "office-external-relationship", "office-automatic-action", "office-embedded-content", "office-hidden-part"} {
		if !got[code] {
			t.Errorf("missing finding %q: %#v", code, findings)
		}
	}
}

func TestLegacyCompoundOfficeMacroStorage(t *testing.T) {
	for _, extension := range []string{"doc", "xls", "ppt"} {
		t.Run(extension, func(t *testing.T) {
			data := makeLegacyCompoundFile(t, "VBA", 1)
			findings, err := InspectLegacy(bytes.NewReader(data), int64(len(data)))
			if err != nil {
				t.Fatalf("InspectLegacy() error = %v", err)
			}
			if len(findings) != 1 || findings[0].Code != "office-legacy-macro-project" {
				t.Fatalf("legacy macro findings = %#v", findings)
			}
		})
	}
}

func TestLegacyCompoundOfficeWithoutMacroStorageCompletes(t *testing.T) {
	data := makeLegacyCompoundFile(t, "WordDocument", 2)
	findings, err := InspectLegacy(bytes.NewReader(data), int64(len(data)))
	if err != nil || len(findings) != 0 {
		t.Fatalf("InspectLegacy() = %#v, %v; want complete no-macro inspection", findings, err)
	}
}

func TestLegacyCompoundOfficeWordBasicMacroStorage(t *testing.T) {
	data := makeLegacyCompoundFile(t, "Macros", 1)
	findings, err := InspectLegacy(bytes.NewReader(data), int64(len(data)))
	if err != nil || len(findings) != 1 || findings[0].Code != "office-legacy-macro-project" {
		t.Fatalf("InspectLegacy() = %#v, %v; want a macro-storage finding", findings, err)
	}
}

func TestLegacyCompoundOfficeRejectsOversizeAndMalformedFiles(t *testing.T) {
	data := makeLegacyCompoundFile(t, "VBA", 1)
	if _, err := InspectLegacy(bytes.NewReader(data), maxOfficeFileBytes+1); err == nil {
		t.Fatal("oversized legacy Office document was accepted")
	}
	if _, err := InspectLegacy(bytes.NewReader([]byte("not a compound file")), int64(len("not a compound file"))); err == nil {
		t.Fatal("malformed legacy Office document was accepted")
	}
}

func TestLegacyCompoundOfficeRejectsMalformedDIFATCountBeforeParser(t *testing.T) {
	data := makeLegacyCompoundFile(t, "WordDocument", 2)
	binary.LittleEndian.PutUint32(data[72:76], ^uint32(0))
	reader := &readCountingReaderAt{reader: bytes.NewReader(data)}
	if _, err := InspectLegacy(reader, int64(len(data))); err == nil || !strings.Contains(err.Error(), "sector count exceeds file bounds") {
		t.Fatalf("malformed DIFAT result error = %v; want a bounded-header rejection", err)
	}
	if reader.calls != 1 {
		t.Fatalf("malformed DIFAT caused %d reads; want only the fixed-size header read", reader.calls)
	}
}

type readCountingReaderAt struct {
	reader io.ReaderAt
	calls  int
}

func (r *readCountingReaderAt) ReadAt(p []byte, offset int64) (int, error) {
	r.calls++
	return r.reader.ReadAt(p, offset)
}

func TestLegacyCompoundOfficeEnforcesDirectoryEntryLimit(t *testing.T) {
	data := makeLargeLegacyCompoundFile(maxOfficeEntries + 1)
	if _, err := InspectLegacy(bytes.NewReader(data), int64(len(data))); err == nil || !strings.Contains(err.Error(), "directory entry limit") {
		t.Fatalf("large legacy directory error = %v; want the configured entry limit", err)
	}
}

func FuzzInspect(f *testing.F) {
	f.Add([]byte("not an Office ZIP"))
	f.Add(makeOfficeZip(f, map[string]string{"word/document.xml": `<document/>`}))
	f.Add(makeLegacyCompoundFile(f, "VBA", 1))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<20 {
			t.Skip()
		}
		_, _ = Inspect(bytes.NewReader(data), int64(len(data)))
		_, _ = InspectLegacy(bytes.NewReader(data), int64(len(data)))
	})
}

func TestRejectsOversizedXMLWithoutInflatingIt(t *testing.T) {
	data := makeOfficeZip(t, map[string]string{"word/document.xml": strings.Repeat("x", maxOfficeXMLBytes+1)})
	findings, err := Inspect(bytes.NewReader(data), int64(len(data)))
	if err == nil || !strings.Contains(err.Error(), "inspection limits") {
		t.Fatalf("Inspect() error = %v, findings=%#v; want an inspection-limit error", err, findings)
	}
}

func makeOfficeZip(t testing.TB, parts map[string]string) []byte {
	t.Helper()
	var output bytes.Buffer
	archive := zip.NewWriter(&output)
	for name, body := range parts {
		file, err := archive.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := file.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	return output.Bytes()
}

func makeLegacyCompoundFile(t testing.TB, childName string, childType byte) []byte {
	t.Helper()
	const sectorSize = 512
	data := make([]byte, sectorSize*3)
	copy(data[:8], []byte{0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1})
	binary.LittleEndian.PutUint16(data[24:26], 0x003e)
	binary.LittleEndian.PutUint16(data[26:28], 3)
	binary.LittleEndian.PutUint16(data[28:30], 0xfffe)
	binary.LittleEndian.PutUint16(data[30:32], 9)
	binary.LittleEndian.PutUint16(data[32:34], 6)
	binary.LittleEndian.PutUint32(data[44:48], 1)
	binary.LittleEndian.PutUint32(data[48:52], 1)
	binary.LittleEndian.PutUint32(data[56:60], 4096)
	binary.LittleEndian.PutUint32(data[60:64], 0xfffffffe)
	binary.LittleEndian.PutUint32(data[68:72], 0xfffffffe)
	for i := 0; i < 109; i++ {
		binary.LittleEndian.PutUint32(data[76+i*4:80+i*4], 0xffffffff)
	}
	binary.LittleEndian.PutUint32(data[76:80], 0)

	fat := data[sectorSize : sectorSize*2]
	for i := 0; i < sectorSize/4; i++ {
		binary.LittleEndian.PutUint32(fat[i*4:i*4+4], 0xffffffff)
	}
	binary.LittleEndian.PutUint32(fat[0:4], 0xfffffffd)
	binary.LittleEndian.PutUint32(fat[4:8], 0xfffffffe)

	directory := data[sectorSize*2:]
	writeEntry := func(index int, name string, kind byte, child uint32) {
		entry := directory[index*128 : (index+1)*128]
		encoded := make([]uint16, 0, len(name)+1)
		for _, r := range name {
			encoded = append(encoded, uint16(r))
		}
		encoded = append(encoded, 0)
		for i, value := range encoded {
			binary.LittleEndian.PutUint16(entry[i*2:i*2+2], value)
		}
		binary.LittleEndian.PutUint16(entry[64:66], uint16(len(encoded)*2))
		entry[66] = kind
		entry[67] = 1
		binary.LittleEndian.PutUint32(entry[68:72], 0xffffffff)
		binary.LittleEndian.PutUint32(entry[72:76], 0xffffffff)
		binary.LittleEndian.PutUint32(entry[76:80], child)
		binary.LittleEndian.PutUint32(entry[116:120], 0xfffffffe)
	}
	writeEntry(0, "Root Entry", 5, 1)
	writeEntry(1, childName, childType, 0xffffffff)
	return data
}

func makeLargeLegacyCompoundFile(entries int) []byte {
	const sectorSize = 512
	directorySectors := (entries + sectorSize/128 - 1) / (sectorSize / 128)
	fatSectors := (directorySectors + 128) / 128
	data := make([]byte, (1+fatSectors+directorySectors)*sectorSize)
	copy(data[:8], []byte{0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1})
	binary.LittleEndian.PutUint16(data[24:26], 0x003e)
	binary.LittleEndian.PutUint16(data[26:28], 3)
	binary.LittleEndian.PutUint16(data[28:30], 0xfffe)
	binary.LittleEndian.PutUint16(data[30:32], 9)
	binary.LittleEndian.PutUint16(data[32:34], 6)
	binary.LittleEndian.PutUint32(data[44:48], uint32(fatSectors))
	binary.LittleEndian.PutUint32(data[48:52], uint32(fatSectors))
	binary.LittleEndian.PutUint32(data[56:60], 4096)
	binary.LittleEndian.PutUint32(data[60:64], 0xfffffffe)
	binary.LittleEndian.PutUint32(data[68:72], 0xfffffffe)
	for i := 0; i < 109; i++ {
		binary.LittleEndian.PutUint32(data[76+i*4:80+i*4], 0xffffffff)
	}
	for i := 0; i < fatSectors; i++ {
		binary.LittleEndian.PutUint32(data[76+i*4:80+i*4], uint32(i))
		fat := data[(1+i)*sectorSize : (2+i)*sectorSize]
		for entry := 0; entry < sectorSize/4; entry++ {
			sector := i*(sectorSize/4) + entry
			value := uint32(0xffffffff)
			if sector < fatSectors {
				value = 0xfffffffd
			} else if sector < fatSectors+directorySectors {
				value = uint32(sector + 1)
				if sector+1 == fatSectors+directorySectors {
					value = 0xfffffffe
				}
			}
			binary.LittleEndian.PutUint32(fat[entry*4:entry*4+4], value)
		}
	}
	for index := 0; index < entries; index++ {
		sector := fatSectors + index/(sectorSize/128)
		offset := (1+sector)*sectorSize + (index%(sectorSize/128))*128
		entry := data[offset : offset+128]
		name := fmt.Sprintf("entry-%d", index)
		kind := byte(2)
		if index == 0 {
			name, kind = "Root Entry", 5
		} else if index == 1 {
			name, kind = "VBA", 1
		}
		encoded := make([]uint16, 0, len(name)+1)
		for _, r := range name {
			encoded = append(encoded, uint16(r))
		}
		encoded = append(encoded, 0)
		for i, value := range encoded {
			binary.LittleEndian.PutUint16(entry[i*2:i*2+2], value)
		}
		binary.LittleEndian.PutUint16(entry[64:66], uint16(len(encoded)*2))
		entry[66] = kind
		entry[67] = 1
		binary.LittleEndian.PutUint32(entry[68:72], 0xffffffff)
		binary.LittleEndian.PutUint32(entry[72:76], 0xffffffff)
		binary.LittleEndian.PutUint32(entry[76:80], 0xffffffff)
		if index == 0 {
			binary.LittleEndian.PutUint32(entry[76:80], 1)
		} else if index+1 < entries {
			binary.LittleEndian.PutUint32(entry[72:76], uint32(index+1))
		}
		binary.LittleEndian.PutUint32(entry[116:120], 0xfffffffe)
	}
	return data
}
