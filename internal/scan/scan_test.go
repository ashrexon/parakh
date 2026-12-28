package scan

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ashrexon/parakh/internal/filetype"
	"github.com/ashrexon/parakh/internal/signature"
)

func TestAnalyzeDisguisedPEReturnsDontOpenAndHash(t *testing.T) {
	path := filepath.Join(t.TempDir(), "invoice.pdf.exe")
	data := harmlessPE()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}

	result := Analyze(path)
	if result.Verdict != DontOpen {
		t.Fatalf("verdict = %q, want %q; result: %#v", result.Verdict, DontOpen, result)
	}
	if result.Detected.Kind != filetype.WindowsProgram {
		t.Fatalf("detected type = %q, want %q", result.Detected.Kind, filetype.WindowsProgram)
	}
	wantHash := sha256.Sum256(data)
	if result.SHA256 != hex.EncodeToString(wantHash[:]) {
		t.Fatalf("sha256 = %q, want %q", result.SHA256, hex.EncodeToString(wantHash[:]))
	}
}

func TestAnalyzeProgramRenamedAsPDFReturnsDontOpen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "invoice.pdf")
	if err := os.WriteFile(path, harmlessPE(), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := Analyze(path).Verdict; got != DontOpen {
		t.Fatalf("verdict = %q, want %q for a PE named as a PDF", got, DontOpen)
	}
}

func TestAnalyzePDFWithNoActionMarkersReturnsCaveatedResult(t *testing.T) {
	path := filepath.Join(t.TempDir(), "report.pdf")
	if err := os.WriteFile(path, []byte("%PDF-1.7\n%%EOF\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	result := Analyze(path)
	if result.Verdict != NoWarningSignsFound || !result.ChecksReady {
		t.Fatalf("unexpected PDF result: %#v", result)
	}
}

func TestAnalyzeJPEGImageStreamDoesNotReturnCouldNotCheck(t *testing.T) {
	data := append([]byte("%PDF-1.7\n1 0 obj\n<< /Type /XObject /Subtype /Image /Filter /DCTDecode /Width 1 /Height 1 /BitsPerComponent 8 /Length 8 >>\nstream\n"),
		[]byte{0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0xff, 0xd9}...)
	data = append(data, []byte("\nendstream\nendobj\n%%EOF")...)
	path := filepath.Join(t.TempDir(), "scanned-page.pdf")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	result := Analyze(path)
	if result.Verdict != NoWarningSignsFound || !result.ChecksReady {
		t.Fatalf("JPEG image stream result = %#v; want a completed, caveated PDF check", result)
	}
}

func TestAnalyzePasswordProtectedPDFReturnsDistinctCouldNotCheck(t *testing.T) {
	path := filepath.Join(t.TempDir(), "locked.pdf")
	if err := os.WriteFile(path, []byte("%PDF-1.7\ntrailer\n<< /Encrypt 3 0 R >>\n%%EOF"), 0o600); err != nil {
		t.Fatal(err)
	}
	result := Analyze(path)
	if result.Verdict != CouldNotCheck || !hasReason(result.Reasons, "pdf-password-protected") {
		t.Fatalf("password-protected PDF result = %#v", result)
	}
	if !strings.Contains(strings.ToLower(result.Message), "password") {
		t.Fatalf("password-specific message missing: %q", result.Message)
	}
}

func TestAnalyzePDFActionReturnsBeCareful(t *testing.T) {
	path := filepath.Join(t.TempDir(), "action.pdf")
	if err := os.WriteFile(path, []byte("%PDF-1.7\n<< /OpenAction 5 0 R /JS 6 0 R >>\n%%EOF"), 0o600); err != nil {
		t.Fatal(err)
	}
	result := Analyze(path)
	if result.Verdict != BeCareful || !result.ChecksReady || len(result.Reasons) == 0 {
		t.Fatalf("unexpected PDF action result: %#v", result)
	}
}

func TestAnalyzeOfficeMacroProjectReturnsBeCareful(t *testing.T) {
	data := zipEntries(t, map[string][]byte{
		"[Content_Types].xml": []byte(`<Types/>`),
		"word/vbaProject.bin": []byte("harmless macro-project fixture"),
	})
	path := filepath.Join(t.TempDir(), "macro-enabled.docm")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	result := Analyze(path)
	if result.Verdict != BeCareful || !result.ChecksReady {
		t.Fatalf("unexpected Office result: %#v", result)
	}
	if !hasReason(result.Reasons, "office-macro-project") {
		t.Fatalf("missing macro reason: %#v", result.Reasons)
	}
}

func TestAnalyzeLegacyOfficeMacroStorageReturnsBeCareful(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy-macro.doc")
	if err := os.WriteFile(path, legacyCompoundFixture("VBA"), 0o600); err != nil {
		t.Fatal(err)
	}
	result := Analyze(path)
	if result.Verdict != BeCareful || !result.ChecksReady || !hasReason(result.Reasons, "office-legacy-macro-project") {
		t.Fatalf("legacy Office macro result = %#v", result)
	}
}

func TestGeneratedHarmlessOfficeCorpusHasNoDontOpenFalseAlarms(t *testing.T) {
	root := t.TempDir()
	falseAlarms := 0
	const perFormat = 50
	for _, extension := range []string{"doc", "xls", "docx", "xlsx"} {
		for index := 0; index < perFormat; index++ {
			path := filepath.Join(root, fmt.Sprintf("office-%03d.%s", index, extension))
			data := harmlessOfficeFixture(t, extension, index)
			if err := os.WriteFile(path, data, 0o600); err != nil {
				t.Fatal(err)
			}
			result := Analyze(path)
			if result.Verdict == DontOpen {
				falseAlarms++
			}
			if result.Verdict != NoWarningSignsFound || !result.ChecksReady {
				t.Fatalf("generated harmless %s fixture %d had result %#v", extension, index, result)
			}
		}
	}
	rate := float64(falseAlarms) / float64(perFormat*4) * 100
	fmt.Printf("generated_harmless_office_corpus=200 dont_open_false_alarms=%d false_alarm_rate=%.2f%% coverage=generated_fixtures_only real_office_files_not_substituted=true\n", falseAlarms, rate)
}

func TestHarmlessScannedPDFAndPhotoZIPHaveNoWarning(t *testing.T) {
	pdf := []byte("%PDF-1.7\n1 0 obj\n<< /Type /XObject /Subtype /Image /Filter /DCTDecode /Width 1 /Height 1 /BitsPerComponent 8 /Length 8 >>\nstream\n")
	pdf = append(pdf, []byte{0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0xff, 0xd9}...)
	pdf = append(pdf, []byte("\nendstream\nendobj\n%%EOF")...)
	photoZIP := zipEntries(t, map[string][]byte{
		"photos/receipt-1.jpg": {0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0xff, 0xd9},
		"photos/receipt-2.jpg": {0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0xff, 0xd9},
	})
	for name, data := range map[string][]byte{"scan.pdf": pdf, "photos.zip": photoZIP} {
		path := filepath.Join(t.TempDir(), name)
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		result := Analyze(path)
		if result.Verdict != NoWarningSignsFound || !result.ChecksReady {
			t.Fatalf("harmless %s result = %#v", name, result)
		}
	}
}

func harmlessOfficeFixture(t *testing.T, extension string, index int) []byte {
	t.Helper()
	if extension == "doc" || extension == "xls" {
		name := fmt.Sprintf("NormalContent%03d", index)
		return legacyCompoundFixture(name)
	}
	parts := map[string][]byte{"[Content_Types].xml": []byte(`<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>`)}
	if extension == "docx" {
		parts["word/document.xml"] = []byte(fmt.Sprintf(`<w:document xmlns:w="urn:word"><w:body><w:p><w:r><w:t>Harmless office sample %d</w:t></w:r></w:p></w:body></w:document>`, index))
	} else {
		parts["xl/workbook.xml"] = []byte(fmt.Sprintf(`<workbook xmlns="urn:spreadsheet"><sheet name="Sample %d"/></workbook>`, index))
	}
	return zipEntries(t, parts)
}

func TestAnalyzeEICARTestStringMatchesBundledYARARule(t *testing.T) {
	fixture := []byte(`X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*`)
	path := filepath.Join(t.TempDir(), "eicar-test.txt")
	if err := os.WriteFile(path, fixture, 0o600); err != nil {
		t.Fatal(err)
	}
	result := Analyze(path)
	if result.Verdict != DontOpen || len(result.RuleMatches) != 1 || result.RuleMatches[0] != "parakh_eicar_test_string" {
		t.Fatalf("unexpected YARA result: %#v", result)
	}
}

func TestAnalyzeEICARInsideZipMatchesDecompressedMember(t *testing.T) {
	fixture := append(bytes.Repeat([]byte("A"), 4096), []byte(`X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*`)...)
	data := zipBytes(t, "test-string.txt", fixture)
	if bytes.Contains(data, []byte("EICAR-STANDARD-ANTIVIRUS-TEST-FILE")) {
		t.Fatal("test ZIP unexpectedly contains the uncompressed rule text")
	}
	path := filepath.Join(t.TempDir(), "test-fixture.zip")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	result := Analyze(path)
	if result.Verdict != DontOpen || len(result.ArchiveItems) != 1 || len(result.ArchiveItems[0].RuleMatches) != 1 {
		t.Fatalf("unexpected archive YARA result: %#v", result)
	}
}

func TestAnalyzeFindsDisguisedProgramInsideNestedZIP(t *testing.T) {
	inner := zipBytes(t, "invoice.pdf.exe", harmlessPE())
	outer := zipBytes(t, "inside.zip", inner)
	path := filepath.Join(t.TempDir(), "download.zip")
	if err := os.WriteFile(path, outer, 0o600); err != nil {
		t.Fatal(err)
	}
	result := Analyze(path)
	if result.Verdict != DontOpen {
		t.Fatalf("verdict = %q, want %q; message: %s", result.Verdict, DontOpen, result.Message)
	}
	if result.ArchiveEntries != 2 {
		t.Fatalf("archive entries = %d, want 2", result.ArchiveEntries)
	}
	if len(result.ArchiveItems) == 0 || result.ArchiveItems[0].Name == "" {
		t.Fatalf("missing nested archive evidence: %#v", result.ArchiveItems)
	}
}

func TestAnalyzeProgramBesideUnsignedDLLInZIPReturnsDontOpen(t *testing.T) {
	data := zipEntries(t, map[string][]byte{"ExplorerBroker.exe": harmlessPE(), "event.dll": harmlessPE()})
	path := filepath.Join(t.TempDir(), "received.zip")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	result := Analyze(path)
	if result.Verdict != DontOpen {
		t.Fatalf("verdict = %q, want %q; message: %s", result.Verdict, DontOpen, result.Message)
	}
	found := false
	for _, reason := range result.Reasons {
		if reason.Code == "dangerous-archive-member" && strings.Contains(reason.Message, "unsigned DLL") {
			found = true
		}
	}
	if !found {
		t.Fatalf("missing companion-DLL reason: %#v", result.Reasons)
	}
}

func TestAnalyzeCertificateBearingProgramBesideUnsignedDLLReturnsDontOpen(t *testing.T) {
	data := zipEntries(t, map[string][]byte{
		"vendor.exe": harmlessPEWithCertificate(),
		"helper.dll": harmlessPE(),
	})
	path := filepath.Join(t.TempDir(), "received-signed-program.zip")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	result := Analyze(path)
	if result.Verdict != DontOpen {
		t.Fatalf("verdict = %q, want %q; result: %#v", result.Verdict, DontOpen, result)
	}
	if !result.ChecksReady {
		t.Fatalf("dangerous companion pair must be decisive even though archive signatures are not verified: %#v", result)
	}
	if result.Signature != "" {
		t.Fatalf("archive root signature unexpectedly populated: %q", result.Signature)
	}
	programSeen := false
	for _, item := range result.ArchiveItems {
		if item.Name == "received-signed-program.zip!vendor.exe" && item.Signature == signature.PresentButNotVerified {
			programSeen = true
		}
		if item.Verdict == CouldNotCheck {
			t.Fatalf("certificate-bearing program created an incomplete item result: %#v", item)
		}
	}
	if !programSeen {
		t.Fatalf("certificate-bearing program was not recorded as present-but-unverified: %#v", result.ArchiveItems)
	}
}

func TestAnalyzeScriptInsideZIPReturnsDontOpen(t *testing.T) {
	data := zipBytes(t, "open-this.ps1", []byte("Write-Output 'test fixture'\n"))
	path := filepath.Join(t.TempDir(), "scripts.zip")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := Analyze(path).Verdict; got != DontOpen {
		t.Fatalf("verdict = %q, want %q", got, DontOpen)
	}
}

func TestAnalyzeShortcutInsideZIPReturnsDontOpen(t *testing.T) {
	shortcut := []byte{0x4c, 0, 0, 0, 1, 0x14, 2, 0, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46}
	data := zipBytes(t, "invoice.lnk", shortcut)
	path := filepath.Join(t.TempDir(), "shortcut.zip")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := Analyze(path).Verdict; got != DontOpen {
		t.Fatalf("verdict = %q, want %q", got, DontOpen)
	}
}

func TestAnalyzeStandaloneActiveTypesAreBeCareful(t *testing.T) {
	tests := []struct {
		name string
		data []byte
	}{
		{name: "script.ps1", data: []byte("Write-Output 'harmless fixture'\n")},
		{name: "shortcut.lnk", data: []byte{0x4c, 0, 0, 0, 1, 0x14, 2, 0, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46}},
		{name: "disc.iso", data: isoFixture()},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), tt.name)
			if err := os.WriteFile(path, tt.data, 0o600); err != nil {
				t.Fatal(err)
			}
			if got := Analyze(path).Verdict; got != BeCareful {
				t.Fatalf("verdict = %q, want %q", got, BeCareful)
			}
		})
	}
}

func TestAnalyzeStandaloneUnsignedProgramIsBeCareful(t *testing.T) {
	path := filepath.Join(t.TempDir(), "utility.exe")
	if err := os.WriteFile(path, harmlessPE(), 0o600); err != nil {
		t.Fatal(err)
	}
	result := Analyze(path)
	if result.Verdict != BeCareful || result.Signature != signature.Unsigned {
		t.Fatalf("unexpected unsigned-program result: %#v", result)
	}
}

func TestAnalyzeZipBombReturnsCouldNotCheck(t *testing.T) {
	data := zipBytes(t, "payload.bin", []byte("x"))
	patched := false
	for i := 0; i+30 <= len(data); i++ {
		if bytes.Equal(data[i:i+4], []byte{'P', 'K', 3, 4}) && i+26 <= len(data) {
			binary.LittleEndian.PutUint32(data[i+22:i+26], uint32(200<<20)+1)
			patched = true
		}
		if bytes.Equal(data[i:i+4], []byte{'P', 'K', 1, 2}) && i+28 <= len(data) {
			binary.LittleEndian.PutUint32(data[i+24:i+28], uint32(200<<20)+1)
			patched = true
		}
	}
	if !patched {
		t.Fatal("test ZIP headers were not found")
	}
	path := filepath.Join(t.TempDir(), "oversized.zip")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	result := Analyze(path)
	if result.Verdict != CouldNotCheck {
		t.Fatalf("verdict = %q, want %q; result: %#v", result.Verdict, CouldNotCheck, result)
	}
}

func TestAnalyzePlainTextReturnsCaveatedNoWarningResult(t *testing.T) {
	path := filepath.Join(t.TempDir(), "notes.txt")
	if err := os.WriteFile(path, []byte("A harmless note for a unit test.\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	result := Analyze(path)
	if result.Verdict != NoWarningSignsFound || !result.ChecksReady {
		t.Fatalf("unexpected result: %#v", result)
	}
	if result.Message == "" || result.SHA256 == "" {
		t.Fatalf("missing message or hash: %#v", result)
	}
}

func TestAnalyzeUnavailableAndNonRegularFilesFailClosed(t *testing.T) {
	if got := Analyze(filepath.Join(t.TempDir(), "missing")).Verdict; got != CouldNotCheck {
		t.Fatalf("missing-file verdict = %q, want %q", got, CouldNotCheck)
	}
	if got := Analyze(t.TempDir()).Verdict; got != CouldNotCheck {
		t.Fatalf("directory verdict = %q, want %q", got, CouldNotCheck)
	}
}

func FuzzAnalyzeOpened(f *testing.F) {
	f.Add([]byte("plain harmless sample"))
	f.Add([]byte("%PDF-1.7"))
	f.Add(harmlessPE())
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<20 {
			t.Skip()
		}
		prefix := data
		if len(prefix) > signatureBytes {
			prefix = prefix[:signatureBytes]
		}
		if filetype.Detect("fuzz-input.bin", prefix).Kind == filetype.ZIPArchive {
			return
		}
		path := filepath.Join(t.TempDir(), "fuzz-input.bin")
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		file, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer file.Close()
		_ = AnalyzeOpened("fuzz-input.bin", file)
	})
}

func harmlessPE() []byte {
	data := make([]byte, 0x200)
	copy(data[:2], "MZ")
	binary.LittleEndian.PutUint32(data[0x3c:0x40], 0x40)
	copy(data[0x40:0x44], []byte{'P', 'E', 0, 0})
	binary.LittleEndian.PutUint16(data[0x44:0x46], 0x8664)
	binary.LittleEndian.PutUint16(data[0x54:0x56], 0xf0)
	optional := 0x58
	binary.LittleEndian.PutUint16(data[optional:optional+2], 0x20b)
	binary.LittleEndian.PutUint32(data[optional+108:optional+112], 16)
	return data
}

func harmlessPEWithCertificate() []byte {
	data := append([]byte(nil), harmlessPE()...)
	data = append(data, make([]byte, 8)...)
	optional := 0x58
	certificateDirectory := optional + 112 + 4*8
	binary.LittleEndian.PutUint32(data[certificateDirectory:certificateDirectory+4], uint32(len(data)-8))
	binary.LittleEndian.PutUint32(data[certificateDirectory+4:certificateDirectory+8], 8)
	return data
}

func zipBytes(t *testing.T, name string, data []byte) []byte {
	t.Helper()
	return zipEntries(t, map[string][]byte{name: data})
}

func zipEntries(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var output bytes.Buffer
	w := zip.NewWriter(&output)
	for name, data := range files {
		entry, err := w.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := entry.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return output.Bytes()
}

func legacyCompoundFixture(childName string) []byte {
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
	writeEntry(1, childName, 1, 0xffffffff)
	return data
}

func isoFixture() []byte {
	data := make([]byte, 0x8006)
	copy(data[0x8001:0x8006], "CD001")
	return data
}

func hasReason(reasons []Reason, code string) bool {
	for _, reason := range reasons {
		if reason.Code == code {
			return true
		}
	}
	return false
}
