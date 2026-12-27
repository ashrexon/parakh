package archivecheck

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
)

func TestInspectReadsNestedArchiveWithoutWritingFiles(t *testing.T) {
	inner := makeZip(t, map[string][]byte{"invoice.pdf.exe": []byte("plain fixture")})
	outer := makeZip(t, map[string][]byte{"nested.zip": inner})
	reader := bytes.NewReader(outer)
	report, err := Inspect(reader, int64(len(outer)), "bundle.zip")
	if err != nil {
		t.Fatalf("Inspect() error = %v", err)
	}
	if report.Archives != 2 || len(report.Members) != 2 {
		t.Fatalf("report archives/members = %d/%d, want 2/2", report.Archives, len(report.Members))
	}
	if report.Members[1].Name != "bundle.zip!nested.zip!invoice.pdf.exe" {
		t.Fatalf("nested member name = %q", report.Members[1].Name)
	}
}

func TestVisitorReceivesDecompressedMemberBytesWithoutRetainingThem(t *testing.T) {
	data := makeZip(t, map[string][]byte{"note.txt": []byte("inside the ZIP")})
	var visited string
	report, err := InspectWithVisitor(bytes.NewReader(data), int64(len(data)), "notes.zip", DefaultLimits, func(member Member, content []byte) error {
		visited = member.Name + ":" + string(content)
		return nil
	})
	if err != nil {
		t.Fatalf("InspectWithVisitor() error = %v", err)
	}
	if visited != "notes.zip!note.txt:inside the ZIP" || len(report.Members) != 1 {
		t.Fatalf("visitor=%q report=%#v", visited, report)
	}
}

func TestInspectEnforcesEntryCountAndTotalUnpackedLimits(t *testing.T) {
	data := makeZip(t, map[string][]byte{"a.txt": []byte("aa"), "b.txt": []byte("bb"), "c.txt": []byte("cc")})
	limits := DefaultLimits
	limits.MaxFilesPerArchive = 2
	if _, err := InspectWithLimits(bytes.NewReader(data), int64(len(data)), "many.zip", limits); !errors.Is(err, ErrLimit) {
		t.Fatalf("entry-count error = %v, want ErrLimit", err)
	}

	limits = DefaultLimits
	limits.MaxTotalUnpackedBytes = 3
	if _, err := InspectWithLimits(bytes.NewReader(data), int64(len(data)), "expanded.zip", limits); !errors.Is(err, ErrLimit) {
		t.Fatalf("total-size error = %v, want ErrLimit", err)
	}
}

func TestInspectEnforcesPerFileAndDepthLimits(t *testing.T) {
	large := make([]byte, 300)
	data := makeZip(t, map[string][]byte{"large.txt": large})
	limits := DefaultLimits
	limits.MaxFileBytes = 256
	if _, err := InspectWithLimits(bytes.NewReader(data), int64(len(data)), "large.zip", limits); !errors.Is(err, ErrLimit) {
		t.Fatalf("per-file error = %v, want ErrLimit", err)
	}

	inner := makeZip(t, map[string][]byte{"note.txt": []byte("ok")})
	middle := makeZip(t, map[string][]byte{"inner.zip": inner})
	outer := makeZip(t, map[string][]byte{"middle.zip": middle})
	limits = DefaultLimits
	limits.MaxArchiveDepth = 2
	if _, err := InspectWithLimits(bytes.NewReader(outer), int64(len(outer)), "outer.zip", limits); !errors.Is(err, ErrLimit) {
		t.Fatalf("depth error = %v, want ErrLimit", err)
	}
}

func TestInspectRejectsDeclaredZipBombBeforeInflating(t *testing.T) {
	data := makeZip(t, map[string][]byte{"payload.bin": []byte("x")})
	patched := false
	for i := 0; i+30 <= len(data); i++ {
		if bytes.Equal(data[i:i+4], []byte{'P', 'K', 3, 4}) && i+26 <= len(data) {
			binary.LittleEndian.PutUint32(data[i+22:i+26], uint32(MaxFileBytes+1))
			patched = true
		}
		if bytes.Equal(data[i:i+4], []byte{'P', 'K', 1, 2}) && i+28 <= len(data) {
			binary.LittleEndian.PutUint32(data[i+24:i+28], uint32(MaxFileBytes+1))
			patched = true
		}
	}
	if !patched {
		t.Fatal("test ZIP headers were not found")
	}
	if _, err := Inspect(bytes.NewReader(data), int64(len(data)), "bomb.zip"); !errors.Is(err, ErrLimit) {
		t.Fatalf("bomb error = %v, want ErrLimit", err)
	}
}

func TestDefaultLimitsMatchPlan(t *testing.T) {
	if DefaultLimits.MaxFileBytes != 200<<20 || DefaultLimits.MaxTotalUnpackedBytes != 1<<30 || DefaultLimits.MaxFilesPerArchive != 5000 || DefaultLimits.MaxArchiveDepth != 5 {
		t.Fatalf("unexpected plan limits: %#v", DefaultLimits)
	}
}

func FuzzInspect(f *testing.F) {
	f.Add([]byte{'P', 'K', 3, 4})
	f.Add([]byte("not a ZIP"))
	var seed bytes.Buffer
	seedWriter := zip.NewWriter(&seed)
	seedMember, err := seedWriter.Create("note.txt")
	if err != nil {
		f.Fatal(err)
	}
	if _, err := seedMember.Write([]byte("harmless fuzz seed")); err != nil {
		f.Fatal(err)
	}
	if err := seedWriter.Close(); err != nil {
		f.Fatal(err)
	}
	f.Add(seed.Bytes())
	limits := Limits{
		MaxFileBytes:          1 << 20,
		MaxTotalUnpackedBytes: 2 << 20,
		MaxFilesPerArchive:    32,
		MaxArchiveDepth:       3,
		SignatureBytes:        4096,
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<20 {
			t.Skip()
		}
		_, _ = InspectWithLimits(bytes.NewReader(data), int64(len(data)), "fuzz.zip", limits)
		_, _ = InspectWithVisitor(bytes.NewReader(data), int64(len(data)), "fuzz.zip", limits, func(Member, []byte) error { return nil })
	})
}

func makeZip(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var output bytes.Buffer
	w := zip.NewWriter(&output)
	for name, content := range files {
		entry, err := w.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := entry.Write(content); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return output.Bytes()
}
