package pdfcheck

import (
	"bytes"
	"compress/zlib"
	"testing"
)

func TestFindsEncodedActiveActionNames(t *testing.T) {
	inspection := Inspect([]byte("%PDF-1.7\n<< /Java#53cript 5 0 R /OpenAction 8 0 R /EmbeddedFile 9 0 R >>"))
	if !inspection.Complete {
		t.Fatal("simple PDF fixture was reported incomplete")
	}
	for _, want := range []string{"javascript", "openaction", "embeddedfile"} {
		if !contains(inspection.Findings, want) {
			t.Errorf("missing %q from %v", want, inspection.Findings)
		}
	}
}

func TestFindsActionsInsideFlateStream(t *testing.T) {
	var compressed bytes.Buffer
	writer := zlib.NewWriter(&compressed)
	if _, err := writer.Write([]byte("<< /JS (payload) /AA 4 0 R >>")); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	data := append([]byte("%PDF-1.7\n1 0 obj\n<< /Length 42 /Filter /FlateDecode >>\nstream\n"), compressed.Bytes()...)
	data = append(data, []byte("\nendstream\nendobj\n%%EOF")...)
	inspection := Inspect(data)
	if !inspection.Complete || !contains(inspection.Findings, "js") || !contains(inspection.Findings, "aa") {
		t.Fatalf("Inspect() = %#v", inspection)
	}
}

func TestJPEGImageStreamsDoNotMakePDFIncomplete(t *testing.T) {
	for _, filter := range []string{"/DCT", "/DCTDecode", "[/ASCII85Decode /DCTDecode]"} {
		data := append([]byte("%PDF-1.7\n1 0 obj\n<< /Type /XObject /Subtype /Image /Filter "+filter+" /Width 1 /Height 1 /BitsPerComponent 8 /Length 8 >>\nstream\n"),
			[]byte{0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0xff, 0xd9}...)
		data = append(data, []byte("\nendstream\nendobj\n%%EOF")...)
		streamStart := bytes.Index(data, []byte("stream"))
		objectStart := bytes.LastIndex(data[:streamStart], []byte("<<"))
		if !isImageOnlyFilter(data[objectStart:streamStart]) {
			dictionary := data[objectStart:streamStart]
			t.Fatalf("filter %s was not recognized as an image-only dictionary: %q (subtype=%t image=%t dct=%t)", filter, dictionary, hasPDFName(dictionary, "Subtype"), hasPDFName(dictionary, "Image"), hasPDFName(dictionary, "DCT"))
		}
		inspection := Inspect(data)
		if !inspection.Complete || inspection.PasswordProtected {
			t.Fatalf("filter %s made a harmless JPEG image stream incomplete: %#v", filter, inspection)
		}
	}
}

func TestPasswordProtectedPDFHasDistinctIncompleteStatus(t *testing.T) {
	inspection := Inspect([]byte("%PDF-1.7\ntrailer\n<< /Encrypt 3 0 R >>\n%%EOF"))
	if inspection.Complete || !inspection.PasswordProtected {
		t.Fatalf("encrypted PDF inspection = %#v; want password-protected and incomplete", inspection)
	}
}

func TestUnsupportedAndDamagedStreamsAreIncomplete(t *testing.T) {
	dictionary := []byte("<< /Filter /LZWDecode >>")
	if !hasAnyFilter(dictionary) || hasFlateFilter(dictionary) || isImageOnlyFilter(dictionary) {
		t.Fatalf("filter parsing is wrong: any=%t flate=%t image=%t", hasAnyFilter(dictionary), hasFlateFilter(dictionary), isImageOnlyFilter(dictionary))
	}
	for _, fixture := range [][]byte{
		[]byte("%PDF-1.7\n<< /Filter /LZWDecode >>\nstream\nx\nendstream"),
		[]byte("%PDF-1.7\n<< /Filter /FlateDecode >>\nstream\nnot-zlib\nendstream"),
	} {
		if inspection := Inspect(fixture); inspection.Complete {
			t.Fatalf("incomplete fixture unexpectedly complete: %q", fixture)
		}
	}
}

func FuzzInspect(f *testing.F) {
	f.Add([]byte("%PDF-1.7\n<< /OpenAction 2 0 R >>"))
	f.Add([]byte("not a PDF"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<20 {
			t.Skip()
		}
		_ = Inspect(data)
	})
}

func contains(values []string, sought string) bool {
	for _, value := range values {
		if value == sought {
			return true
		}
	}
	return false
}
