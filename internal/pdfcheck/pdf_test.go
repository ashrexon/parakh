package pdfcheck

import (
	"bytes"
	"compress/zlib"
	"testing"
)

func TestFindsEncodedActiveActionNames(t *testing.T) {
	findings, complete := Inspect([]byte("%PDF-1.7\n<< /Java#53cript 5 0 R /OpenAction 8 0 R /EmbeddedFile 9 0 R >>"))
	if !complete {
		t.Fatal("simple PDF fixture was reported incomplete")
	}
	for _, want := range []string{"javascript", "openaction", "embeddedfile"} {
		if !contains(findings, want) {
			t.Errorf("missing %q from %v", want, findings)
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
	findings, complete := Inspect(data)
	if !complete || !contains(findings, "js") || !contains(findings, "aa") {
		t.Fatalf("Inspect() = findings %v, complete %v", findings, complete)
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
		[]byte("%PDF-1.7\n<< /Encrypt 3 0 R >>"),
	} {
		if _, complete := Inspect(fixture); complete {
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
		_, _ = Inspect(data)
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
