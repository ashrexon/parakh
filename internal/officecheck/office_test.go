package officecheck

import (
	"archive/zip"
	"bytes"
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

func FuzzInspect(f *testing.F) {
	f.Add([]byte("not an Office ZIP"))
	f.Add(makeOfficeZip(f, map[string]string{"word/document.xml": `<document/>`}))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<20 {
			t.Skip()
		}
		_, _ = Inspect(bytes.NewReader(data), int64(len(data)))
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
