package namecheck

import "testing"

func TestDocumentLookingSuffixBeforeProgramExtension(t *testing.T) {
	if !LooksLikeDocumentPretendingToBeProgram("invoice.pdf.exe") {
		t.Fatal("expected invoice.pdf.exe to be flagged")
	}
	if !LooksLikeDocumentPretendingToBeProgram("invoice.pdf    .exe") {
		t.Fatal("expected spaces before the program extension to be flagged")
	}
	for _, name := range []string{"report.pdf", "archive.tar.gz", "invoice.exe"} {
		if LooksLikeDocumentPretendingToBeProgram(name) {
			t.Errorf("unexpected disguise finding for %q", name)
		}
	}
}

func TestHasDocumentExtension(t *testing.T) {
	if !HasDocumentExtension("invoice.PDF") {
		t.Fatal("expected case-insensitive document extension")
	}
	if HasDocumentExtension("invoice.exe") {
		t.Fatal("program extension must not be treated as a document")
	}
}

func TestCheckFlagsBidiAndLongSpaceRun(t *testing.T) {
	findings := Check("invoice\u202ereport.exe")
	if !containsCode(findings, "bidi-control") {
		t.Fatal("expected bidi control finding")
	}
	findings = Check("invoice    .pdf")
	if !containsCode(findings, "long-spaces") {
		t.Fatal("expected long-space finding")
	}
}

func containsCode(findings []Finding, code string) bool {
	for _, finding := range findings {
		if finding.Code == code {
			return true
		}
	}
	return false
}
