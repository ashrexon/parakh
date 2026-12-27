package namecheck

import (
	"path/filepath"
	"strings"
	"unicode"
)

// Finding is a human-readable signal from filename-only checks.
type Finding struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

var documentExtensions = map[string]bool{
	".pdf": true, ".doc": true, ".docx": true, ".xls": true,
	".xlsx": true, ".ppt": true, ".pptx": true, ".rtf": true,
	".txt": true, ".jpg": true, ".jpeg": true, ".png": true,
}

var riskyExtensions = map[string]bool{
	".exe": true, ".com": true, ".scr": true, ".msi": true,
	".bat": true, ".cmd": true, ".ps1": true, ".vbs": true,
	".jse": true, ".js": true, ".lnk": true, ".iso": true,
}

// Check inspects only the final path component; it never accesses the file.
func Check(name string) []Finding {
	base := filepath.Base(name)
	findings := make([]Finding, 0, 3)
	if hasBidiControl(base) {
		findings = append(findings, Finding{Code: "bidi-control", Message: "The name contains invisible text-direction controls that can make its order look different."})
	}
	if hasLongSpaceRun(base) {
		findings = append(findings, Finding{Code: "long-spaces", Message: "The name uses a long run of spaces that can hide where the extension begins."})
	}
	if hasDocumentSuffixBeforeRiskyExtension(base) {
		findings = append(findings, Finding{Code: "document-name-before-active-extension", Message: "A document-looking extension appears before an executable or active-file extension."})
	}
	if hasTrailingDotOrSpace(base) {
		findings = append(findings, Finding{Code: "trailing-dot-or-space", Message: "The name ends with a dot or space, which some Windows interfaces normalize or hide."})
	}
	return findings
}

func LooksLikeDocumentPretendingToBeProgram(name string) bool {
	return hasDocumentSuffixBeforeRiskyExtension(filepath.Base(name))
}

func HasDocumentExtension(name string) bool {
	return documentExtensions[strings.ToLower(filepath.Ext(filepath.Base(name)))]
}

func hasBidiControl(name string) bool {
	for _, r := range name {
		if unicode.Is(unicode.Cf, r) || r == '\u202a' || r == '\u202b' || r == '\u202d' || r == '\u202e' || r == '\u2066' || r == '\u2067' || r == '\u2068' || r == '\u2069' {
			return true
		}
	}
	return false
}

func hasLongSpaceRun(name string) bool {
	run := 0
	for _, r := range name {
		if unicode.IsSpace(r) {
			run++
			if run >= 4 {
				return true
			}
		} else {
			run = 0
		}
	}
	return false
}

func hasDocumentSuffixBeforeRiskyExtension(name string) bool {
	clean := strings.TrimRight(name, ". ")
	lastExt := strings.ToLower(filepath.Ext(clean))
	if !riskyExtensions[lastExt] {
		return false
	}
	stem := strings.TrimRight(strings.TrimSuffix(clean, filepath.Ext(clean)), ". ")
	innerExt := strings.ToLower(filepath.Ext(stem))
	return documentExtensions[innerExt]
}

func hasTrailingDotOrSpace(name string) bool {
	return name != strings.TrimRight(name, ". ")
}
