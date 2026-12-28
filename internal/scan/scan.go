package scan

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/ashrexon/parakh/internal/archivecheck"
	"github.com/ashrexon/parakh/internal/filetype"
	"github.com/ashrexon/parakh/internal/namecheck"
	"github.com/ashrexon/parakh/internal/officecheck"
	"github.com/ashrexon/parakh/internal/pdfcheck"
	"github.com/ashrexon/parakh/internal/signature"
	"github.com/ashrexon/parakh/internal/yxscan"
)

const MaxFileBytes int64 = 200 << 20
const signatureBytes = 0x8006

type Verdict string

const (
	DontOpen            Verdict = "dont_open"
	BeCareful           Verdict = "be_careful"
	CouldNotCheck       Verdict = "could_not_check"
	NoWarningSignsFound Verdict = "no_warning_signs_found"
)

type Reason struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

type Result struct {
	FileName       string          `json:"file_name"`
	SHA256         string          `json:"sha256,omitempty"`
	Detected       filetype.Info   `json:"detected_type"`
	Signature      signature.State `json:"signature,omitempty"`
	Extension      string          `json:"extension,omitempty"`
	Verdict        Verdict         `json:"verdict"`
	Message        string          `json:"message"`
	Reasons        []Reason        `json:"reasons"`
	ChecksReady    bool            `json:"checks_complete_for_type"`
	ArchiveEntries int             `json:"archive_entries,omitempty"`
	ExpandedBytes  uint64          `json:"archive_unpacked_bytes,omitempty"`
	ArchiveItems   []ArchiveItem   `json:"archive_items,omitempty"`
	RuleMatches    []string        `json:"rule_matches,omitempty"`
}

type ArchiveItem struct {
	Name        string          `json:"name"`
	Detected    filetype.Info   `json:"detected_type"`
	Signature   signature.State `json:"signature,omitempty"`
	SHA256      string          `json:"sha256"`
	Verdict     Verdict         `json:"verdict"`
	Message     string          `json:"message"`
	Reasons     []Reason        `json:"reasons,omitempty"`
	RuleMatches []string        `json:"rule_matches,omitempty"`
}

func Analyze(path string) Result {
	name := filepath.Base(path)
	result := Result{FileName: name, Extension: strings.ToLower(filepath.Ext(name)), Reasons: []Reason{}}
	if name == "." || name == string(filepath.Separator) || name == "" {
		return couldNotCheck(result, "invalid-path", "Choose a regular file to check.")
	}

	info, err := os.Lstat(path)
	if err != nil {
		return couldNotCheck(result, "file-unavailable", "Parakh could not access this file.")
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return couldNotCheck(result, "not-regular-file", "Parakh only checks regular files, not links, folders, or special devices.")
	}
	if info.Size() > MaxFileBytes {
		return couldNotCheck(result, "file-size-limit", "This file is larger than Parakh's 200 MB check limit.")
	}

	f, err := os.Open(path)
	if err != nil {
		return couldNotCheck(result, "file-open-failed", "Parakh could not read this file.")
	}
	defer f.Close()
	return AnalyzeOpened(name, f)
}

// AnalyzeOpened performs all content reads through an already-open file. The
// worker owns the handle; the parent process only opens and transfers it.
func AnalyzeOpened(name string, f *os.File) Result {
	name = filepath.Base(name)
	result := Result{FileName: name, Extension: strings.ToLower(filepath.Ext(name)), Reasons: []Reason{}}
	if f == nil || name == "." || name == string(filepath.Separator) || name == "" {
		return couldNotCheck(result, "invalid-input", "Parakh could not prepare this file for checking.")
	}
	openedInfo, err := f.Stat()
	if err != nil || !openedInfo.Mode().IsRegular() {
		return couldNotCheck(result, "file-changed", "The file changed while Parakh was preparing to check it.")
	}
	if openedInfo.Size() > MaxFileBytes {
		return couldNotCheck(result, "file-size-limit", "This file is larger than Parakh's 200 MB check limit.")
	}

	maxPrefix := signatureBytes
	if openedInfo.Size() < int64(maxPrefix) {
		maxPrefix = int(openedInfo.Size())
	}
	prefix := make([]byte, maxPrefix)
	n, readErr := f.ReadAt(prefix, 0)
	if readErr != nil && !errors.Is(readErr, io.EOF) && !errors.Is(readErr, io.ErrUnexpectedEOF) {
		return couldNotCheck(result, "file-read-failed", "Parakh could not finish reading this file.")
	}
	prefix = prefix[:n]
	result.Detected = filetype.Detect(name, prefix)

	h := sha256.New()
	_, _ = h.Write(prefix)
	remainingLimit := MaxFileBytes - int64(n) + 1
	if remainingLimit < 1 {
		remainingLimit = 1
	}
	read, err := io.Copy(h, io.NewSectionReader(f, int64(n), remainingLimit))
	if err != nil {
		return couldNotCheck(result, "file-read-failed", "Parakh could not finish reading this file.")
	}
	if int64(n)+read > MaxFileBytes {
		return couldNotCheck(result, "file-size-limit", "This file grew past Parakh's 200 MB check limit while it was being read.")
	}
	if int64(n)+read != openedInfo.Size() {
		return couldNotCheck(result, "file-changed", "The file changed while Parakh was checking it.")
	}
	result.SHA256 = hex.EncodeToString(h.Sum(nil))
	content, err := io.ReadAll(io.NewSectionReader(f, 0, openedInfo.Size()))
	if err != nil || int64(len(content)) != openedInfo.Size() {
		return couldNotCheck(result, "file-read-failed", "Parakh could not finish the content checks.")
	}
	matches, err := yxscan.Scan(content)
	if err != nil {
		return couldNotCheck(result, "rule-check-failed", "Parakh could not finish its local pattern check.")
	}
	result.RuleMatches = matches
	if len(matches) > 0 {
		return ruleMatch(result, matches)
	}

	findings := namecheck.Check(name)
	for _, finding := range findings {
		result.Reasons = append(result.Reasons, Reason{Code: finding.Code, Message: finding.Message})
	}
	if result.Detected.Kind == filetype.ZIPArchive {
		return analyzeArchive(result, f, openedInfo.Size())
	}
	if result.Detected.Kind == filetype.PDFDocument {
		return analyzePDF(result, content)
	}
	if result.Detected.Kind == filetype.OLEDocument {
		return analyzeLegacyOffice(result, f, openedInfo.Size())
	}
	if result.Detected.Kind == filetype.WindowsProgram && !namecheck.HasDocumentExtension(result.FileName) && !namecheck.LooksLikeDocumentPretendingToBeProgram(result.FileName) {
		result.Signature = signature.CheckOpenedFile(f)
	}
	return decide(result)
}

func analyzeArchive(result Result, reader io.ReaderAt, size int64) Result {
	memberMatches := make(map[string][]string)
	memberOffice := make(map[string][]officecheck.Finding)
	memberOfficeChecked := make(map[string]bool)
	report, archiveErr := archivecheck.InspectWithVisitor(reader, size, result.FileName, archivecheck.DefaultLimits, func(member archivecheck.Member, content []byte) error {
		matches, err := yxscan.Scan(content)
		if err != nil {
			return err
		}
		if len(matches) > 0 {
			memberMatches[member.Name] = matches
		}
		if member.Type.Kind == filetype.OLEDocument && isLegacyOfficeDocument(member.Path) {
			findings, err := officecheck.InspectLegacy(bytes.NewReader(content), int64(len(content)))
			if err != nil {
				return err
			}
			memberOfficeChecked[member.Name] = true
			memberOffice[member.Name] = findings
		}
		return nil
	})
	result.ArchiveEntries = len(report.Members)
	result.ExpandedBytes = report.TotalUnpackedBytes
	result.ArchiveItems = make([]ArchiveItem, 0, len(report.Members))
	needsCheck := archiveErr != nil
	beCareful := false
	var doNotOpen *ArchiveItem
	type dllPair struct{ program, dll string }
	pairs := make(map[string]dllPair)

	for _, member := range report.Members {
		base := path.Base(strings.ReplaceAll(member.Name, "\\", "/"))
		memberPath := strings.ReplaceAll(member.Path, "\\", "/")
		if member.Type.Kind == filetype.WindowsProgram {
			pairKey := member.Container + "!" + path.Dir(memberPath)
			pair := pairs[pairKey]
			switch strings.ToLower(filepath.Ext(memberPath)) {
			case ".dll":
				if member.Signature == signature.Unsigned {
					pair.dll = member.Name
				}
			case ".exe", ".com", ".scr":
				pair.program = member.Name
			}
			pairs[pairKey] = pair
		}
		itemResult := decide(Result{
			FileName:  base,
			Extension: strings.ToLower(filepath.Ext(base)),
			Detected:  member.Type,
			Signature: member.Signature,
			Reasons:   []Reason{},
		})
		if matches := memberMatches[member.Name]; len(matches) > 0 {
			itemResult.RuleMatches = matches
			itemResult = ruleMatch(itemResult, matches)
		}
		if memberOfficeChecked[member.Name] {
			itemResult = legacyOfficeResult(Result{
				FileName:  base,
				Detected:  member.Type,
				Signature: member.Signature,
				Reasons:   []Reason{},
			}, memberOffice[member.Name])
		}
		if member.Type.Kind == filetype.ZIPArchive && len(member.NameFindings) == 0 {
			continue
		}
		if member.Type.Kind == filetype.Script || member.Type.Kind == filetype.Shortcut {
			itemResult.Verdict = DontOpen
			itemResult.Message = "Don't open this archive. It contains a script or shortcut that can start an action."
			itemResult.Reasons = append(itemResult.Reasons, Reason{Code: "active-file-in-archive", Message: "Scripts and shortcuts inside received archives are treated as high risk."})
		}
		item := ArchiveItem{
			Name:        member.Name,
			Detected:    member.Type,
			Signature:   member.Signature,
			SHA256:      member.SHA256,
			Verdict:     itemResult.Verdict,
			Message:     itemResult.Message,
			Reasons:     itemResult.Reasons,
			RuleMatches: itemResult.RuleMatches,
		}
		result.ArchiveItems = append(result.ArchiveItems, item)
		switch itemResult.Verdict {
		case DontOpen:
			if doNotOpen == nil {
				copy := item
				doNotOpen = &copy
			}
		case CouldNotCheck:
			needsCheck = true
		case BeCareful:
			beCareful = true
		}
	}

	officeFindings, officeErr := inspectOfficeIfApplicable(result.FileName, reader, size)
	if officeErr != nil {
		needsCheck = true
		result.Reasons = append(result.Reasons, Reason{Code: "office-check-incomplete", Message: "Parakh could not finish checking Office macros, relationships, and automatic-action markers."})
	}
	for _, finding := range officeFindings {
		result.Reasons = append(result.Reasons, Reason{Code: finding.Code, Message: finding.Message})
		beCareful = true
	}
	if doNotOpen == nil {
		for _, pair := range pairs {
			if pair.program != "" && pair.dll != "" {
				item := ArchiveItem{
					Name:    pair.program,
					Verdict: DontOpen,
					Message: "A program is packaged beside an unsigned DLL.",
					Reasons: []Reason{{Code: "program-with-unsigned-dll", Message: "Program and unsigned DLL are side by side in the received archive."}},
				}
				result.ArchiveItems = append(result.ArchiveItems, item)
				doNotOpen = &item
				break
			}
		}
	}

	if doNotOpen != nil {
		result.Verdict = DontOpen
		result.Message = "Don't open this archive. It contains a file that can start code or take an action."
		result.Reasons = append(result.Reasons, Reason{Code: "dangerous-archive-member", Message: "Inside the archive: " + doNotOpen.Name + ". " + doNotOpen.Message})
		result.ChecksReady = !needsCheck
		return result
	}
	if archiveErr != nil {
		if errors.Is(archiveErr, archivecheck.ErrLimit) {
			result.Reasons = append(result.Reasons, Reason{Code: "archive-limit", Message: "The archive exceeded a safety limit for file size, total unpacked data, entry count, or nesting depth."})
		} else {
			result.Reasons = append(result.Reasons, Reason{Code: "archive-unreadable", Message: "The archive is damaged, password-protected, or uses a format Parakh could not inspect."})
		}
	}
	if needsCheck {
		return couldNotCheck(result, "archive-incomplete-check", "Parakh could not fully check every file in this archive.")
	}
	if beCareful {
		result.Verdict = BeCareful
		result.Message = "Be careful. This archive contains a file or document feature that needs a closer check before opening."
		result.ChecksReady = true
		return result
	}
	result.Verdict = NoWarningSignsFound
	result.Message = "No warning signs were found in the archive checks available here. New or unknown threats can still be missed."
	result.ChecksReady = true
	return result
}

func analyzePDF(result Result, content []byte) Result {
	inspection := pdfcheck.Inspect(content)
	for _, finding := range inspection.Findings {
		result.Reasons = append(result.Reasons, Reason{Code: "pdf-active-content", Message: "PDF action marker found: /" + finding + "."})
	}
	if inspection.PasswordProtected {
		return couldNotCheck(result, "pdf-password-protected", "This PDF appears to require a password. Ask the sender for an accessible copy or ask IT to check it.")
	}
	if !inspection.Complete {
		return couldNotCheck(result, "pdf-check-incomplete", "The PDF uses encrypted, damaged, or unsupported content that Parakh could not fully inspect.")
	}
	if len(inspection.Findings) > 0 {
		result.Verdict = BeCareful
		result.Message = "Be careful. This PDF contains an action or embedded-content marker that should be reviewed before opening."
		result.ChecksReady = true
		return result
	}
	result.Verdict = NoWarningSignsFound
	result.Message = "No warning signs were found by Parakh's PDF action checks. New or unsupported threats can still be missed."
	result.ChecksReady = true
	return result
}

func analyzeLegacyOffice(result Result, reader io.ReaderAt, size int64) Result {
	if !isLegacyOfficeDocument(result.FileName) {
		return couldNotCheck(result, "legacy-office-check-incomplete", "Parakh identified an older Office document format it cannot inspect yet.")
	}
	findings, err := officecheck.InspectLegacy(reader, size)
	if err != nil {
		return couldNotCheck(result, "legacy-office-check-incomplete", "Parakh could not finish checking this older Office document's macro storage.")
	}
	return legacyOfficeResult(result, findings)
}

func legacyOfficeResult(result Result, findings []officecheck.Finding) Result {
	if len(findings) > 0 {
		for _, finding := range findings {
			result.Reasons = append(result.Reasons, Reason{Code: finding.Code, Message: finding.Message})
		}
		result.Verdict = BeCareful
		result.Message = "Be careful. This older Office document contains a macro storage area that should be reviewed before opening."
		result.ChecksReady = true
		return result
	}
	if len(result.Reasons) > 0 {
		result.Verdict = BeCareful
		result.Message = "Be careful. This file name has a detail that should be checked before opening."
		result.ChecksReady = true
		return result
	}
	result.Verdict = NoWarningSignsFound
	result.Message = "No macro storage was found by Parakh's legacy Office checks. Other document behavior can still be missed."
	result.ChecksReady = true
	return result
}

func isLegacyOfficeDocument(name string) bool {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".doc", ".xls", ".ppt":
		return true
	default:
		return false
	}
}

func inspectOfficeIfApplicable(name string, reader io.ReaderAt, size int64) ([]officecheck.Finding, error) {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".doc", ".xls", ".ppt":
		return officecheck.InspectLegacy(reader, size)
	case ".docx", ".docm", ".dotx", ".dotm", ".xlsx", ".xlsm", ".xltx", ".xltm", ".pptx", ".pptm", ".potx", ".potm":
		return officecheck.Inspect(reader, size)
	default:
		return nil, nil
	}
}

func ruleMatch(result Result, matches []string) Result {
	result.Verdict = DontOpen
	result.Message = "Don't open this file. It matched a locally bundled YARA-X detection rule."
	result.Reasons = append(result.Reasons, Reason{Code: "yara-x-match", Message: "Matched local rule: " + strings.Join(matches, ", ") + "."})
	return result
}

func decide(result Result) Result {
	kind := result.Detected.Kind
	if kind == filetype.WindowsProgram && (namecheck.HasDocumentExtension(result.FileName) || namecheck.LooksLikeDocumentPretendingToBeProgram(result.FileName)) {
		result.Verdict = DontOpen
		result.Message = "Don't open this file. Its contents look like a program, but its name is dressed up as a document."
		result.Reasons = append(result.Reasons, Reason{Code: "program-disguised-as-document", Message: "The file has a confirmed Windows executable signature, but its name ends in or imitates a document extension."})
		result.ChecksReady = true
		return result
	}
	if len(result.Reasons) > 0 {
		result.Verdict = BeCareful
		result.Message = "Be careful. The file name has a trick that should be checked before you open it."
		result.ChecksReady = true
		return result
	}

	switch kind {
	case filetype.PNGImage, filetype.JPEGImage, filetype.GIFImage, filetype.PlainText:
		result.Verdict = NoWarningSignsFound
		result.Message = "No warning signs were found by the checks available here. New or unknown threats can still be missed."
		result.ChecksReady = true
	case filetype.OLEDocument:
		return couldNotCheck(result, "legacy-office-check-incomplete", "Parakh identified a legacy Office document but cannot fully inspect its active content yet.")
	case filetype.PDFDocument:
		return couldNotCheck(result, "pdf-check-incomplete", "Parakh could not finish its PDF active-content checks.")
	case filetype.ZIPArchive, filetype.GZIPArchive, filetype.RARArchive, filetype.SevenZip:
		return couldNotCheck(result, "archive-check-pending", "Parakh identified an archive, but its contents have not been checked yet.")
	case filetype.WindowsProgram, filetype.ELFProgram, filetype.MachOProgram:
		if kind != filetype.WindowsProgram {
			return couldNotCheck(result, "program-signature-check-pending", "Parakh identified a program type whose signature checks are not available on this system.")
		}
		switch result.Signature {
		case signature.Unsigned:
			result.Verdict = BeCareful
			result.Message = "Be careful. This program has no embedded digital signature. Only open it if you expected it and verified it with the sender."
			result.Reasons = append(result.Reasons, Reason{Code: "unsigned-program", Message: "No Authenticode certificate table was present in the program."})
			result.ChecksReady = true
			return result
		case signature.Invalid:
			result.Verdict = BeCareful
			result.Message = "Be careful. Parakh could not validate this program's signature."
			result.Reasons = append(result.Reasons, Reason{Code: "invalid-program-signature", Message: "The program header or signature was invalid."})
			result.ChecksReady = true
			return result
		case signature.PresentButNotVerified:
			result.Verdict = BeCareful
			result.Message = "Be careful. A signature is present, but Parakh cannot verify a program while it remains inside an archive."
			result.Reasons = append(result.Reasons, Reason{Code: "program-signature-unverified", Message: "A certificate table is present, but this archived program was not extracted for signature verification."})
			result.ChecksReady = true
			return result
		case signature.Trusted:
			result.Verdict = NoWarningSignsFound
			result.Message = "No warning signs were found by the signature and local pattern checks. New or unknown threats can still be missed."
			result.ChecksReady = true
			return result
		default:
			return couldNotCheck(result, "program-signature-unavailable", "Parakh could not verify this program's signature on this system.")
		}
	case filetype.Script, filetype.Shortcut, filetype.ISOImage:
		result.Verdict = BeCareful
		result.Message = "Be careful. This file can start code or mount content. Only use it if you expected it and verified the sender."
		result.Reasons = append(result.Reasons, Reason{Code: "active-file-type", Message: "Scripts, shortcuts, and disk images can trigger actions when opened."})
		result.ChecksReady = true
		return result
	default:
		return couldNotCheck(result, "file-type-unknown", "Parakh could not identify this file type well enough to check it.")
	}
	return result
}

func couldNotCheck(result Result, code, message string) Result {
	result.Verdict = CouldNotCheck
	result.Message = "Couldn't check this file. " + message
	result.ChecksReady = false
	result.Reasons = append(result.Reasons, Reason{Code: code, Message: message})
	return result
}

func HumanVerdict(v Verdict) string {
	switch v {
	case DontOpen:
		return "DON'T OPEN"
	case BeCareful:
		return "BE CAREFUL"
	case CouldNotCheck:
		return "COULDN'T CHECK"
	case NoWarningSignsFound:
		return "NO WARNING SIGNS FOUND"
	default:
		return fmt.Sprintf("UNKNOWN VERDICT (%s)", v)
	}
}
