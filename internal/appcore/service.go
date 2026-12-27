package appcore

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"

	"github.com/ashrexon/parakh/internal/filetype"
	"github.com/ashrexon/parakh/internal/history"
	"github.com/ashrexon/parakh/internal/scan"
	"github.com/ashrexon/parakh/locales"
)

type CheckFunc func(path, workerPath string) scan.Result

type Service struct {
	store      *history.Store
	workerPath string
	check      CheckFunc
}

const (
	maxFolderFiles    = 100
	maxFolderEntries  = 2048
	maxFolderWalkTime = 5 * time.Second
	maxFolderTime     = 2 * time.Minute
)

type CheckResponse struct {
	Result       scan.Result `json:"result"`
	HistoryID    int64       `json:"history_id,omitempty"`
	HistorySaved bool        `json:"history_saved"`
	Notice       string      `json:"notice,omitempty"`
}

type BatchResponse struct {
	Results    []CheckResponse `json:"results"`
	Notice     string          `json:"notice,omitempty"`
	NoticeCode string          `json:"notice_code,omitempty"`
	Skipped    int             `json:"skipped"`
	Limited    bool            `json:"limited"`
}

func New(store *history.Store, workerPath string, check CheckFunc) (*Service, error) {
	if workerPath == "" || check == nil {
		return nil, errors.New("desktop service dependencies are incomplete")
	}
	return &Service{store: store, workerPath: workerPath, check: check}, nil
}

func (s *Service) CheckFile(path string) (CheckResponse, error) {
	if strings.TrimSpace(path) == "" || len(path) > 32768 {
		return CheckResponse{}, errors.New("choose one local file to check")
	}
	result := s.check(path, s.workerPath)
	if result.FileName == "" || result.Verdict == "" || result.Message == "" {
		return CheckResponse{}, errors.New("the checking worker returned an incomplete result")
	}
	if s.store == nil {
		return CheckResponse{Result: result, Notice: "The result is available, but local history is unavailable."}, nil
	}
	record, err := s.store.Add(result)
	if err != nil {
		return CheckResponse{Result: result, Notice: "The result is available, but local history could not be saved."}, nil
	}
	return CheckResponse{Result: result, HistoryID: record.ID, HistorySaved: true}, nil
}

func (s *Service) CheckTarget(path string) (BatchResponse, error) {
	if strings.TrimSpace(path) == "" || len(path) > 32768 {
		return BatchResponse{}, errors.New("choose a local file or folder to check")
	}
	info, err := os.Lstat(path)
	if err != nil {
		return BatchResponse{Results: []CheckResponse{unavailableResult(filepath.Base(path), "Parakh could not access this item.")}}, nil
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return BatchResponse{Results: []CheckResponse{unavailableResult(filepath.Base(path), "Parakh does not follow links when checking files or folders.")}}, nil
	}
	if !info.IsDir() {
		result, err := s.CheckFile(path)
		if err != nil {
			return BatchResponse{}, err
		}
		return BatchResponse{Results: []CheckResponse{result}}, nil
	}
	return s.checkFolder(path)
}

func (s *Service) checkFolder(root string) (BatchResponse, error) {
	paths, skipped, limited, walkErr := collectFolder(root)
	response := BatchResponse{Results: make([]CheckResponse, 0, len(paths)), Skipped: skipped, Limited: limited}
	if walkErr != nil {
		return BatchResponse{Results: []CheckResponse{unavailableResult(filepath.Base(root), "Parakh could not read the folder structure.")}}, nil
	}
	if len(paths) == 0 {
		if response.Limited {
			response.NoticeCode = "folder-no-file-limited"
			response.Notice = "The folder traversal limit was reached before Parakh found a regular file. No clean result was produced."
		} else if response.Skipped > 0 {
			response.NoticeCode = "folder-no-file-skipped"
			response.Notice = "No regular files were available to check. Some folder items could not be inspected."
		} else {
			response.NoticeCode = "folder-empty"
			response.Notice = "No regular files were found in this folder."
		}
		return response, nil
	}
	started := time.Now()
	for _, path := range paths {
		if time.Since(started) >= maxFolderTime {
			response.Limited = true
			break
		}
		result, err := s.CheckFile(path)
		if err != nil {
			response.Results = append(response.Results, unavailableResult(filepath.Base(path), "Parakh could not complete this item's check."))
			continue
		}
		response.Results = append(response.Results, result)
	}
	if response.Limited {
		response.NoticeCode = "folder-limit"
		response.Notice = fmt.Sprintf("The folder limit was reached. Parakh checked %d items and did not check the rest; treat the folder as incomplete.", len(response.Results))
	} else if response.Skipped > 0 {
		response.NoticeCode = "folder-skipped"
		response.Notice = fmt.Sprintf("Parakh checked %d regular files and skipped %d links, special, or unreadable items. This folder check is incomplete.", len(response.Results), response.Skipped)
	} else {
		response.NoticeCode = "folder-results"
		response.Notice = fmt.Sprintf("Parakh checked %d files separately. Each file has its own result; this is not one verdict for the folder.", len(response.Results))
	}
	return response, nil
}

func collectFolder(root string) ([]string, int, bool, error) {
	paths := make([]string, 0, 32)
	skipped := 0
	limited := false
	visited := 0
	walkStarted := time.Now()

	var visit func(string, bool) error
	visit = func(folder string, isRoot bool) error {
		remaining := maxFolderEntries - visited
		if remaining <= 0 || time.Since(walkStarted) > maxFolderWalkTime {
			limited = true
			return nil
		}
		entries, overflow, err := readDirectoryEntries(folder, remaining)
		if err != nil {
			if isRoot {
				return err
			}
			skipped++
			return nil
		}
		for _, entry := range entries {
			if time.Since(walkStarted) > maxFolderWalkTime {
				limited = true
				return nil
			}
			visited++
			path := filepath.Join(folder, entry.Name())
			info, err := entry.Info()
			if err != nil {
				skipped++
				continue
			}
			if info.Mode()&os.ModeSymlink != 0 {
				skipped++
				continue
			}
			if info.IsDir() {
				if err := visit(path, false); err != nil {
					return err
				}
				if limited {
					return nil
				}
				continue
			}
			if !info.Mode().IsRegular() {
				skipped++
				continue
			}
			if len(paths) == maxFolderFiles {
				limited = true
				return nil
			}
			paths = append(paths, path)
		}
		if overflow {
			limited = true
		}
		return nil
	}

	err := visit(root, true)
	return paths, skipped, limited, err
}

func readDirectoryEntries(folder string, limit int) ([]os.DirEntry, bool, error) {
	dir, err := os.Open(folder)
	if err != nil {
		return nil, false, err
	}
	entries, readErr := dir.ReadDir(limit + 1)
	closeErr := dir.Close()
	if readErr != nil && !errors.Is(readErr, io.EOF) {
		return nil, false, readErr
	}
	if closeErr != nil {
		return nil, false, closeErr
	}
	overflow := len(entries) > limit
	if overflow {
		entries = entries[:limit]
	}
	return entries, overflow, nil
}

func unavailableResult(name, message string) CheckResponse {
	if name == "" || name == "." || name == string(filepath.Separator) {
		name = "Selected item"
	}
	return CheckResponse{Result: scan.Result{
		FileName: name,
		Verdict:  scan.CouldNotCheck,
		Message:  "Couldn't check this item. " + message,
		Reasons:  []scan.Reason{{Code: "item-unavailable", Message: message}},
	}}
}

func (s *Service) History() ([]history.Record, error) {
	if s.store == nil {
		return nil, errors.New("local history is unavailable")
	}
	return s.store.List(500)
}

func (s *Service) DeleteHistory(id int64) error {
	if s.store == nil {
		return errors.New("local history is unavailable")
	}
	return s.store.Delete(id)
}

func (s *Service) ReportText(id int64, language string) (string, error) {
	if s.store == nil {
		return "", errors.New("local history is unavailable")
	}
	record, err := s.store.Get(id)
	if err != nil {
		return "", err
	}
	result := record.Result
	var report strings.Builder
	fmt.Fprintln(&report, locales.Text(language, "report.title"))
	fmt.Fprintln(&report, "========================")
	fmt.Fprintf(&report, "%s: %s\n", locales.Text(language, "report.checked"), record.CreatedAt.UTC().Format("2006-01-02 15:04:05 UTC"))
	fmt.Fprintf(&report, "%s: %s\n", locales.Text(language, "report.fileName"), reportLine(result.FileName))
	fmt.Fprintf(&report, "%s: %s\n", locales.Text(language, "report.verdict"), locales.Text(language, "verdict."+string(result.Verdict)))
	fmt.Fprintf(&report, "%s: %s\n", locales.Text(language, "report.summary"), locales.Text(language, "summary."+string(result.Verdict)))
	if result.Detected.Label != "" {
		fmt.Fprintf(&report, "%s: %s (%s)\n", locales.Text(language, "report.detectedType"), localizedDetectedType(language, result.Detected), localizedConfidence(language, result.Detected.Confidence))
	}
	if result.SHA256 != "" {
		fmt.Fprintf(&report, "SHA-256: %s\n", result.SHA256)
	}
	fmt.Fprintf(&report, "%s: %s\n", locales.Text(language, "report.checksComplete"), localizedYesNo(language, result.ChecksReady))
	fmt.Fprintln(&report, "\n"+locales.Text(language, "report.reasons"))
	for _, reason := range result.Reasons {
		fmt.Fprintf(&report, "- %s\n", reportLine(localizedReason(language, reason, result)))
	}
	if len(result.ArchiveItems) > 0 {
		fmt.Fprintln(&report, "\n"+locales.Text(language, "report.archiveItems"))
		for _, item := range result.ArchiveItems {
			fmt.Fprintf(&report, "- %s: %s\n", reportLine(item.Name), locales.Text(language, "verdict."+string(item.Verdict)))
		}
	}
	fmt.Fprintln(&report, "\n"+locales.Text(language, "report.coverage"))
	fmt.Fprintln(&report, locales.Text(language, "report.disclaimer"))
	return report.String(), nil
}

func localizedReason(language string, reason scan.Reason, result scan.Result) string {
	text := locales.Text(language, "reason."+reason.Code)
	if reason.Code == "yara-x-match" {
		text = strings.ReplaceAll(text, "{matches}", strings.Join(result.RuleMatches, ", "))
	}
	return text
}

func localizedType(language string, kind filetype.Kind) string {
	keys := map[filetype.Kind]string{
		filetype.PDFDocument: "pdf_document", filetype.OLEDocument: "ole_document", filetype.ZIPArchive: "zip_archive",
		filetype.SevenZip: "seven_zip", filetype.RARArchive: "rar_archive", filetype.GZIPArchive: "gzip_archive",
		filetype.PNGImage: "png_image", filetype.JPEGImage: "jpeg_image", filetype.GIFImage: "gif_image",
		filetype.Shortcut: "shortcut", filetype.ISOImage: "iso_image", filetype.ELFProgram: "elf_program",
		filetype.MachOProgram: "macho_program", filetype.WindowsProgram: "windows_program", filetype.Script: "script",
		filetype.PlainText: "plain_text", filetype.Unknown: "unknown",
	}
	if key, ok := keys[kind]; ok {
		return locales.Text(language, "type."+key)
	}
	return locales.Text(language, "type.unknown")
}

func localizedDetectedType(language string, detected filetype.Info) string {
	if detected.Kind == filetype.Unknown && strings.HasPrefix(strings.ToLower(detected.Label), "possible") {
		return locales.Text(language, "type.unknown_program")
	}
	return localizedType(language, detected.Kind)
}

func localizedConfidence(language, confidence string) string {
	keys := map[string]string{
		"signature": "signature", "PE signature": "pe", "MZ header only": "mz", "interpreter line": "interpreter",
		"text content and extension": "textExtension", "text heuristic": "text", "none": "none",
	}
	if key, ok := keys[confidence]; ok {
		return locales.Text(language, "details.confidence."+key)
	}
	return locales.Text(language, "details.confidence.none")
}

func localizedYesNo(language string, value bool) string {
	if value {
		return locales.Text(language, "report.yes")
	}
	return locales.Text(language, "report.no")
}

func (s *Service) ReportFilenameForID(id int64) (string, error) {
	if s.store == nil {
		return "", errors.New("local history is unavailable")
	}
	record, err := s.store.Get(id)
	if err != nil {
		return "", err
	}
	return ReportFilename(record.Result.FileName), nil
}

func ReportFilename(name string) string {
	name = strings.ReplaceAll(name, "\\", "/")
	base := strings.TrimSuffix(filepath.Base(name), filepath.Ext(name))
	base = strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) || unicode.IsNumber(r) || strings.ContainsRune(" -_.()", r) {
			return r
		}
		return -1
	}, base)
	base = strings.TrimSpace(base)
	if base == "" || base == "." || base == string(filepath.Separator) {
		base = "parakh-check"
	}
	return base + "-parakh-report.txt"
}

func reportLine(value string) string {
	return strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == '\t' || unicode.IsControl(r) {
			return ' '
		}
		return r
	}, value)
}
