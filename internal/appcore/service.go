package appcore

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"

	"github.com/ashrexon/parakh/internal/history"
	"github.com/ashrexon/parakh/internal/scan"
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
	Results []CheckResponse `json:"results"`
	Notice  string          `json:"notice,omitempty"`
	Skipped int             `json:"skipped"`
	Limited bool            `json:"limited"`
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
	paths := make([]string, 0, 32)
	response := BatchResponse{Results: make([]CheckResponse, 0, 32)}
	walkStarted := time.Now()
	visited := 0
	walkErr := filepath.WalkDir(root, func(current string, entry fs.DirEntry, err error) error {
		visited++
		if visited > maxFolderEntries || time.Since(walkStarted) > maxFolderWalkTime {
			response.Limited = true
			return fs.SkipAll
		}
		if err != nil {
			response.Skipped++
			return nil
		}
		if entry.Type()&os.ModeSymlink != 0 {
			response.Skipped++
			return nil
		}
		if entry.IsDir() {
			return nil
		}
		info, err := entry.Info()
		if err != nil || !info.Mode().IsRegular() {
			response.Skipped++
			return nil
		}
		if len(paths) == maxFolderFiles {
			response.Limited = true
			return fs.SkipAll
		}
		paths = append(paths, current)
		return nil
	})
	if walkErr != nil {
		return BatchResponse{Results: []CheckResponse{unavailableResult(filepath.Base(root), "Parakh could not read the folder structure.")}}, nil
	}
	if len(paths) == 0 {
		if response.Limited {
			response.Notice = "The folder traversal limit was reached before Parakh found a regular file. No clean result was produced."
		} else if response.Skipped > 0 {
			response.Notice = "No regular files were available to check. Some folder items could not be inspected."
		} else {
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
		response.Notice = fmt.Sprintf("The folder limit was reached. Parakh checked %d items and did not check the rest; treat the folder as incomplete.", len(response.Results))
	} else if response.Skipped > 0 {
		response.Notice = fmt.Sprintf("Parakh checked %d regular files and skipped %d links, special, or unreadable items. This folder check is incomplete.", len(response.Results), response.Skipped)
	} else {
		response.Notice = fmt.Sprintf("Parakh checked %d files separately. Each file has its own result; this is not one verdict for the folder.", len(response.Results))
	}
	return response, nil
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

func (s *Service) ReportText(id int64) (string, error) {
	if s.store == nil {
		return "", errors.New("local history is unavailable")
	}
	record, err := s.store.Get(id)
	if err != nil {
		return "", err
	}
	result := record.Result
	var report strings.Builder
	fmt.Fprintln(&report, "PARAKH FILE CHECK REPORT")
	fmt.Fprintln(&report, "========================")
	fmt.Fprintf(&report, "Checked: %s\n", record.CreatedAt.UTC().Format("2006-01-02 15:04:05 UTC"))
	fmt.Fprintf(&report, "File name: %s\n", reportLine(result.FileName))
	fmt.Fprintf(&report, "Verdict: %s\n", scan.HumanVerdict(result.Verdict))
	fmt.Fprintf(&report, "Summary: %s\n", reportLine(result.Message))
	if result.Detected.Label != "" {
		fmt.Fprintf(&report, "Detected type: %s (%s)\n", result.Detected.Label, result.Detected.Confidence)
	}
	if result.SHA256 != "" {
		fmt.Fprintf(&report, "SHA-256: %s\n", result.SHA256)
	}
	fmt.Fprintf(&report, "Checks complete for type: %t\n", result.ChecksReady)
	fmt.Fprintln(&report, "\nReasons")
	for _, reason := range result.Reasons {
		fmt.Fprintf(&report, "- %s\n", reportLine(reason.Message))
	}
	if len(result.ArchiveItems) > 0 {
		fmt.Fprintln(&report, "\nArchive items")
		for _, item := range result.ArchiveItems {
			fmt.Fprintf(&report, "- %s: %s\n", reportLine(item.Name), scan.HumanVerdict(item.Verdict))
		}
	}
	fmt.Fprintln(&report, "\nCoverage note: this early build includes only a harmless YARA-X test signature, not broad malware-signature coverage.")
	fmt.Fprintln(&report, "This report records the checks Parakh completed. It is not a guarantee that a file is harmless. Parakh does not replace endpoint protection.")
	return report.String(), nil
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
