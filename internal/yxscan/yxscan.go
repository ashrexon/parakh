package yxscan

import (
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"sort"
	"sync"
	"time"

	yara "github.com/VirusTotal/yara-x/go"
)

//go:embed rules/*.yar
var ruleFiles embed.FS

var (
	rulesOnce sync.Once
	rules     *yara.Rules
	rulesErr  error
)

const scanTimeout = 3 * time.Second

// Scan applies the locally bundled, reviewed YARA-X rules to one in-memory
// file or archive member. No rule updates or network lookups are performed.
func Scan(data []byte) ([]string, error) {
	rulesOnce.Do(loadRules)
	if rulesErr != nil || rules == nil {
		return nil, errors.New("bundled YARA-X rules are unavailable")
	}
	scanner := yara.NewScanner(rules)
	defer scanner.Destroy()
	scanner.SetTimeout(scanTimeout)
	scanner.FastScan(true)
	results, err := scanner.Scan(data)
	if err != nil {
		return nil, fmt.Errorf("YARA-X scan did not finish: %w", err)
	}
	matches := make([]string, 0, len(results.MatchingRules()))
	for _, rule := range results.MatchingRules() {
		matches = append(matches, rule.Identifier())
	}
	sort.Strings(matches)
	return matches, nil
}

func loadRules() {
	files, err := fs.Glob(ruleFiles, "rules/*.yar")
	if err != nil || len(files) == 0 {
		rulesErr = errors.New("no bundled YARA-X rules were found")
		return
	}
	var source string
	for _, name := range files {
		content, err := ruleFiles.ReadFile(name)
		if err != nil {
			rulesErr = err
			return
		}
		source += string(content) + "\n"
	}
	rules, rulesErr = yara.Compile(source, yara.EnableIncludes(false), yara.ErrorOnSlowPattern(true), yara.ErrorOnSlowLoop(true))
}
