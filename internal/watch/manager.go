package watch

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	maxWatchedFolders  = 32
	maxEntriesPerRoot  = 16_384
	maxChecksPerPoll   = 10
	maxStateBytes      = 1 << 20
	stableObservations = 3
)

type Folder struct {
	Path string `json:"path"`
}

type CheckFunc func(path string)
type NoticeFunc func(code string)

type fileState struct {
	size         int64
	modifiedNano int64
	stable       int
	checked      bool
}

type Manager struct {
	mu        sync.Mutex
	statePath string
	interval  time.Duration
	folders   map[string]struct{}
	files     map[string]fileState
	limited   map[string]bool
	check     CheckFunc
	notice    NoticeFunc
	started   bool
	paused    bool
	stop      chan struct{}
	done      chan struct{}
}

func Open(statePath, downloads string, check CheckFunc, notice NoticeFunc) (*Manager, error) {
	if statePath == "" || check == nil {
		return nil, errors.New("watch manager dependencies are incomplete")
	}
	m := &Manager{
		statePath: statePath,
		interval:  2 * time.Second,
		folders:   make(map[string]struct{}),
		files:     make(map[string]fileState),
		limited:   make(map[string]bool),
		check:     check,
		notice:    notice,
		stop:      make(chan struct{}),
		done:      make(chan struct{}),
	}

	data, err := os.ReadFile(statePath)
	if err == nil {
		if len(data) > maxStateBytes {
			return nil, errors.New("watch-folder settings exceed the size limit")
		}
		var saved []string
		if err := json.Unmarshal(data, &saved); err != nil {
			return nil, fmt.Errorf("read watch-folder settings: %w", err)
		}
		if len(saved) > maxWatchedFolders {
			return nil, errors.New("too many saved watch folders")
		}
		for _, folder := range saved {
			clean, err := validateFolder(folder)
			if err == nil {
				m.folders[clean] = struct{}{}
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read watch-folder settings: %w", err)
	} else if downloads != "" {
		if clean, err := validateFolder(downloads); err == nil {
			m.folders[clean] = struct{}{}
		}
		if err := m.saveLocked(); err != nil {
			return nil, err
		}
	}
	return m, nil
}

func (m *Manager) setIntervalForTest(interval time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.started && interval > 0 {
		m.interval = interval
	}
}

func (m *Manager) Folders() []Folder {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.foldersLocked()
}

func (m *Manager) SetPaused(paused bool) {
	m.mu.Lock()
	m.paused = paused
	m.mu.Unlock()
}

func (m *Manager) Paused() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.paused
}

func (m *Manager) AddFolder(path string) error {
	clean, err := validateFolder(path)
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.folders[clean]; exists {
		return nil
	}
	if len(m.folders) >= maxWatchedFolders {
		return errors.New("the watch-folder limit has been reached")
	}
	m.folders[clean] = struct{}{}
	if m.started {
		m.seedFolderLocked(clean)
	}
	if err := m.saveLocked(); err != nil {
		delete(m.folders, clean)
		return err
	}
	return nil
}

func (m *Manager) RemoveFolder(path string) error {
	clean, err := filepath.Abs(filepath.Clean(path))
	if err != nil {
		return errors.New("invalid watch-folder path")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.folders[clean]; !exists {
		return nil
	}
	delete(m.folders, clean)
	for candidate := range m.files {
		if within(clean, candidate) {
			delete(m.files, candidate)
		}
	}
	delete(m.limited, clean)
	if err := m.saveLocked(); err != nil {
		m.folders[clean] = struct{}{}
		return err
	}
	return nil
}

func (m *Manager) Start() error {
	m.mu.Lock()
	if m.started {
		m.mu.Unlock()
		return nil
	}
	m.started = true
	for folder := range m.folders {
		m.seedFolderLocked(folder)
	}
	interval := m.interval
	m.mu.Unlock()

	go m.run(interval)
	return nil
}

func (m *Manager) Close() {
	m.mu.Lock()
	if !m.started {
		m.mu.Unlock()
		return
	}
	select {
	case <-m.stop:
	default:
		close(m.stop)
	}
	done := m.done
	m.mu.Unlock()
	<-done
}

func (m *Manager) run(interval time.Duration) {
	defer close(m.done)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-m.stop:
			return
		case <-ticker.C:
			m.poll()
		}
	}
}

func (m *Manager) poll() {
	m.mu.Lock()
	if m.paused {
		m.mu.Unlock()
		return
	}
	folders := make([]string, 0, len(m.folders))
	for folder := range m.folders {
		folders = append(folders, folder)
	}
	sort.Strings(folders)
	checks := make([]string, 0)
	for _, folder := range folders {
		present := make(map[string]struct{})
		entries, hitLimit, err := readFolderEntries(folder)
		if err != nil {
			if m.notice != nil && !m.limited[folder] {
				m.limited[folder] = true
				go m.notice("watch-folder-unavailable")
			}
			continue
		}
		if hitLimit && m.notice != nil && !m.limited[folder] {
			m.limited[folder] = true
			go m.notice("watch-folder-entry-limit")
		} else if !hitLimit {
			delete(m.limited, folder)
		}
		for _, entry := range entries {
			if entry.Type()&os.ModeSymlink != 0 || isPartialName(entry.Name()) {
				continue
			}
			info, err := entry.Info()
			if err != nil || !info.Mode().IsRegular() {
				continue
			}
			path := filepath.Join(folder, entry.Name())
			present[path] = struct{}{}
			current := fileState{size: info.Size(), modifiedNano: info.ModTime().UnixNano(), stable: 1}
			previous, exists := m.files[path]
			if exists && previous.size == current.size && previous.modifiedNano == current.modifiedNano {
				current.stable = previous.stable + 1
				current.checked = previous.checked
			}
			if current.stable >= stableObservations && !current.checked && len(checks) < maxChecksPerPoll {
				current.checked = true
				checks = append(checks, path)
			}
			m.files[path] = current
		}
		for path := range m.files {
			if within(folder, path) {
				if _, exists := present[path]; !exists {
					delete(m.files, path)
				}
			}
		}
	}
	m.pruneLocked(folders)
	m.mu.Unlock()

	for index, path := range checks {
		m.mu.Lock()
		if m.paused {
			for _, pending := range checks[index:] {
				state := m.files[pending]
				state.checked = false
				m.files[pending] = state
			}
			m.mu.Unlock()
			return
		}
		m.mu.Unlock()
		m.check(path)
	}
}

func (m *Manager) seedFolderLocked(folder string) {
	entries, _, err := readFolderEntries(folder)
	if err != nil {
		return
	}
	for _, entry := range entries {
		if entry.Type()&os.ModeSymlink != 0 || isPartialName(entry.Name()) {
			continue
		}
		info, err := entry.Info()
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		m.files[filepath.Join(folder, entry.Name())] = fileState{size: info.Size(), modifiedNano: info.ModTime().UnixNano(), stable: stableObservations, checked: true}
	}
}

func readFolderEntries(folder string) ([]os.DirEntry, bool, error) {
	dir, err := os.Open(folder)
	if err != nil {
		return nil, false, err
	}
	entries, readErr := dir.ReadDir(maxEntriesPerRoot + 1)
	closeErr := dir.Close()
	if readErr != nil && !errors.Is(readErr, io.EOF) {
		return nil, false, readErr
	}
	if closeErr != nil {
		return nil, false, closeErr
	}
	hitLimit := len(entries) > maxEntriesPerRoot
	if hitLimit {
		entries = entries[:maxEntriesPerRoot]
	}
	return entries, hitLimit, nil
}

func (m *Manager) pruneLocked(folders []string) {
	for path := range m.files {
		found := false
		for _, folder := range folders {
			if within(folder, path) {
				found = true
				break
			}
		}
		if !found {
			delete(m.files, path)
		}
	}
}

func (m *Manager) foldersLocked() []Folder {
	paths := make([]string, 0, len(m.folders))
	for folder := range m.folders {
		paths = append(paths, folder)
	}
	sort.Strings(paths)
	result := make([]Folder, 0, len(paths))
	for _, path := range paths {
		result = append(result, Folder{Path: path})
	}
	return result
}

func (m *Manager) saveLocked() error {
	if err := os.MkdirAll(filepath.Dir(m.statePath), 0700); err != nil {
		return fmt.Errorf("create watch settings folder: %w", err)
	}
	paths := make([]string, 0, len(m.folders))
	for folder := range m.folders {
		paths = append(paths, folder)
	}
	sort.Strings(paths)
	data, err := json.Marshal(paths)
	if err != nil {
		return err
	}
	temporary, err := os.CreateTemp(filepath.Dir(m.statePath), ".watch-folders-*.tmp")
	if err != nil {
		return fmt.Errorf("create watch settings file: %w", err)
	}
	name := temporary.Name()
	defer os.Remove(name)
	if err := temporary.Chmod(0600); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("set watch settings permissions: %w", err)
	}
	if _, err := temporary.Write(data); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("write watch settings: %w", err)
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("sync watch settings: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("close watch settings: %w", err)
	}
	if err := os.Rename(name, m.statePath); err != nil {
		return fmt.Errorf("save watch settings: %w", err)
	}
	return nil
}

func validateFolder(path string) (string, error) {
	if strings.TrimSpace(path) == "" || len(path) > 32768 {
		return "", errors.New("choose a local folder to watch")
	}
	clean, err := filepath.Abs(filepath.Clean(path))
	if err != nil {
		return "", errors.New("choose a valid folder to watch")
	}
	info, err := os.Lstat(clean)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return "", errors.New("the watch target must be an accessible folder, not a link")
	}
	return clean, nil
}

func within(root, path string) bool {
	relative, err := filepath.Rel(root, path)
	return err == nil && relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator)) && !filepath.IsAbs(relative)
}

func isPartialName(name string) bool {
	lower := strings.ToLower(name)
	for _, suffix := range []string{".crdownload", ".part", ".download", ".partial", ".opdownload", ".filepart"} {
		if strings.HasSuffix(lower, suffix) {
			return true
		}
	}
	return false
}
