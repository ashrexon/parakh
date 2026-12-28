//go:build desktop

package main

import (
	"embed"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"unicode"

	"github.com/ashrexon/parakh/internal/appcore"
	"github.com/ashrexon/parakh/internal/history"
	"github.com/ashrexon/parakh/internal/scan"
	"github.com/ashrexon/parakh/internal/startup"
	"github.com/ashrexon/parakh/internal/watch"
	"github.com/ashrexon/parakh/internal/worker"
	"github.com/ashrexon/parakh/locales"
	"github.com/wailsapp/wails/v3/pkg/application"
	"github.com/wailsapp/wails/v3/pkg/events"
	"github.com/wailsapp/wails/v3/pkg/icons"
	"github.com/wailsapp/wails/v3/pkg/services/notifications"
)

//go:embed all:frontend/dist
var frontend embed.FS

func main() {
	if err := run(); err != nil {
		log.Printf("Parakh could not start: %v", err)
		os.Exit(1)
	}
}

func run() error {
	background := hasArgument(os.Args[1:], "--background")
	store, historyErr := openHistory()
	if historyErr != nil {
		log.Printf("Local history is unavailable: %v", historyErr)
	}
	workerPath := workerExecutablePath()
	core, err := appcore.New(store, workerPath, worker.CheckPath)
	if err != nil {
		if store != nil {
			_ = store.Close()
		}
		return err
	}
	var watcher *watch.Manager
	var window *application.WebviewWindow
	var trayOpen, trayPause, trayQuit *application.MenuItem
	var notificationSequence atomic.Uint64
	notificationResults := newNotificationCache()
	notificationService := notifications.New()
	service := &DesktopService{core: core, language: "en"}
	service.refreshTray = func() {
		language := service.currentLanguage()
		if trayOpen != nil {
			trayOpen.SetLabel(locales.Text(language, "tray.open"))
		}
		if trayPause != nil {
			paused := service.watcher != nil && service.watcher.Paused()
			key := "tray.pause"
			if paused {
				key = "tray.resume"
			}
			trayPause.SetLabel(locales.Text(language, key)).SetChecked(paused)
		}
		if trayQuit != nil {
			trayQuit.SetLabel(locales.Text(language, "tray.quit"))
		}
	}
	app := application.New(application.Options{
		Name:        "Parakh",
		Description: "A local file-checking assistant that explains warning signs before you open a file.",
		Assets: application.AssetOptions{
			Handler: application.AssetFileServerFS(frontend),
		},
		Services: []application.Service{application.NewService(service), application.NewService(notificationService)},
		OnShutdown: func() {
			if watcher != nil {
				watcher.Close()
			}
			if store != nil {
				_ = store.Close()
			}
		},
	})
	configDir, configErr := os.UserConfigDir()
	homeDir, homeErr := os.UserHomeDir()
	var watchErr error
	if configErr != nil {
		watchErr = configErr
	} else if homeErr != nil {
		watchErr = homeErr
	} else {
		watcher, watchErr = watch.Open(filepath.Join(configDir, "Parakh", "watch-folders.json"), filepath.Join(homeDir, "Downloads"), func(path string) {
			response, err := core.CheckFile(path)
			if err != nil {
				app.Event.Emit("parakh:watch-error", "watch-worker-failed")
				return
			}
			app.Event.Emit("parakh:watch-result", response)
			if response.Result.Verdict == scan.NoWarningSignsFound {
				return
			}
			key := fmt.Sprintf("%d", notificationSequence.Add(1))
			notificationResults.Store(key, response)
			name := notificationFilename(response.Result.FileName)
			language := service.currentLanguage()
			body := strings.ReplaceAll(locales.Text(language, "notification.riskyBody"), "{file}", name)
			body = strings.ReplaceAll(body, "{verdict}", locales.Text(language, "verdict."+string(response.Result.Verdict)))
			if err := notificationService.SendNotification(notifications.NotificationOptions{
				ID:    "parakh-risk-" + key,
				Title: locales.Text(language, "notification.riskyTitle"),
				Body:  body,
				Data:  map[string]interface{}{"parakh_result": key},
			}); err != nil {
				log.Printf("Risk notification could not be delivered: %v", err)
			}
		}, func(code string) {
			app.Event.Emit("parakh:watch-notice", code)
		})
	}
	if watchErr != nil {
		log.Printf("Folder watching is unavailable: %v", watchErr)
	} else if watcher != nil {
		service.watcher = watcher
		service.refreshTray()
		if err := watcher.Start(); err != nil {
			log.Printf("Folder watching could not start: %v", err)
			service.watcher = nil
		}
	}
	window = app.Window.NewWithOptions(application.WebviewWindowOptions{
		Title:            "Parakh | Local file check",
		Width:            1180,
		Height:           800,
		MinWidth:         900,
		MinHeight:        640,
		EnableFileDrop:   true,
		Hidden:           background && runtime.GOOS == "windows",
		BackgroundColour: application.NewRGB(13, 16, 14),
	})
	if runtime.GOOS == "windows" {
		tray := app.SystemTray.New()
		tray.SetIcon(icons.SystrayDark)
		tray.SetTooltip("Parakh")
		menu := app.NewMenu()
		trayOpen = menu.Add(locales.Text(service.language, "tray.open")).OnClick(func(*application.Context) {
			window.Show().Focus()
		})
		trayPause = menu.AddCheckbox(locales.Text(service.language, "tray.pause"), false).OnClick(func(context *application.Context) {
			paused := context.ClickedMenuItem().Checked()
			if watcher != nil {
				watcher.SetPaused(paused)
			}
			app.Event.Emit("parakh:watch-state-changed", paused)
			service.refreshTray()
		})
		menu.AddSeparator()
		trayQuit = menu.Add(locales.Text(service.language, "tray.quit")).OnClick(func(*application.Context) { app.Quit() })
		tray.SetMenu(menu).AttachWindow(window)
		window.RegisterHook(events.Common.WindowClosing, func(event *application.WindowEvent) {
			window.Hide()
			event.Cancel()
		})
	}
	notificationService.OnNotificationResponse(func(result notifications.NotificationResult) {
		if result.Error != nil || window == nil {
			return
		}
		key, _ := result.Response.UserInfo["parakh_result"].(string)
		if key == "" {
			return
		}
		response, ok := notificationResults.Take(key)
		if !ok {
			return
		}
		window.Show().Focus()
		app.Event.Emit("parakh:open-watch-result", response)
	})
	window.OnWindowEvent(events.Common.WindowFilesDropped, func(event *application.WindowEvent) {
		details := event.Context().DropTargetDetails()
		if details == nil || details.ElementID != "scan-dropzone" {
			return
		}
		files := event.Context().DroppedFiles()
		if len(files) == 0 {
			return
		}
		if len(files) > 10 {
			app.Event.Emit("parakh:drop-rejected", "Choose up to 10 files at a time.")
			return
		}
		app.Event.Emit("parakh:files-dropped", files)
	})
	return app.Run()
}

func hasArgument(arguments []string, target string) bool {
	for _, argument := range arguments {
		if argument == target {
			return true
		}
	}
	return false
}

const maxPendingNotifications = 16

func notificationFilename(name string) string {
	name = strings.Map(func(value rune) rune {
		if unicode.IsControl(value) {
			return ' '
		}
		return value
	}, name)
	name = strings.TrimSpace(name)
	runes := []rune(name)
	if len(runes) > 140 {
		name = string(runes[:137]) + "..."
	}
	if name == "" {
		return "file"
	}
	return name
}

type notificationCache struct {
	mu      sync.Mutex
	values  map[string]appcore.CheckResponse
	ordered []string
}

func newNotificationCache() *notificationCache {
	return &notificationCache{values: make(map[string]appcore.CheckResponse)}
}

func (c *notificationCache) Store(key string, response appcore.CheckResponse) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, exists := c.values[key]; exists {
		return
	}
	if len(c.ordered) == maxPendingNotifications {
		delete(c.values, c.ordered[0])
		c.ordered = c.ordered[1:]
	}
	c.values[key] = response
	c.ordered = append(c.ordered, key)
}

func (c *notificationCache) Take(key string) (appcore.CheckResponse, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	response, exists := c.values[key]
	if !exists {
		return appcore.CheckResponse{}, false
	}
	delete(c.values, key)
	for index, current := range c.ordered {
		if current == key {
			c.ordered = append(c.ordered[:index], c.ordered[index+1:]...)
			break
		}
	}
	return response, true
}

func openHistory() (*history.Store, error) {
	configDir, err := os.UserConfigDir()
	if err != nil {
		return nil, fmt.Errorf("find the user configuration folder: %w", err)
	}
	store, err := history.Open(filepath.Join(configDir, "Parakh", "history.sqlite3"))
	if err != nil {
		return nil, err
	}
	return store, nil
}

func workerExecutablePath() string {
	executable, err := os.Executable()
	if err != nil {
		return ""
	}
	name := "parakh-worker"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	return filepath.Join(filepath.Dir(executable), name)
}

type DesktopService struct {
	core        *appcore.Service
	watcher     *watch.Manager
	languageMu  sync.RWMutex
	language    string
	refreshTray func()
}

type WatchState struct {
	Folders []watch.Folder `json:"folders"`
	Active  bool           `json:"active"`
	Paused  bool           `json:"paused"`
}

type DesktopSettings struct {
	StartupSupported bool `json:"startup_supported"`
	StartupError     bool `json:"startup_error"`
	StartAtLogin     bool `json:"start_at_login"`
	WatchPaused      bool `json:"watch_paused"`
}

func (s *DesktopService) ChooseAndCheck(language string) (appcore.CheckResponse, error) {
	app := application.Get()
	if app == nil {
		return appcore.CheckResponse{}, errors.New("Parakh's native file chooser is unavailable")
	}
	path, err := app.Dialog.OpenFile().SetTitle(locales.Text(language, "dialog.chooseFileTitle")).PromptForSingleSelection()
	if err != nil {
		return appcore.CheckResponse{}, fmt.Errorf("choose file: %w", err)
	}
	if path == "" {
		return appcore.CheckResponse{}, nil
	}
	return s.core.CheckFile(path)
}

func (s *DesktopService) ChooseFolderAndCheck(language string) (appcore.BatchResponse, error) {
	app := application.Get()
	if app == nil {
		return appcore.BatchResponse{}, errors.New("Parakh's folder chooser is unavailable")
	}
	path, err := app.Dialog.OpenFile().SetTitle(locales.Text(language, "dialog.chooseFolderTitle")).CanChooseDirectories(true).CanChooseFiles(false).PromptForSingleSelection()
	if err != nil {
		return appcore.BatchResponse{}, fmt.Errorf("choose folder: %w", err)
	}
	if path == "" {
		return appcore.BatchResponse{}, nil
	}
	return s.core.CheckTarget(path)
}

func (s *DesktopService) CheckTarget(path string) (appcore.BatchResponse, error) {
	return s.core.CheckTarget(path)
}

func (s *DesktopService) WatchState() WatchState {
	if s.watcher == nil {
		return WatchState{Folders: []watch.Folder{}, Active: false}
	}
	return WatchState{Folders: s.watcher.Folders(), Active: true, Paused: s.watcher.Paused()}
}

func (s *DesktopService) Settings() DesktopSettings {
	enabled, err := startup.Enabled()
	return DesktopSettings{
		StartupSupported: startup.Supported(),
		StartupError:     err != nil && startup.Supported(),
		StartAtLogin:     err == nil && enabled,
		WatchPaused:      s.watcher != nil && s.watcher.Paused(),
	}
}

func (s *DesktopService) SetStartAtLogin(enabled bool) error {
	if !startup.Supported() {
		return errors.New("start at sign-in is only available on Windows")
	}
	return startup.SetEnabled(enabled)
}

func (s *DesktopService) SetWatchPaused(paused bool) error {
	if s.watcher == nil {
		return errors.New("folder watching is unavailable")
	}
	s.watcher.SetPaused(paused)
	if s.refreshTray != nil {
		s.refreshTray()
	}
	if app := application.Get(); app != nil {
		app.Event.Emit("parakh:watch-state-changed", paused)
	}
	return nil
}

func (s *DesktopService) SetLanguage(language string) {
	s.languageMu.Lock()
	s.language = locales.Normalize(language)
	s.languageMu.Unlock()
	if s.refreshTray != nil {
		s.refreshTray()
	}
}

func (s *DesktopService) currentLanguage() string {
	s.languageMu.RLock()
	defer s.languageMu.RUnlock()
	return s.language
}

func (s *DesktopService) ChooseWatchFolder(language string) error {
	if s.watcher == nil {
		return errors.New("folder watching is unavailable")
	}
	app := application.Get()
	if app == nil {
		return errors.New("Parakh's folder chooser is unavailable")
	}
	path, err := app.Dialog.OpenFile().SetTitle(locales.Text(language, "dialog.addWatchFolderTitle")).CanChooseDirectories(true).CanChooseFiles(false).PromptForSingleSelection()
	if err != nil || path == "" {
		return err
	}
	return s.watcher.AddFolder(path)
}

func (s *DesktopService) RemoveWatchFolder(path string) error {
	if s.watcher == nil {
		return errors.New("folder watching is unavailable")
	}
	return s.watcher.RemoveFolder(path)
}

func (s *DesktopService) History() ([]history.Record, error) {
	return s.core.History()
}

func (s *DesktopService) DeleteHistory(id int64) error {
	return s.core.DeleteHistory(id)
}

func (s *DesktopService) ExportReport(id int64, language string) (string, error) {
	app := application.Get()
	if app == nil {
		return "", errors.New("Parakh's save dialog is unavailable")
	}
	text, err := s.core.ReportText(id, language)
	if err != nil {
		return "", err
	}
	filename, err := s.core.ReportFilenameForID(id)
	if err != nil {
		return "", err
	}
	path, err := app.Dialog.SaveFile().SetMessage(locales.Text(language, "dialog.reportSaveTitle")).SetFilename(filename).AddFilter(locales.Text(language, "dialog.reportFilter"), "*.txt").PromptForSingleSelection()
	if err != nil || path == "" {
		return "", err
	}
	if err := os.WriteFile(path, []byte(text), 0600); err != nil {
		return "", fmt.Errorf("save report: %w", err)
	}
	return filepath.Base(path), nil
}
func init() {
	application.RegisterEvent[[]string]("parakh:files-dropped")
	application.RegisterEvent[string]("parakh:drop-rejected")
	application.RegisterEvent[appcore.CheckResponse]("parakh:watch-result")
	application.RegisterEvent[string]("parakh:watch-notice")
	application.RegisterEvent[string]("parakh:watch-error")
	application.RegisterEvent[appcore.CheckResponse]("parakh:open-watch-result")
	application.RegisterEvent[bool]("parakh:watch-state-changed")
}
