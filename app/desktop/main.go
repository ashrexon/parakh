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

	"github.com/ashrexon/parakh/internal/appcore"
	"github.com/ashrexon/parakh/internal/history"
	"github.com/ashrexon/parakh/internal/worker"
	"github.com/ashrexon/parakh/locales"
	"github.com/wailsapp/wails/v3/pkg/application"
	"github.com/wailsapp/wails/v3/pkg/events"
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
	app := application.New(application.Options{
		Name:        "Parakh",
		Description: "A local file-checking assistant that explains warning signs before you open a file.",
		Assets: application.AssetOptions{
			Handler: application.AssetFileServerFS(frontend),
		},
		Services: []application.Service{application.NewService(&DesktopService{core: core})},
		OnShutdown: func() {
			if store != nil {
				_ = store.Close()
			}
		},
	})
	window := app.Window.NewWithOptions(application.WebviewWindowOptions{
		Title:            "Parakh | Local file check",
		Width:            1180,
		Height:           800,
		MinWidth:         900,
		MinHeight:        640,
		EnableFileDrop:   true,
		BackgroundColour: application.NewRGB(13, 16, 14),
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
	core *appcore.Service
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
}
