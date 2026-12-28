package history

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/ashrexon/parakh/internal/scan"
	_ "github.com/mattn/go-sqlite3"
)

const (
	maxRecords     = 500
	maxRecordBytes = 8 << 20
)

type Record struct {
	ID        int64       `json:"id"`
	CreatedAt time.Time   `json:"created_at"`
	Result    scan.Result `json:"result"`
}

type Store struct {
	db *sql.DB
}

func Open(path string) (*Store, error) {
	if path == "" {
		return nil, errors.New("history database path is empty")
	}
	absolute, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("resolve history path: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(absolute), 0700); err != nil {
		return nil, fmt.Errorf("create history directory: %w", err)
	}
	databasePath := filepath.ToSlash(absolute)
	if runtime.GOOS == "windows" && filepath.VolumeName(absolute) != "" {
		databasePath = "/" + databasePath
	}
	dsn := (&url.URL{Scheme: "file", Path: databasePath}).String() + "?mode=rwc&_busy_timeout=5000&_journal_mode=WAL&_foreign_keys=on"
	db, err := sql.Open("sqlite3", dsn)
	if err != nil {
		return nil, fmt.Errorf("open history database: %w", err)
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(`PRAGMA secure_delete = ON`); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("enable secure history deletion: %w", err)
	}
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS scan_history (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		created_at TEXT NOT NULL,
		result_json BLOB NOT NULL
	)`); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("initialize history database: %w", err)
	}
	if err := os.Chmod(absolute, 0600); err != nil && !errors.Is(err, os.ErrPermission) {
		_ = db.Close()
		return nil, fmt.Errorf("restrict history database permissions: %w", err)
	}
	return &Store{db: db}, nil
}

func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

func (s *Store) Add(result scan.Result) (Record, error) {
	if s == nil || s.db == nil {
		return Record{}, errors.New("history database is unavailable")
	}
	encoded, err := json.Marshal(result)
	if err != nil {
		return Record{}, fmt.Errorf("encode scan result: %w", err)
	}
	if len(encoded) > maxRecordBytes {
		return Record{}, errors.New("scan result is too large to store in history")
	}
	createdAt := time.Now().UTC().Truncate(time.Second)
	tx, err := s.db.Begin()
	if err != nil {
		return Record{}, fmt.Errorf("begin history transaction: %w", err)
	}
	defer tx.Rollback()
	insert, err := tx.Exec(`INSERT INTO scan_history(created_at, result_json) VALUES(?, ?)`, createdAt.Format(time.RFC3339), encoded)
	if err != nil {
		return Record{}, fmt.Errorf("save scan history: %w", err)
	}
	id, err := insert.LastInsertId()
	if err != nil {
		return Record{}, fmt.Errorf("read history record ID: %w", err)
	}
	if _, err := tx.Exec(`DELETE FROM scan_history WHERE id NOT IN (SELECT id FROM scan_history ORDER BY id DESC LIMIT ?)`, maxRecords); err != nil {
		return Record{}, fmt.Errorf("trim scan history: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return Record{}, fmt.Errorf("commit scan history: %w", err)
	}
	return Record{ID: id, CreatedAt: createdAt, Result: result}, nil
}

func (s *Store) List(limit int) ([]Record, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("history database is unavailable")
	}
	if limit < 1 || limit > maxRecords {
		limit = maxRecords
	}
	rows, err := s.db.Query(`SELECT id, created_at, result_json FROM scan_history ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, fmt.Errorf("read scan history: %w", err)
	}
	defer rows.Close()
	records := make([]Record, 0, limit)
	for rows.Next() {
		var record Record
		var created string
		var encoded []byte
		if err := rows.Scan(&record.ID, &created, &encoded); err != nil {
			return nil, fmt.Errorf("read history record: %w", err)
		}
		if len(encoded) > maxRecordBytes {
			return nil, errors.New("history record exceeds the size limit")
		}
		if record.CreatedAt, err = time.Parse(time.RFC3339, created); err != nil {
			return nil, fmt.Errorf("parse history timestamp: %w", err)
		}
		if err := json.Unmarshal(encoded, &record.Result); err != nil {
			return nil, fmt.Errorf("decode history result: %w", err)
		}
		records = append(records, record)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate scan history: %w", err)
	}
	return records, nil
}

func (s *Store) Get(id int64) (Record, error) {
	if s == nil || s.db == nil || id < 1 {
		return Record{}, errors.New("history record is unavailable")
	}
	var record Record
	var created string
	var encoded []byte
	if err := s.db.QueryRow(`SELECT id, created_at, result_json FROM scan_history WHERE id = ?`, id).Scan(&record.ID, &created, &encoded); err != nil {
		return Record{}, fmt.Errorf("find history record: %w", err)
	}
	if len(encoded) > maxRecordBytes {
		return Record{}, errors.New("history record exceeds the size limit")
	}
	var err error
	if record.CreatedAt, err = time.Parse(time.RFC3339, created); err != nil {
		return Record{}, fmt.Errorf("parse history timestamp: %w", err)
	}
	if err := json.Unmarshal(encoded, &record.Result); err != nil {
		return Record{}, fmt.Errorf("decode history result: %w", err)
	}
	return record, nil
}

func (s *Store) Delete(id int64) error {
	if s == nil || s.db == nil || id < 1 {
		return errors.New("history record is unavailable")
	}
	if _, err := s.db.Exec(`DELETE FROM scan_history WHERE id = ?`, id); err != nil {
		return fmt.Errorf("delete history record: %w", err)
	}
	_, _ = s.db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`)
	return nil
}
