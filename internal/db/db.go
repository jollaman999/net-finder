// Package db opens the SQLite database that keeps the users, the settings,
// the alert rules and the HTTPS certificate, as tunnel-manager does: the
// pure-Go driver, write-ahead logging, one connection, and the file and the
// ones SQLite keeps beside it narrowed to mode 0600.
package db

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/glebarez/sqlite"
	"gorm.io/gorm"
	gormlogger "gorm.io/gorm/logger"

	"net-finder/internal/crypto"
)

const (
	// File is the database file in the config folder.
	File = "net-finder.db"
	// KeyFile is the encryption key file in the config folder.
	KeyFile = "keys/net-finder.key"

	busyTimeout = 5 * time.Second
	fileMode    = 0600
	dirMode     = 0700
)

// sidecars are the files SQLite keeps beside the database in WAL mode; they
// hold what the database holds.
var sidecars = []string{"", "-wal", "-shm"}

// Store is the open database and the cipher for the secrets in it.
type Store struct {
	DB     *gorm.DB
	Cipher *crypto.Cipher
	Path   string
}

// Open opens (creating if need be) the database and the key file in dir.
func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, dirMode); err != nil {
		return nil, err
	}
	key, err := crypto.LoadOrCreateKey(filepath.Join(dir, KeyFile))
	if err != nil {
		return nil, err
	}
	cipher, err := crypto.NewCipher(key)
	if err != nil {
		return nil, err
	}
	path := filepath.Join(dir, File)
	// Made empty with the right mode before SQLite opens it, so the secrets
	// are never in a file others can read, not even for a moment.
	for _, s := range sidecars[:1] {
		f, err := os.OpenFile(path+s, os.O_RDWR|os.O_CREATE, fileMode)
		if err != nil {
			return nil, err
		}
		f.Close()
	}
	dsn := fmt.Sprintf("%s?_pragma=journal_mode(WAL)&_pragma=busy_timeout(%d)&_pragma=foreign_keys(1)", path, busyTimeout.Milliseconds())
	g, err := gorm.Open(sqlite.Open(dsn), &gorm.Config{
		Logger:  gormlogger.Discard,
		NowFunc: func() time.Time { return time.Now().UTC() },
	})
	if err != nil {
		return nil, fmt.Errorf("failed to open the database %s: %w", path, err)
	}
	sqlDB, err := g.DB()
	if err != nil {
		return nil, err
	}
	// One connection: SQLite takes one writer anyway, and this queues the
	// statements of this process instead of failing them as busy.
	sqlDB.SetMaxOpenConns(1)
	for _, s := range sidecars {
		if err := os.Chmod(path+s, fileMode); err != nil && !os.IsNotExist(err) {
			return nil, err
		}
	}
	return &Store{DB: g, Cipher: cipher, Path: path}, nil
}

// Close closes the database.
func (s *Store) Close() error {
	sqlDB, err := s.DB.DB()
	if err != nil {
		return err
	}
	return sqlDB.Close()
}
