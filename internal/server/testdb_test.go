package server

import (
	"sync"
	"testing"

	"net-finder/internal/db"
)

var (
	testDBMu sync.Mutex
	testDBs  = map[string]*db.Store{}
)

// testDB opens the database in dir once per test binary run; every caller
// with the same dir gets the same store, as the server does.
func testDB(t *testing.T, dir string) *db.Store {
	t.Helper()
	testDBMu.Lock()
	defer testDBMu.Unlock()
	if s := testDBs[dir]; s != nil {
		return s
	}
	s, err := db.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	testDBs[dir] = s
	t.Cleanup(func() {
		testDBMu.Lock()
		delete(testDBs, dir)
		testDBMu.Unlock()
		s.Close()
	})
	return s
}
