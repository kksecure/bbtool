package store

import (
	"fmt"
	"math/rand"
	"testing"
	"time"
)

// OpenTest opens a fresh, uniquely-named database on the same local
// MySQL/MariaDB server Open's default DSN points at, and registers a
// t.Cleanup that drops it when the test finishes -- the MySQL
// equivalent of the throwaway SQLite file (t.TempDir()'s "test.db")
// this replaced. Every test gets its own isolated database so tests
// never see each other's rows.
func OpenTest(t *testing.T) *Store {
	t.Helper()
	dbName := fmt.Sprintf("bbtool_test_%d_%d", time.Now().UnixNano(), rand.Intn(1_000_000))
	st, err := Open("root:@tcp(127.0.0.1:3306)/" + dbName)
	if err != nil {
		t.Fatalf("store.OpenTest: %v", err)
	}
	t.Cleanup(func() {
		st.db.Exec("DROP DATABASE IF EXISTS `" + dbName + "`")
		st.Close()
	})
	return st
}
