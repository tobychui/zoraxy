package dbbolt_test

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"imuslab.com/zoraxy/mod/database/dbbolt"
)

func TestNewBoltDatabase(t *testing.T) {
	dbfile := "test.db"
	defer func() {
		if err := os.Remove(dbfile); err != nil {
			t.Errorf("Failed to remove test database: %v", err)
		}
	}()

	db, err := dbbolt.NewBoltDatabase(dbfile)
	if err != nil {
		t.Fatalf("Failed to create new Bolt database: %v", err)
	}
	defer db.Close()

	if db.Db == nil {
		t.Fatalf("Expected non-nil database object")
	}
}

func TestNewTable(t *testing.T) {
	dbfile := "test.db"
	defer func() {
		if err := os.Remove(dbfile); err != nil {
			t.Errorf("Failed to remove test database: %v", err)
		}
	}()

	db, err := dbbolt.NewBoltDatabase(dbfile)
	if err != nil {
		t.Fatalf("Failed to create new Bolt database: %v", err)
	}
	defer db.Close()

	err = db.NewTable("testTable")
	if err != nil {
		t.Fatalf("Failed to create new table: %v", err)
	}
}

func TestTableExists(t *testing.T) {
	dbfile := "test.db"
	defer func() {
		if err := os.Remove(dbfile); err != nil {
			t.Errorf("Failed to remove test database: %v", err)
		}
	}()

	db, err := dbbolt.NewBoltDatabase(dbfile)
	if err != nil {
		t.Fatalf("Failed to create new Bolt database: %v", err)
	}
	defer db.Close()

	tableName := "testTable"
	err = db.NewTable(tableName)
	if err != nil {
		t.Fatalf("Failed to create new table: %v", err)
	}

	exists := db.TableExists(tableName)
	if !exists {
		t.Fatalf("Expected table %s to exist", tableName)
	}

	nonExistentTable := "nonExistentTable"
	exists = db.TableExists(nonExistentTable)
	if exists {
		t.Fatalf("Expected table %s to not exist", nonExistentTable)
	}
}

func TestListKeys(t *testing.T) {
	db, err := dbbolt.NewBoltDatabase(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("Failed to create new Bolt database: %v", err)
	}
	defer db.Close()

	if _, err := db.ListKeys("testTable"); err == nil {
		t.Error("Expected an error for a table that does not exist")
	}
	for _, key := range []string{"key1", "key2"} {
		if err := db.Write("testTable", key, "value"); err != nil {
			t.Fatalf("Failed to write: %v", err)
		}
	}
	keys, err := db.ListKeys("testTable")
	if err != nil || !slices.Equal(keys, []string{"key1", "key2"}) {
		t.Errorf("Unexpected result: %v, %v", keys, err)
	}
}
