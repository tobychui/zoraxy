package dbbolt

import (
	"encoding/json"
	"errors"
	"fmt"

	bolt "go.etcd.io/bbolt"
)

/*
MaxValueSize is the largest serialized value this backend will accept for a
single key.

bbolt itself allows values up to 2GiB, but that limit alone is not enough to
keep a database readable. A leaf page addresses all of its key/value data
through a single 2GiB (MaxAllocSize) unsafe slice window, the offset of an
element inside that window accumulates over every element before it, and
bbolt refuses to split a node holding 4 or fewer keys. A handful of very
large values sharing one page can therefore push the cumulative offset past
the window even when every individual value is legal. Once that happens,
every read and every write that seeks over the element panics, permanently,
and the only way out is restoring the database file from a backup.

64MB per value keeps roughly 8x headroom under that ceiling in the
4-values-per-page worst case.
*/
const MaxValueSize = 64 * 1024 * 1024

type Database struct {
	Db any // This is the bolt database object
}

func NewBoltDatabase(dbfile string) (*Database, error) {
	db, err := bolt.Open(dbfile, 0o600, nil)
	if err != nil {
		return nil, err
	}

	return &Database{
		Db: db,
	}, err
}

// Create a new table
func (d *Database) NewTable(tableName string) error {
	err := d.Db.(*bolt.DB).Update(func(tx *bolt.Tx) error {
		_, err := tx.CreateBucketIfNotExists([]byte(tableName))
		if err != nil {
			return err
		}
		return nil
	})

	return err
}

// Check is table exists
func (d *Database) TableExists(tableName string) bool {
	return d.Db.(*bolt.DB).View(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(tableName))
		if b == nil {
			return errors.New("table not exists")
		}
		return nil
	}) == nil
}

// Drop the given table
func (d *Database) DropTable(tableName string) error {
	err := d.Db.(*bolt.DB).Update(func(tx *bolt.Tx) error {
		err := tx.DeleteBucket([]byte(tableName))
		if err != nil {
			return err
		}
		return nil
	})
	return err
}

// Write to table
func (d *Database) Write(tableName string, key string, value any) error {
	jsonString, err := json.Marshal(value)
	if err != nil {
		return err
	}
	if len(jsonString) > MaxValueSize {
		// Refuse the write instead of storing a value that might make the
		// containing page unreadable. See MaxValueSize for the details.
		return fmt.Errorf("value too large for key %s in table %s: %d bytes exceeds the limit of %d bytes", key, tableName, len(jsonString), MaxValueSize)
	}
	err = d.Db.(*bolt.DB).Update(func(tx *bolt.Tx) error {
		_, err := tx.CreateBucketIfNotExists([]byte(tableName))
		if err != nil {
			return err
		}
		b := tx.Bucket([]byte(tableName))
		err = b.Put([]byte(key), jsonString)
		return err
	})
	return err
}

func (d *Database) Read(tableName string, key string, assignee any) error {
	err := d.Db.(*bolt.DB).View(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(tableName))
		v := b.Get([]byte(key))
		_ = json.Unmarshal(v, &assignee)
		return nil
	})
	return err
}

func (d *Database) KeyExists(tableName string, key string) bool {
	resultIsNil := false
	if !d.TableExists(tableName) {
		// Table not exists. Do not proceed accessing key
		// log.Println("[DB] ERROR: Requesting key from table that didn't exist!!!")
		return false
	}
	err := d.Db.(*bolt.DB).View(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(tableName))
		v := b.Get([]byte(key))
		if v == nil {
			resultIsNil = true
		}
		return nil
	})

	if err != nil {
		return false
	} else {
		if resultIsNil {
			return false
		} else {
			return true
		}
	}
}

func (d *Database) Delete(tableName string, key string) error {
	err := d.Db.(*bolt.DB).Update(func(tx *bolt.Tx) error {
		_ = tx.Bucket([]byte(tableName)).Delete([]byte(key))
		return nil
	})

	return err
}

func (d *Database) ListTable(tableName string) ([][][]byte, error) {
	var results [][][]byte
	err := d.Db.(*bolt.DB).View(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(tableName))
		c := b.Cursor()

		for k, v := c.First(); k != nil; k, v = c.Next() {
			results = append(results, [][]byte{k, v})
		}
		return nil
	})
	return results, err
}

func (d *Database) ListKeys(tableName string) ([]string, error) {
	var keys []string
	err := d.Db.(*bolt.DB).View(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(tableName))
		if b == nil {
			return errors.New("table not exists")
		}
		return b.ForEach(func(k, _ []byte) error {
			// The conversion copies the key, k is not valid after the transaction
			keys = append(keys, string(k))
			return nil
		})
	})
	return keys, err
}

func (d *Database) Close() {
	_ = d.Db.(*bolt.DB).Close()
}
