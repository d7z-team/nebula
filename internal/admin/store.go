// Package admin runs a local certificate administration workspace.
package admin

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"time"

	bolt "go.etcd.io/bbolt"
)

const (
	authorities = "authorities"
	members     = "members"
	allocations = "allocations"
	signers     = "signers"
	operations  = "operations"
	holds       = "holds"
)

func openWorkspace(dir string) (*bolt.DB, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() || runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("workspace requires a private directory (0700)")
	}
	db, err := bolt.Open(filepath.Join(dir, "workspace.db"), 0o600, &bolt.Options{Timeout: 250 * time.Millisecond})
	if err != nil {
		return nil, fmt.Errorf("open signing workspace: %w", err)
	}
	err = db.Update(func(tx *bolt.Tx) error {
		for _, name := range []string{authorities, members, allocations, signers, operations, holds} {
			if _, err := tx.CreateBucketIfNotExists([]byte(name)); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	return db, nil
}

func read[T any](tx *bolt.Tx, bucket, key string) (T, error) {
	var v T
	data := tx.Bucket([]byte(bucket)).Get([]byte(key))
	if data == nil {
		return v, fmt.Errorf("unknown %s entry %q", bucket, key)
	}
	err := json.Unmarshal(data, &v)
	return v, err
}

func put(tx *bolt.Tx, bucket, key string, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return tx.Bucket([]byte(bucket)).Put([]byte(key), data)
}
