// Package authority serves node renewals and signed CRLs from a certificate administration workspace.
package authority

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	bolt "go.etcd.io/bbolt"
)

const (
	fingerprints = "ca-fingerprints"
	authorities  = "authorities"
	identities   = "identities"
	memberships  = "memberships"
	allocations  = "allocations"
	signers      = "signers"
	operations   = "operations"
	holds        = "holds"
	settings     = "settings"
)

// Workspace owns the signing database and the keys unlocked for this process.
type Workspace struct {
	db         *bolt.DB
	unlocked   sync.Map
	ctx        context.Context
	cancel     context.CancelFunc
	workers    sync.WaitGroup
	refresh    chan struct{}
	online     sync.Once
	challenges challengeSet
}

func (ws *Workspace) issuers(tx *bolt.Tx) *issuerStore {
	return &issuerStore{tx: tx, unlocked: &ws.unlocked}
}

// Unlock makes an encrypted signing key available until the workspace closes.
func (ws *Workspace) Unlock(id, password string) error {
	err := ws.db.View(func(tx *bolt.Tx) error { return ws.issuers(tx).unlock(id, password) })
	if err == nil {
		ws.requestCRLRefresh()
	}
	return err
}

// Close stops list maintenance and releases the signing workspace after its HTTP servers stop.
func (ws *Workspace) Close() error {
	ws.cancel()
	ws.workers.Wait()
	ws.unlocked.Clear()
	return ws.db.Close()
}

// Open takes exclusive ownership of a signing directory. Stop serving requests before calling Close.
func Open(dir string) (*Workspace, error) {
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
		if tx.Bucket([]byte("members")) != nil {
			return errors.New("single-cluster signing workspace: open a new workspace directory")
		}
		for _, name := range []string{fingerprints, authorities, identities, memberships, allocations, signers, operations, holds, settings} {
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
	ctx, cancel := context.WithCancel(context.Background())
	return &Workspace{db: db, ctx: ctx, cancel: cancel, refresh: make(chan struct{}, 1)}, nil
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
