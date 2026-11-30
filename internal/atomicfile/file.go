// Package atomicfile stages private files for same-directory replacement.
package atomicfile

import (
	"os"
	"path/filepath"
)

// Stage writes and syncs a private temporary file beside path. The caller
// owns the returned file and must either rename or remove it.
func Stage(path string, data []byte) (string, error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	f, err := os.CreateTemp(dir, ".waysplice-*")
	if err != nil {
		return "", err
	}
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		_ = os.Remove(f.Name())
		return "", err
	}
	return f.Name(), nil
}

// Write replaces path with a complete private file.
func Write(path string, data []byte) error {
	name, err := Stage(path, data)
	if err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		_ = os.Remove(name)
		return err
	}
	return nil
}
