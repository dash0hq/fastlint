// SPDX-FileCopyrightText: Copyright 2026 Dash0 Inc.
// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

const (
	trimInterval = 24 * time.Hour
	entryMaxAge  = 7 * 24 * time.Hour
	touchAfter   = time.Hour
)

// diskCache stores JSON values under hashes of everything they depend on. Concurrent runs may
// share a directory.
type diskCache struct{ root *os.Root }

func openCache(dir string) (diskCache, error) {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return diskCache{}, err
	}
	root, err := os.OpenRoot(dir)
	return diskCache{root}, err
}

func cachePath(key string) string {
	return filepath.Join(key[:2], key)
}

func (c diskCache) get(key string, v any) bool {
	b, err := c.root.ReadFile(cachePath(key))
	return err == nil && json.Unmarshal(b, v) == nil && c.has(key)
}

// has reports whether there is an entry for key, and keeps trim from deleting it.
func (c diskCache) has(key string) bool {
	path := cachePath(key)
	st, err := c.root.Stat(path)
	if err != nil {
		return false
	}
	if time.Since(st.ModTime()) > touchAfter {
		now := time.Now()
		_ = c.root.Chtimes(path, now, now) // a failure only makes trim delete the entry early
	}
	return true
}

func (c diskCache) put(key string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	path := cachePath(key)
	if err := c.root.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	tmp := path + "." + rand.Text()
	if err := c.root.WriteFile(tmp, b, 0o600); err != nil {
		return errors.Join(err, ignoreMissing(c.root.Remove(tmp)))
	}
	return c.root.Rename(tmp, path)
}

// trim deletes the entries no run has read for entryMaxAge, at most once per trimInterval.
func (c diskCache) trim() error {
	const marker = "trimmed"
	if st, err := c.root.Stat(marker); err == nil && time.Since(st.ModTime()) < trimInterval {
		return nil
	}
	if err := c.root.WriteFile(marker, []byte(time.Now().Format(time.RFC3339)), 0o600); err != nil {
		return err
	}
	return fs.WalkDir(c.root.FS(), ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return ignoreMissing(err)
		}
		st, err := d.Info()
		if err != nil {
			return ignoreMissing(err)
		}
		if time.Since(st.ModTime()) > entryMaxAge {
			return ignoreMissing(c.root.Remove(path))
		}
		return nil
	})
}

func ignoreMissing(err error) error {
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}
