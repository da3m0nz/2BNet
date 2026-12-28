package main

import (
	"embed"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// The browser extension that makes the browser's location match the server's.
// Browsers load it from a folder, so it has to exist as files.
//
//go:embed extension
var extensionFiles embed.FS

func extensionDir() (string, error) {
	home, err := os.UserHomeDir()
	return filepath.Join(home, "2BNet-extension"), err
}

// oursOrMissing guards a folder of the same name that somebody else made.
func oursOrMissing(dir string) (exists bool, err error) {
	if _, err := os.Stat(dir); errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	b, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil || !strings.Contains(string(b), `"2BNet`) {
		return true, errors.New(dir + " exists and is not the 2BNet extension")
	}
	return true, nil
}

func installExtension() (string, error) {
	dir, err := extensionDir()
	if err != nil {
		return "", err
	}
	if _, err := oursOrMissing(dir); err != nil {
		return "", err
	}
	return dir, fs.WalkDir(extensionFiles, "extension", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		to := filepath.Join(dir, filepath.FromSlash(strings.TrimPrefix(p, "extension")))
		if d.IsDir() {
			return os.MkdirAll(to, 0o755)
		}
		b, err := extensionFiles.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(to, b, 0o644)
	})
}

// updateExtension brings an installed extension to this version. The browser
// picks it up at its next start.
func updateExtension() {
	if dir, err := extensionDir(); err == nil {
		if exists, err := oursOrMissing(dir); exists && err == nil {
			installExtension()
		}
	}
}
