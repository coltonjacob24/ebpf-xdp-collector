package main

import (
	"os"
	"path/filepath"
)

func createFullDeviceLink(dir string) error {
	return os.Symlink(
		"/dev/full",
		filepath.Join(dir, "collector.log"),
	)
}
