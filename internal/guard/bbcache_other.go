//go:build !darwin

package guard

import (
	"errors"
	"os"
	"time"
)

// bbTimes is unavailable outside macOS; TrimBBGo refuses before using it.
func bbTimes(os.FileInfo) (atime, mtime time.Time, ok bool) {
	return time.Time{}, time.Time{}, false
}

// bbNoatime is unavailable outside macOS; TrimBBGo refuses before using it.
func bbNoatime(string) (bool, error) {
	return false, errors.New("unsupported platform")
}
