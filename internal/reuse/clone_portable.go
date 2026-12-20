//go:build !darwin || !cgo

package reuse

import (
	"errors"
	"os"
)

func cloneFile(*os.File, string) error { return errors.ErrUnsupported }
