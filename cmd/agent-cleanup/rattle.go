package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"github.com/ViktorBystrov72/agent-cleanup/internal/policy"
	"github.com/ViktorBystrov72/agent-cleanup/internal/registry"
)

const requiredMarker = "agent-cleanup/rattle/v1\n"

func (c config) marker() string { return filepath.Join(filepath.Dir(c.file), "rattle.required") }

// A separate marker survives accidental loss of the registry. If either half
// is missing after activation, collection fails closed.
func (c config) required() (bool, error) {
	st, err := os.Lstat(c.marker())
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || st.Size() != int64(len(requiredMarker)) {
		return false, errors.New("invalid Rattle marker")
	}
	b, err := os.ReadFile(c.marker())
	if err != nil || string(b) != requiredMarker {
		return false, errors.New("invalid Rattle marker")
	}
	return true, nil
}

type verifier func(context.Context, []byte) error

func activate(ctx context.Context, c config, s *registry.Store, path string, verify verifier) error {
	if !filepath.IsAbs(path) {
		return errors.New("expected absolute helper path")
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > registry.MaxHelper {
		return errors.New("invalid native helper")
	}
	b, err := io.ReadAll(io.LimitReader(f, registry.MaxHelper+1))
	if err != nil || int64(len(b)) != info.Size() {
		return errors.New("could not read native helper")
	}
	digest := sha256.Sum256(b)
	if err := verify(ctx, b); err != nil {
		return fmt.Errorf("candidate rejected: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	exists, err := c.required()
	if err != nil {
		return err
	}
	if !exists {
		flag, e := os.OpenFile(c.marker(), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if e != nil {
			return e
		}
		_, e = flag.WriteString(requiredMarker)
		if e = errors.Join(e, flag.Sync(), flag.Close()); e != nil {
			os.Remove(c.marker())
			return e
		}
	}
	if err := s.Activate(b, digest); err != nil {
		if !exists {
			os.Remove(c.marker())
		}
		return err
	}
	fmt.Println("Rattle enabled: 3232 decisions matched")
	return nil
}

// Each destructive pass must compare all possible normalized inputs before
// mutating its first resource. Both matching denials and other vetoes stand.
func verifyGate(ctx context.Context, c config, s *registry.Store, verify verifier) (bool, error) {
	required, err := c.required()
	if err != nil {
		return true, err
	}
	data, err := s.Native()
	if err != nil {
		return true, err
	}
	if !required && data == nil {
		return false, nil
	}
	if !required || data == nil {
		return true, errors.New("incomplete Rattle activation")
	}
	if err := verify(ctx, data); err != nil {
		return true, fmt.Errorf("Rattle denied collection: %w", err)
	}
	return true, nil
}

func tierInput(free uint64) uint64 { return min(free/gib, 100) }
func rattleStatus(ctx context.Context, c config, s *registry.Store) error {
	active, err := verifyGate(ctx, c, s, policy.Verify)
	if err != nil {
		return err
	}
	if active {
		fmt.Println("Rattle enabled: 3232 decisions matched")
	} else {
		fmt.Println("Rattle not configured")
	}
	return nil
}
