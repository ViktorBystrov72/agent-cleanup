package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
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
			if ctx.Err() == nil {
				os.Remove(c.marker())
			}
			return e
		}
	}
	// An interrupted first install with a marker must keep collection blocked.
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := s.ActivateContext(ctx, b, digest); err != nil {
		if !exists && ctx.Err() == nil {
			os.Remove(c.marker())
		}
		return err
	}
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
	return rattleCommand(ctx, c, s, "check-rattle", nil, policy.Verify, os.Stdout)
}

func digestCheck(args []string) (verifier, error) {
	if len(args) == 0 {
		return nil, nil
	}
	var expected [sha256.Size]byte
	if len(args) != 2 || args[0] != "--sha256" || len(args[1]) != hex.EncodedLen(len(expected)) {
		return nil, errors.New("expected --sha256 followed by 64 hexadecimal digits")
	}
	if _, err := hex.Decode(expected[:], []byte(args[1])); err != nil {
		return nil, errors.New("invalid SHA-256")
	}
	return func(ctx context.Context, data []byte) error {
		if sha256.Sum256(data) != expected {
			return errors.New("Rattle SHA-256 mismatch")
		}
		return ctx.Err()
	}, nil
}

func rattleCommand(ctx context.Context, c config, s *registry.Store, op string, args []string, verify verifier, out io.Writer) error {
	enable := op == "enable-rattle"
	var path string
	if enable {
		if len(args) == 0 || !filepath.IsAbs(args[0]) {
			return errors.New("expected absolute helper path")
		}
		path, args = args[0], args[1:]
	}

	match, err := digestCheck(args)
	if err != nil {
		return err
	}
	check := verify
	if match != nil {
		check = func(ctx context.Context, data []byte) error {
			if err := match(ctx, data); err != nil {
				return err
			}
			if err := verify(ctx, data); err != nil {
				return err
			}
			return ctx.Err()
		}
	}

	if enable {
		if err := activate(ctx, c, s, path, check); err != nil {
			return err
		}
		if match != nil {
			// The write has committed. Confirm the marker and stored image
			// without executing the candidate again or attempting rollback.
			active, err := verifyGate(ctx, c, s, match)
			if err != nil || !active || ctx.Err() != nil {
				return errors.New("Rattle activation committed but unconfirmed. Run check-rattle --sha256 HEX")
			}
		}
	} else {
		active, err := verifyGate(ctx, c, s, check)
		if err != nil {
			return err
		}
		if !active {
			if match != nil {
				return errors.New("Rattle is not active")
			}
			_, err := fmt.Fprintln(out, "Rattle not configured")
			return err
		}
	}
	_, err = fmt.Fprintln(out, "Rattle enabled: 3232 decisions matched")
	return err
}
