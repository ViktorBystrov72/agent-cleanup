package registry

import (
	"context"
	"crypto/sha256"
	"path/filepath"
	"testing"

	"github.com/mattn/go-sqlite3"
)

func TestPolicyCancellationBeforeCommit(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "registry.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	original, replacement := []byte("original"), []byte("replacement")
	if err := s.ActivateContext(t.Context(), original, sha256.Sum256(original)); err != nil {
		t.Fatal(err)
	}
	// Cancel inside the actual SQLite write, after the new row exists
	// in the transaction but before it can be committed.
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	conn, err := s.db.Conn(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	err = conn.Raw(func(driver any) error {
		driver.(*sqlite3.SQLiteConn).RegisterUpdateHook(func(_ int, _, table string, _ int64) {
			if table == "native_policy" {
				cancel()
			}
		})
		return nil
	})
	if closeErr := conn.Close(); err != nil || closeErr != nil {
		t.Fatalf("install cancellation hook: %v %v", err, closeErr)
	}
	if err := s.ActivateContext(ctx, replacement, sha256.Sum256(replacement)); err == nil || ctx.Err() == nil {
		t.Fatalf("expected interrupted transaction: %v", err)
	}
	if image, err := s.Native(); err != nil || string(image) != string(original) {
		t.Fatalf("original image lost after cancellation: %v", err)
	}
}

func TestPolicyStorage(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "registry.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if image, err := s.Native(); err != nil || image != nil {
		t.Fatal("unexpected policy")
	}
	data := []byte("original")
	digest := sha256.Sum256(data)
	if err := s.Activate(data, digest); err != nil {
		t.Fatal(err)
	}
	replacement := []byte("new")
	if s.Activate(replacement, digest) == nil {
		t.Fatal("wrong digest accepted")
	}
	if _, err := s.db.Exec("CREATE TRIGGER refuse BEFORE INSERT ON native_policy BEGIN SELECT RAISE(ABORT, 'write failure'); END"); err != nil {
		t.Fatal(err)
	}
	if s.Activate(replacement, sha256.Sum256(replacement)) == nil {
		t.Fatal("expected write failure")
	}
	if image, err := s.Native(); err != nil || string(image) != "original" {
		t.Fatal("lost original policy")
	}
	for _, query := range []string{"UPDATE native_policy SET digest=x'00'", "UPDATE native_policy SET image=x'',digest=zeroblob(32)"} {
		if _, err := s.db.Exec(query); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Native(); err == nil {
			t.Fatal("accepted corrupt policy")
		}
	}
}
