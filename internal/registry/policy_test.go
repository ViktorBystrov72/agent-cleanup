package registry

import (
	"crypto/sha256"
	"path/filepath"
	"testing"
)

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
