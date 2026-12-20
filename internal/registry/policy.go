package registry

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"errors"
)

// Limit native helpers independently of their on-disk file mode.
const MaxHelper = 32 << 20

// Activate installs one verified image and its digest atomically. Never accept
// an empty policy or a caller-supplied digest for different bytes.
func (s *Store) Activate(data []byte, digest [32]byte) error {
	if len(data) == 0 || len(data) > MaxHelper || sha256.Sum256(data) != digest {
		return errors.New("invalid helper bytes")
	}
	_, err := s.db.Exec("INSERT OR REPLACE INTO native_policy(slot,digest,image) VALUES(1,?,?)", digest[:], data)
	return err
}

// Native returns a private snapshot, validated before any execution.
func (s *Store) Native() ([]byte, error) {
	var digest, image []byte
	err := s.db.QueryRow("SELECT digest, CASE WHEN length(image) BETWEEN 1 AND ? THEN image END FROM native_policy WHERE slot=1", MaxHelper).Scan(&digest, &image)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(image)
	if len(image) == 0 || !bytes.Equal(digest, sum[:]) {
		return nil, errors.New("native policy integrity check failed")
	}
	return image, nil
}
