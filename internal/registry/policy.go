package registry

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
)

// Limit native helpers independently of their on-disk file mode.
const MaxHelper = 32 << 20

// Activate installs one verified image and its digest atomically. Never accept
// an empty policy or a caller-supplied digest for different bytes.
func (s *Store) Activate(data []byte, digest [32]byte) error {
	return s.ActivateContext(context.Background(), data, digest)
}

// ActivateContext rolls back an interrupted replacement before commit.
func (s *Store) ActivateContext(ctx context.Context, data []byte, digest [32]byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(data) == 0 || len(data) > MaxHelper || sha256.Sum256(data) != digest {
		return errors.New("invalid helper bytes")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, "INSERT OR REPLACE INTO native_policy(slot,digest,image) VALUES(1,?,?)", digest[:], data); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return tx.Commit()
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
