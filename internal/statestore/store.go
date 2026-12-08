package statestore

import (
	"context"
	"fmt"
	"slices"
	"sync/atomic"
)

// Store implements StateStore on PostgreSQL.
//
// Runtime usage follows each cluster's latest inventory report: an image is in
// use while the cluster's most recent report contains it. The cluster agent
// decides how long short-lived pods stay in its reports.
type Store struct {
	db *DB
	// heldDigests lists the digests the tag runway holds in a repository.
	// Nil means none.
	heldDigests atomic.Pointer[func(repository string) []string]
}

// SetHeldDigests tells the store which digests the tag runway holds. When a
// tag moves, their scans are kept behind it like an in-use digest's, so a
// held digest is not scanned from scratch on the next mirror pass.
func (s *Store) SetHeldDigests(held func(repository string) []string) {
	if held == nil {
		s.heldDigests.Store(nil)
		return
	}
	s.heldDigests.Store(&held)
}

func (s *Store) isHeld(repository, digest string) bool {
	held := s.heldDigests.Load()
	if held == nil {
		return false
	}
	return slices.Contains((*held)(repository), digest)
}

type clusterImageIdentity struct {
	namespace string
	imageRef  string
	tag       string
}

type normalizedClusterImageGroup struct {
	identity   clusterImageIdentity
	digests    []string
	digestSeen map[string]struct{}
	hasEmpty   bool
	// workloads holds the merged owners per digest; "" is the digest-less entry.
	workloads map[string][]string
}

// Ping checks that PostgreSQL answers on a pooled connection.
func (s *Store) Ping(ctx context.Context) error {
	if err := s.db.PingContext(ctx); err != nil {
		return fmt.Errorf("ping postgres: %w", err)
	}
	return nil
}

// Close closes the database connection pool.
func (s *Store) Close() error {
	return s.db.Close()
}

// initSchema creates or migrates the schema.
func (s *Store) initSchema() error {
	return s.initPostgresSchema()
}
