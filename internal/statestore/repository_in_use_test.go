package statestore

import (
	"context"
	"testing"
	"time"
)

// A cluster that pulls an image from its source registry runs the digest
// suppline mirrored, under another repository name. The mirror target is
// still in use.
func TestRepositoryInUse_MatchesMirroredDigestUnderSourceName(t *testing.T) {
	store, cleanup := createTestStore(t)
	defer cleanup()

	pgStore := store.(*Store)
	ctx := context.Background()
	const (
		repo   = "hostingmaloonde/shcomp"
		source = "registry.gitlab.com/cmd/dev/shcomp"
		tag    = "sha7602689c"
		digest = "sha256:ea1c443dad154ea1c443dad154ea1c443dad154ea1c443dad154ea1c443"
		other  = "sha256:0000000000000000000000000000000000000000000000000000000000000000"
	)

	if err := store.RecordScan(ctx, &ScanRecord{Repository: repo, Digest: digest, Tag: tag, PolicyStatus: "failed"}); err != nil {
		t.Fatalf("RecordScan: %v", err)
	}

	report := func(entries ...ClusterImageEntry) {
		t.Helper()
		if err := pgStore.RecordClusterInventory(ctx, "c1", entries, time.Now()); err != nil {
			t.Fatalf("RecordClusterInventory: %v", err)
		}
	}
	inUse := func() bool {
		t.Helper()
		used, err := pgStore.RepositoryInUse(ctx, repo)
		if err != nil {
			t.Fatalf("RepositoryInUse: %v", err)
		}
		return used
	}

	report(ClusterImageEntry{Namespace: "integration", ImageRef: source, Tag: tag, Digest: other})
	if inUse() {
		t.Fatal("a source image with a digest suppline never stored must not count")
	}

	report(ClusterImageEntry{Namespace: "integration", ImageRef: source, Tag: tag, Digest: digest})
	if !inUse() {
		t.Fatal("the mirrored digest runs under its source name; the repository is in use")
	}
}

// RepositoryInUse narrows its inventory read in SQL by the repository's last
// path segment. Every spelling that normalizes to the repository must still
// match, and a repository that only shares a prefix must not.
func TestRepositoryInUse_MatchesEveryReferenceSpelling(t *testing.T) {
	store, cleanup := createTestStore(t)
	defer cleanup()

	pgStore := store.(*Store)
	ctx := context.Background()

	if err := pgStore.RecordClusterInventory(ctx, "c1", []ClusterImageEntry{
		{Namespace: "web", ImageRef: "index.docker.io/library/nginx:1.27", Tag: "1.27"},
		{Namespace: "db", ImageRef: "Docker.io/HostingMaloonde/Supabase_Storage-API:v1@sha256:abc", Tag: "v1", Digest: "sha256:abc"},
		{Namespace: "apps", ImageRef: "registry.gitlab.com/cmd/devops/app", Tag: "sha-1"},
	}, time.Now()); err != nil {
		t.Fatalf("RecordClusterInventory: %v", err)
	}

	cases := map[string]bool{
		"nginx":                                true,
		"docker.io/library/nginx":              true,
		"hostingmaloonde/supabase_storage-api": true,
		"registry.gitlab.com/cmd/devops/app":   true,
		"REGISTRY.gitlab.com/cmd/devops/app":   true,
		"hostingmaloonde/supabase":             false,
		"registry.gitlab.com/cmd/devops/ap":    false,
		"registry.gitlab.com/cmd/other/app":    false,
	}
	for repository, want := range cases {
		used, err := pgStore.RepositoryInUse(ctx, repository)
		if err != nil {
			t.Fatalf("RepositoryInUse(%q): %v", repository, err)
		}
		if used != want {
			t.Errorf("RepositoryInUse(%q) = %v, want %v", repository, used, want)
		}
	}
}
