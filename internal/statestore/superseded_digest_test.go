package statestore

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestRecordScan_RetainsInUseDigestWhenTagMoves(t *testing.T) {
	store, cleanup := createTestStore(t)
	defer cleanup()

	pgStore := store.(*Store)
	ctx := context.Background()
	repo := "hostingmaloonde/dhi_traefik"
	tag := "3.7.13-debian13"
	oldDigest := "sha256:f3f03c346b8ef599c1ef8a975066d96561270c9737884dab222414e8d0fee473"
	newDigest := "sha256:1a64c035a0d036ffbcfa94d085a53290b0dccbfd9ad199f188f555e118f234aa"

	if err := store.RecordScan(ctx, &ScanRecord{
		Repository:   repo,
		Digest:       oldDigest,
		Tag:          tag,
		PolicyPassed: true,
		PolicyStatus: "passed",
	}); err != nil {
		t.Fatalf("RecordScan(old): %v", err)
	}
	if err := pgStore.RecordClusterInventory(ctx, "hetzner-1", []ClusterImageEntry{
		{Namespace: "traefik", ImageRef: "docker.io/hostingmaloonde/dhi_traefik", Tag: tag, Digest: oldDigest},
	}, time.Now().UTC()); err != nil {
		t.Fatalf("RecordClusterInventory: %v", err)
	}
	if err := store.RecordScan(ctx, &ScanRecord{
		Repository:   repo,
		Digest:       newDigest,
		Tag:          tag,
		PolicyPassed: true,
		PolicyStatus: "passed",
	}); err != nil {
		t.Fatalf("RecordScan(new): %v", err)
	}

	if got := artifactSuperseded(t, pgStore, repo, oldDigest, tag); got != 1 {
		t.Fatalf("old digest superseded=%d, want 1", got)
	}
	if got := artifactSuperseded(t, pgStore, repo, newDigest, tag); got != 0 {
		t.Fatalf("new digest superseded=%d, want 0", got)
	}

	detail, err := pgStore.GetRepository(ctx, repo, RepositoryTagFilter{})
	if err != nil {
		t.Fatalf("GetRepository: %v", err)
	}
	if detail.Total != 1 || len(detail.Tags) != 1 || detail.Tags[0].Digest != newDigest {
		t.Fatalf("repository view = total %d tags %+v, want only the new digest", detail.Total, detail.Tags)
	}

	if _, err := pgStore.GetLastRepositoryScan(ctx, repo, oldDigest); err != nil {
		t.Fatalf("old digest scan was dropped: %v", err)
	}

	// A later renewal of the pinned digest must not become the tag's current binding.
	if err := store.RecordScan(ctx, &ScanRecord{
		Repository:       repo,
		Digest:           oldDigest,
		Tag:              tag,
		PolicyPassed:     true,
		PolicyStatus:     "passed",
		RetainSuperseded: true,
	}); err != nil {
		t.Fatalf("RecordScan(retain): %v", err)
	}
	detail, err = pgStore.GetRepository(ctx, repo, RepositoryTagFilter{})
	if err != nil {
		t.Fatalf("GetRepository after renewal: %v", err)
	}
	if detail.Total != 1 || detail.Tags[0].Digest != newDigest {
		t.Fatalf("renewal took over the tag: %+v", detail.Tags)
	}
	if got := artifactSuperseded(t, pgStore, repo, oldDigest, tag); got != 1 {
		t.Fatalf("renewed digest superseded=%d, want 1", got)
	}
}

func TestRecordScan_TagOnlyRuntimeUseDoesNotRetainOldDigest(t *testing.T) {
	store, cleanup := createTestStore(t)
	defer cleanup()

	pgStore := store.(*Store)
	ctx := context.Background()
	repo := "hostingmaloonde/dhi_traefik"
	tag := "3.7.13-debian13"
	oldDigest := "sha256:f3f03c346b8ef599c1ef8a975066d96561270c9737884dab222414e8d0fee473"
	newDigest := "sha256:1a64c035a0d036ffbcfa94d085a53290b0dccbfd9ad199f188f555e118f234aa"

	if err := store.RecordScan(ctx, &ScanRecord{
		Repository:   repo,
		Digest:       oldDigest,
		Tag:          tag,
		PolicyPassed: true,
		PolicyStatus: "passed",
	}); err != nil {
		t.Fatalf("RecordScan(old): %v", err)
	}
	if err := pgStore.RecordClusterInventory(ctx, "hetzner-1", []ClusterImageEntry{
		{Namespace: "traefik", ImageRef: "docker.io/hostingmaloonde/dhi_traefik", Tag: tag},
	}, time.Now().UTC()); err != nil {
		t.Fatalf("RecordClusterInventory: %v", err)
	}
	if err := store.RecordScan(ctx, &ScanRecord{
		Repository:   repo,
		Digest:       newDigest,
		Tag:          tag,
		PolicyPassed: true,
		PolicyStatus: "passed",
	}); err != nil {
		t.Fatalf("RecordScan(new): %v", err)
	}

	if _, err := pgStore.GetLastRepositoryScan(ctx, repo, oldDigest); err == nil {
		t.Fatal("tag-only inventory kept the old digest")
	} else if err != ErrScanNotFound {
		t.Fatalf("GetLastRepositoryScan(old): %v", err)
	}
}

func TestReconcileSupersededDigests_RenewsStalePinAndDropsUnused(t *testing.T) {
	store, cleanup := createTestStore(t)
	defer cleanup()

	pgStore := store.(*Store)
	ctx := context.Background()
	repo := "hostingmaloonde/dhi_traefik"
	tag := "3.7.13-debian13"
	oldDigest := "sha256:f3f03c346b8ef599c1ef8a975066d96561270c9737884dab222414e8d0fee473"
	newDigest := "sha256:1a64c035a0d036ffbcfa94d085a53290b0dccbfd9ad199f188f555e118f234aa"

	if err := store.RecordScan(ctx, &ScanRecord{
		Repository:   repo,
		Digest:       oldDigest,
		Tag:          tag,
		PolicyPassed: true,
		PolicyStatus: "passed",
	}); err != nil {
		t.Fatalf("RecordScan(old): %v", err)
	}
	if err := pgStore.RecordClusterInventory(ctx, "hetzner-1", []ClusterImageEntry{
		{Namespace: "traefik", ImageRef: "docker.io/hostingmaloonde/dhi_traefik", Tag: tag, Digest: oldDigest},
	}, time.Now().UTC()); err != nil {
		t.Fatalf("RecordClusterInventory: %v", err)
	}
	if err := store.RecordScan(ctx, &ScanRecord{
		Repository:   repo,
		Digest:       newDigest,
		Tag:          tag,
		PolicyPassed: true,
		PolicyStatus: "passed",
	}); err != nil {
		t.Fatalf("RecordScan(new): %v", err)
	}

	fresh, err := pgStore.ReconcileSupersededDigests(ctx, repo, []string{newDigest}, 7*24*time.Hour)
	if err != nil {
		t.Fatalf("Reconcile fresh: %v", err)
	}
	if len(fresh) != 0 {
		t.Fatalf("fresh pin returned %+v, want none", fresh)
	}

	oldScanAt := time.Now().UTC().Add(-8 * 24 * time.Hour).Unix()
	if _, err := pgStore.db.ExecContext(ctx, `
		UPDATE scan_records SET created_at = ?
		WHERE artifact_id IN (
			SELECT a.id FROM artifacts a
			JOIN repositories r ON r.id = a.repository_id
			WHERE r.name = ? AND a.digest = ?
		)
	`, oldScanAt, repo, oldDigest); err != nil {
		t.Fatalf("backdate scan: %v", err)
	}

	due, err := pgStore.ReconcileSupersededDigests(ctx, repo, []string{newDigest}, 7*24*time.Hour)
	if err != nil {
		t.Fatalf("Reconcile due: %v", err)
	}
	if len(due) != 1 || due[0].Digest != oldDigest || due[0].Tag != tag || due[0].Repository != repo || !due[0].StoredTag {
		t.Fatalf("due renewals = %+v", due)
	}

	// The tag moved back to the pinned digest before the next rescan.
	restored, err := pgStore.EnsureArtifactTagBinding(ctx, repo, oldDigest, tag)
	if err != nil {
		t.Fatalf("EnsureArtifactTagBinding: %v", err)
	}
	if restored {
		t.Fatal("restoring an existing binding reported a new alias")
	}
	if got := artifactSuperseded(t, pgStore, repo, oldDigest, tag); got != 0 {
		t.Fatalf("restored digest superseded=%d, want 0", got)
	}
	detail, err := pgStore.GetRepository(ctx, repo, RepositoryTagFilter{})
	if err != nil {
		t.Fatalf("GetRepository after restore: %v", err)
	}
	if detail.Total != 1 || detail.Tags[0].Digest != oldDigest {
		t.Fatalf("restored tag view = %+v, want old digest", detail.Tags)
	}

	// Pin goes away. The retained successor from the earlier move was deleted
	// because it was not in use; record it again as superseded and then drop it.
	if err := store.RecordScan(ctx, &ScanRecord{
		Repository:   repo,
		Digest:       newDigest,
		Tag:          tag,
		PolicyPassed: true,
		PolicyStatus: "passed",
	}); err != nil {
		t.Fatalf("RecordScan(new again): %v", err)
	}
	reportedAt := time.Now().UTC()
	if err := pgStore.RecordClusterInventory(ctx, "hetzner-1", []ClusterImageEntry{
		{Namespace: "traefik", ImageRef: "docker.io/hostingmaloonde/dhi_traefik", Tag: tag, Digest: oldDigest},
	}, reportedAt); err != nil {
		t.Fatalf("re-record inventory: %v", err)
	}
	if _, err := pgStore.db.ExecContext(ctx, `
		UPDATE cluster_images_seen SET last_seen_at = ?
	`, reportedAt.Add(-2*time.Hour).Unix()); err != nil {
		t.Fatalf("age inventory: %v", err)
	}
	if _, err := pgStore.db.ExecContext(ctx, `
		UPDATE clusters SET last_reported_at = ?
	`, reportedAt.Unix()); err != nil {
		t.Fatalf("bump cluster report: %v", err)
	}

	left, err := pgStore.ReconcileSupersededDigests(ctx, repo, []string{newDigest}, time.Hour)
	if err != nil {
		t.Fatalf("Reconcile unused: %v", err)
	}
	if len(left) != 0 {
		t.Fatalf("unused digest still renewing: %+v", left)
	}
	if _, err := pgStore.GetLastRepositoryScan(ctx, repo, oldDigest); err == nil {
		t.Fatal("unused superseded digest was kept")
	} else if err != ErrScanNotFound {
		t.Fatalf("GetLastRepositoryScan(old): %v", err)
	}
}

func artifactSuperseded(t *testing.T, store *Store, repo, digest, tag string) int {
	t.Helper()
	var superseded int
	err := store.db.QueryRowContext(context.Background(), `
		SELECT a.superseded
		FROM artifacts a
		JOIN repositories r ON r.id = a.repository_id
		WHERE r.name = ? AND a.digest = ? AND a.tag = ?
	`, repo, digest, tag).Scan(&superseded)
	if err != nil {
		t.Fatalf("superseded flag for %s: %v", digest, err)
	}
	return superseded
}

func TestReconcileSupersededDigests_MarksClusterOnlyTag(t *testing.T) {
	store, cleanup := createTestStore(t)
	defer cleanup()

	pgStore := store.(*Store)
	ctx := context.Background()
	repo := "hostingmaloonde/minio_minio"
	gone := "sha256:34c8e2f52a5984492555427fee07254c80036bdb7079bb91679232abd7a4fa20"

	if err := pgStore.RecordClusterInventory(ctx, "internal1", []ClusterImageEntry{
		{Namespace: "minio", ImageRef: "docker.io/hostingmaloonde/minio_minio", Tag: "RELEASE.2024-12-18T13-15-44Z", Digest: gone},
	}, time.Now().UTC()); err != nil {
		t.Fatalf("RecordClusterInventory: %v", err)
	}

	due, err := pgStore.ReconcileSupersededDigests(ctx, repo, nil, 7*24*time.Hour)
	if err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	if len(due) != 1 || due[0].Digest != gone || due[0].Tag != "RELEASE.2024-12-18T13-15-44Z" || due[0].StoredTag {
		t.Fatalf("renewals = %+v, want the cluster tag marked as not stored", due)
	}
}

// The tag runway holds dhi_grafana@sha256:6a28a7ab… for 13.3.2 and
// 13.3.2-debian13 during its cooldown. When it published 13.3.2 on an older,
// attested digest, recording that scan deleted the held digest's scan, and the
// next mirror pass scanned it from scratch. A held digest is kept like an
// in-use one until the runway lets it go.
func TestRecordScan_RetainsHeldDigestWhenTagMoves(t *testing.T) {
	store, cleanup := createTestStore(t)
	defer cleanup()

	pgStore := store.(*Store)
	ctx := context.Background()
	repo := "hostingmaloonde/dhi_grafana"
	published := "sha256:a477125a2ea4f613f185670df5afd7f4bce50390a4d1ea4839c90f7e2f8fcd3b"
	held := "sha256:6a28a7ab4ad3940803a1e98721fead7691de5408cf0b87cba0dda95763fc5b41"
	heldNewTag := "sha256:9402530be8a103c675fd10f4e6322b5582c9ffbb8078df55963efab74b9305b8"
	holding := map[string]bool{held: true, heldNewTag: true}
	pgStore.SetHeldDigests(func(repository string) []string {
		if repository != repo {
			return nil
		}
		var out []string
		for digest, ok := range holding {
			if ok {
				out = append(out, digest)
			}
		}
		return out
	})

	record := func(digest, tag string, retain bool) {
		t.Helper()
		if err := store.RecordScan(ctx, &ScanRecord{
			Repository: repo, Digest: digest, Tag: tag,
			PolicyStatus: "pending", RetainSuperseded: retain,
		}); err != nil {
			t.Fatalf("RecordScan(%s, %s): %v", digest, tag, err)
		}
	}
	record(held, "13.3.2", true)
	record(heldNewTag, "13.3.3", true)
	// The runway publishes 13.3.2 and its first scan takes the tag.
	record(published, "13.3.2", false)
	// The runway publishes 13.3.3 on the same, already scanned digest.
	if _, err := pgStore.EnsureArtifactTagBinding(ctx, repo, published, "13.3.3"); err != nil {
		t.Fatalf("EnsureArtifactTagBinding: %v", err)
	}

	for digest, tag := range map[string]string{held: "13.3.2", heldNewTag: "13.3.3"} {
		if got := artifactSuperseded(t, pgStore, repo, digest, tag); got != 1 {
			t.Fatalf("held %s superseded=%d, want 1", digest, got)
		}
		if _, err := pgStore.GetLastRepositoryScanSummary(ctx, repo, digest); err != nil {
			t.Fatalf("held digest %s lost its scan: %v", digest, err)
		}
	}

	// The runway drops the candidate: the next discovery releases it.
	holding[held] = false
	if _, err := pgStore.ReconcileSupersededDigests(ctx, repo, []string{published}, 7*24*time.Hour); err != nil {
		t.Fatalf("ReconcileSupersededDigests: %v", err)
	}
	if _, err := pgStore.GetLastRepositoryScanSummary(ctx, repo, held); !errors.Is(err, ErrScanNotFound) {
		t.Fatalf("dropped candidate scan = %v, want it released", err)
	}
}

func TestDigestInUse_MatchesRepositoryOfLatestReport(t *testing.T) {
	store, cleanup := createTestStore(t)
	defer cleanup()

	pgStore := store.(*Store)
	ctx := context.Background()
	repo := "hostingmaloonde/dhi_grafana"
	pinned := "sha256:6a28a7ab4ad3940803a1e98721fead7691de5408cf0b87cba0dda95763fc5b41"

	if err := pgStore.RecordClusterInventory(ctx, "hetzner1", []ClusterImageEntry{
		{Namespace: "monitoring", ImageRef: "docker.io/hostingmaloonde/dhi_grafana", Tag: "13.3.2-debian13", Digest: pinned},
	}, time.Now().UTC()); err != nil {
		t.Fatalf("RecordClusterInventory: %v", err)
	}

	for _, tc := range []struct {
		repository, digest string
		want               bool
	}{
		{repo, pinned, true},
		{"docker.io/" + repo, pinned, true},
		// Another mirror of the same digest needs its own attestation.
		{"hostingmaloonde/grafana", pinned, false},
		{repo, "sha256:other", false},
		{repo, "", false},
	} {
		got, err := pgStore.DigestInUse(ctx, tc.repository, tc.digest)
		if err != nil || got != tc.want {
			t.Errorf("DigestInUse(%q, %q) = %t, %v; want %t", tc.repository, tc.digest, got, err, tc.want)
		}
	}

	// A later report without the digest means it no longer runs.
	if err := pgStore.RecordClusterInventory(ctx, "hetzner1", []ClusterImageEntry{
		{Namespace: "monitoring", ImageRef: "docker.io/hostingmaloonde/dhi_grafana", Tag: "13.3.2-debian13", Digest: "sha256:other"},
	}, time.Now().UTC().Add(time.Minute)); err != nil {
		t.Fatalf("RecordClusterInventory: %v", err)
	}
	if got, err := pgStore.DigestInUse(ctx, repo, pinned); err != nil || got {
		t.Fatalf("DigestInUse after the pod moved = %t, %v; want false", got, err)
	}
}
