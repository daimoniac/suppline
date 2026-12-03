package statestore

import (
	"context"
	"testing"
	"time"
)

// internal-1, 2026-12-03: ten newly configured repositories ran in production
// but were not scanned yet, and the dashboard called everything compliant.
func TestListRunningUnscanned(t *testing.T) {
	store, cleanup := createTestStore(t)
	defer cleanup()
	pgStore := store.(*Store)
	ctx := context.Background()

	const (
		app     = "registry.example.com/team/app"
		scanned = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
		running = "sha256:2222222222222222222222222222222222222222222222222222222222222222"
	)
	if err := store.RecordScan(ctx, &ScanRecord{Repository: app, Digest: scanned, Tag: "v1", PolicyStatus: "failed"}); err != nil {
		t.Fatalf("RecordScan: %v", err)
	}
	if err := pgStore.RecordClusterInventory(ctx, "prod", []ClusterImageEntry{
		{Namespace: "a", ImageRef: app, Tag: "v1", Digest: scanned},     // scanned
		{Namespace: "a", ImageRef: app, Tag: "v2", Digest: running},     // not scanned
		{Namespace: "b", ImageRef: app, Tag: "v2", Digest: running},     // same image, other namespace
		{Namespace: "a", ImageRef: app, Tag: "v1"},                      // no digest, tag v1 scanned
		{Namespace: "a", ImageRef: app, Tag: "v3"},                      // no digest, tag v3 not scanned
		{Namespace: "a", ImageRef: "docker.io/library/redis", Tag: "7"}, // not configured
	}, time.Now()); err != nil {
		t.Fatalf("RecordClusterInventory: %v", err)
	}

	got, err := pgStore.ListRunningUnscanned(ctx, []string{app, "registry.example.com/team/idle"})
	if err != nil {
		t.Fatalf("ListRunningUnscanned: %v", err)
	}
	want := []RunningImage{
		{Repository: app, Tag: "v2", Digest: running},
		{Repository: app, Tag: "v3"},
	}
	if len(got) != len(want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("entry %d = %+v, want %+v", i, got[i], want[i])
		}
	}

	// Once the digest is scanned it no longer counts.
	if err := store.RecordScan(ctx, &ScanRecord{Repository: app, Digest: running, Tag: "v2", PolicyStatus: "passed", PolicyPassed: true}); err != nil {
		t.Fatalf("RecordScan: %v", err)
	}
	got, err = pgStore.ListRunningUnscanned(ctx, []string{app})
	if err != nil {
		t.Fatalf("ListRunningUnscanned: %v", err)
	}
	if len(got) != 1 || got[0].Tag != "v3" {
		t.Errorf("after the scan got %+v, want only v3", got)
	}
}
