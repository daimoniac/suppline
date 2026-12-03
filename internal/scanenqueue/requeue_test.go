package scanenqueue

import (
	"context"
	"sort"
	"strings"
	"testing"

	"github.com/daimoniac/suppline/internal/policy/catalog"
	"github.com/daimoniac/suppline/internal/statestore"
	"github.com/daimoniac/suppline/internal/statestore/storetest"
	"github.com/daimoniac/suppline/internal/types"
)

func newRequeueStore(t *testing.T) *statestore.Store {
	t.Helper()
	store, err := statestore.NewPostgresStore(storetest.URL(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	for _, scan := range []struct{ repo, digest, tag string }{
		{"team/app", "sha256:a", "v1"},
		{"team/app", "sha256:a", "v2"}, // second tag, same digest
		{"team/app", "sha256:b", "v3"},
		{"team/app-old", "sha256:c", "v1"}, // name contains team/app
		{"other/x", "sha256:d", "v1"},
	} {
		if err := store.RecordScan(context.Background(), &statestore.ScanRecord{
			Repository: scan.repo, Digest: scan.digest, Tag: scan.tag,
			PolicyPassed: true, PolicyStatus: "passed",
		}); err != nil {
			t.Fatal(err)
		}
	}
	return store
}

func submittedImages(q *capturingQueue) []string {
	out := make([]string, 0, len(q.submitted))
	for _, task := range q.submitted {
		out = append(out, task.Repository+"@"+task.Digest)
	}
	sort.Strings(out)
	return out
}

func TestRequeue(t *testing.T) {
	tests := []struct {
		name     string
		pageSize int
		run      func(*Enqueuer) (int, error)
		want     []string
	}{
		{
			name: "one repository, exact name, once per digest",
			run: func(e *Enqueuer) (int, error) {
				return e.RequeueRepositories(context.Background(), []string{"team/app"})
			},
			want: []string{"team/app@sha256:a", "team/app@sha256:b"},
		},
		{
			name: "repository name matches ignoring case",
			run: func(e *Enqueuer) (int, error) {
				return e.RequeueRepositories(context.Background(), []string{"Team/App-Old"})
			},
			want: []string{"team/app-old@sha256:c"},
		},
		{
			name: "several repositories and an empty name",
			run: func(e *Enqueuer) (int, error) {
				return e.RequeueRepositories(context.Background(), []string{"other/x", "", "team/app-old"})
			},
			want: []string{"other/x@sha256:d", "team/app-old@sha256:c"},
		},
		{
			name: "unknown repository queues nothing",
			run: func(e *Enqueuer) (int, error) {
				return e.RequeueRepositories(context.Background(), []string{"nope/none"})
			},
			want: []string{},
		},
		{
			name:     "all repositories across pages",
			pageSize: 2,
			run: func(e *Enqueuer) (int, error) {
				return e.RequeueAll(context.Background())
			},
			want: []string{"other/x@sha256:d", "team/app-old@sha256:c", "team/app@sha256:a", "team/app@sha256:b"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			taskQueue := &capturingQueue{}
			enqueuer := New(taskQueue, newRequeueStore(t))
			enqueuer.pageSize = tt.pageSize

			n, err := tt.run(enqueuer)
			if err != nil {
				t.Fatalf("requeue error = %v", err)
			}
			got := submittedImages(taskQueue)
			if n != len(tt.want) || len(got) != len(tt.want) {
				t.Fatalf("queued %d %v, want %v", n, got, tt.want)
			}
			for i := range got {
				if got[i] != tt.want[i] {
					t.Fatalf("queued %v, want %v", got, tt.want)
				}
			}
			for _, task := range taskQueue.submitted {
				if !task.IsRescan {
					t.Errorf("task %s@%s IsRescan = false, want true", task.Repository, task.Digest)
				}
			}
		})
	}
}

func TestRequeueWithoutStore(t *testing.T) {
	enqueuer := New(&capturingQueue{}, nil)
	if _, err := enqueuer.RequeueRepositories(context.Background(), []string{"team/app"}); err == nil {
		t.Fatal("RequeueRepositories() without a store returned nil error")
	}
}

// internal-1, 2026-12-03: commenting out one defaults VEX statement changed the
// decision of all 130 repositories, and the reload requeued every current image.
// Only images with that finding could change.
func TestRequeueScoped(t *testing.T) {
	store, err := statestore.NewPostgresStore(storetest.URL(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	for _, scan := range []struct {
		repo, digest, tag string
		cves              []string
	}{
		{"team/app", "sha256:a", "v1", []string{"CVE-1", "CVE-2"}},
		{"team/app", "sha256:b", "v2", []string{"CVE-2"}},
		{"team/app-old", "sha256:c", "v1", []string{"CVE-1"}}, // CVE-1, but its scope names CVE-9
		{"other/x", "sha256:d", "v1", nil},
		{"other/x", "sha256:e", "v2", nil},
		{"idle/y", "sha256:f", "v1", []string{"CVE-1"}}, // unchanged repository
	} {
		record := &statestore.ScanRecord{Repository: scan.repo, Digest: scan.digest, Tag: scan.tag, PolicyPassed: true, PolicyStatus: "passed"}
		for _, cve := range scan.cves {
			record.Vulnerabilities = append(record.Vulnerabilities, types.VulnerabilityRecord{CVEID: cve, Severity: "HIGH", PackageName: "pkg"})
		}
		if err := store.RecordScan(context.Background(), record); err != nil {
			t.Fatal(err)
		}
	}

	taskQueue := &capturingQueue{}
	queued, err := New(taskQueue, store).RequeueScoped(context.Background(), catalog.DecisionDelta{
		"team/app":     {IDs: []string{"CVE-1"}},
		"team/app-old": {IDs: []string{"CVE-9"}},
		"other/x":      {All: true},
	})
	if err != nil {
		t.Fatalf("RequeueScoped() error = %v", err)
	}
	want := []string{"other/x@sha256:d", "other/x@sha256:e", "team/app@sha256:a"}
	if got := submittedImages(taskQueue); strings.Join(got, ",") != strings.Join(want, ",") || queued != len(want) {
		t.Errorf("requeued %v (%d), want %v", got, queued, want)
	}
}

func TestRequeueScopedWithoutFindingsRequeuesWholeRepositories(t *testing.T) {
	taskQueue := &capturingQueue{}
	queued, err := New(taskQueue, scansOnly{newRequeueStore(t)}).RequeueScoped(context.Background(), catalog.DecisionDelta{
		"team/app": {IDs: []string{"CVE-1"}},
	})
	if err != nil {
		t.Fatalf("RequeueScoped() error = %v", err)
	}
	want := []string{"team/app@sha256:a", "team/app@sha256:b"}
	if got := submittedImages(taskQueue); strings.Join(got, ",") != strings.Join(want, ",") || queued != len(want) {
		t.Errorf("requeued %v (%d), want %v", got, queued, want)
	}
}

// scansOnly hides QueryVulnerabilitiesByCVEIDs.
type scansOnly struct{ store *statestore.Store }

func (s scansOnly) ListScans(ctx context.Context, filter statestore.ScanFilter) ([]*statestore.ScanRecord, error) {
	return s.store.ListScans(ctx, filter)
}
