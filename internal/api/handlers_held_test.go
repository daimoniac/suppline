package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/daimoniac/suppline/internal/config"
	"github.com/daimoniac/suppline/internal/configedit"
	"github.com/daimoniac/suppline/internal/observability"
	"github.com/daimoniac/suppline/internal/policy/catalog"
	"github.com/daimoniac/suppline/internal/queue"
	"github.com/daimoniac/suppline/internal/runway"
	"github.com/daimoniac/suppline/internal/statestore"
)

type fakeHeld struct {
	held     []runway.HeldDigest
	released []string
}

func (f *fakeHeld) Held() []runway.HeldDigest { return f.held }

func (f *fakeHeld) Release(_ context.Context, repository, digest string) (bool, error) {
	f.released = append(f.released, repository+"@"+digest)
	return true, nil
}

func TestHeldDigestsAndCooldownRelease(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "suppline.yml")
	if err := os.WriteFile(path, []byte(`version: 1
defaults:
  cooldown: 7d
sync:
  - source: docker.io/nginx
    target: registry.example.com/nginx
    type: repository
`), 0o644); err != nil {
		t.Fatal(err)
	}
	regsync := &config.RegsyncConfig{
		Version:  1,
		Defaults: config.Defaults{Cooldown: "7d"},
		Sync:     []config.SyncEntry{{Source: "docker.io/nginx", Target: "registry.example.com/nginx", Type: "repository"}},
	}
	server := tasksTestServer(t, &mockStateStore{}, regsync)
	server.SetConfigEditor(configedit.New(
		configedit.Target{LocalPath: path, Retention: 10},
		server.policyCatalog.(*catalog.ConfigCatalog), nil, observability.NewLogger("error"),
	))
	firstSeen := time.Now().Add(-48 * time.Hour)
	held := &fakeHeld{held: []runway.HeldDigest{{
		Repository: "registry.example.com/nginx", Digest: "sha256:held", Source: "docker.io/nginx",
		Tags: []string{"1.27.4"}, FirstSeen: firstSeen, Cooldown: 7 * 24 * time.Hour,
	}}}
	server.SetHeldDigests(held)

	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/mirror/held", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("list: %d %s", rec.Code, rec.Body.String())
	}
	var listed []HeldDigestResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &listed); err != nil {
		t.Fatal(err)
	}
	if len(listed) != 1 || listed[0].Digest != "sha256:held" || listed[0].CooldownSeconds != int64((7*24*time.Hour).Seconds()) {
		t.Fatalf("held = %+v", listed)
	}
	if remaining := time.Duration(listed[0].RemainingSeconds) * time.Second; remaining < 119*time.Hour || remaining > 120*time.Hour {
		t.Errorf("remaining = %s, want about 5d", remaining)
	}

	release := func(body string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		server.router.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/mirror/held/release", bytes.NewBufferString(body)))
		return rec
	}
	if rec := release(`{"repository":"registry.example.com/nginx","digest":"sha256:held"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("release without reason: %d %s", rec.Code, rec.Body.String())
	}
	if rec := release(`{"repository":"registry.example.com/nginx","digest":"sha256:held","reason":"CVE hotfix"}`); rec.Code != http.StatusOK {
		t.Fatalf("release: %d %s", rec.Code, rec.Body.String())
	}
	if !server.runningConfig().CooldownReleased("registry.example.com/nginx", "sha256:held") {
		t.Error("running configuration has no release")
	}
	// The runway rescans a held digest; the handler queues nothing itself.
	if len(held.released) != 1 || held.released[0] != "registry.example.com/nginx@sha256:held" {
		t.Errorf("runway releases = %v", held.released)
	}
	if depth, _ := server.taskQueue.GetQueueDepth(context.Background()); depth != 0 {
		t.Errorf("queue depth = %d, want 0: the runway queues a held digest", depth)
	}
	written, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(written), "cooldown-release:") || !strings.Contains(string(written), "reason: CVE hotfix") {
		t.Errorf("file not updated:\n%s", written)
	}
}

// Without the in-process mirror there is no runway to hold the digest, and the
// config edit no longer requeues the repository for a release, so the handler
// queues the released digest itself, on the workers reserved for urgent tasks.
func TestCooldownReleaseWithoutRunwayQueuesUrgentRescan(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "suppline.yml")
	if err := os.WriteFile(path, []byte(`version: 1
defaults:
  cooldown: 7d
sync:
  - source: docker.io/nginx
    target: registry.example.com/nginx
    type: repository
`), 0o644); err != nil {
		t.Fatal(err)
	}
	regsync := &config.RegsyncConfig{
		Version:  1,
		Defaults: config.Defaults{Cooldown: "7d"},
		Sync:     []config.SyncEntry{{Source: "docker.io/nginx", Target: "registry.example.com/nginx", Type: "repository"}},
	}
	taskQueue := queue.NewInMemoryQueue(10)
	server := NewAPIServer(&config.APIConfig{Port: 8080}, mockAttestationConfig(), &mockStateStore{}, taskQueue, regsync, observability.NewLogger("error"))
	server.SetConfigEditor(configedit.New(
		configedit.Target{LocalPath: path, Retention: 10},
		server.policyCatalog.(*catalog.ConfigCatalog), nil, observability.NewLogger("error"),
	))

	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/mirror/held/release",
		bytes.NewBufferString(`{"repository":"registry.example.com/nginx","digest":"sha256:pending","reason":"CVE hotfix"}`)))
	if rec.Code != http.StatusOK {
		t.Fatalf("release: %d %s", rec.Code, rec.Body.String())
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	task, err := taskQueue.DequeueUrgent(ctx)
	if err != nil {
		t.Fatalf("no urgent task queued: %v", err)
	}
	if task.Repository != "registry.example.com/nginx" || task.Digest != "sha256:pending" || task.Tag != "latest" || !task.IsRescan {
		t.Errorf("task = %+v", task)
	}
}

// pendingScanStore reports current scans pending in their cooldown.
type pendingScanStore struct {
	mockStateStore
	scans []*statestore.ScanRecord
}

func (m *pendingScanStore) ListScans(_ context.Context, filter statestore.ScanFilter) ([]*statestore.ScanRecord, error) {
	var out []*statestore.ScanRecord
	for _, scan := range m.scans {
		if strings.Contains(scan.Repository, filter.Repository) && (filter.PolicyStatus == "" || scan.PolicyStatus == filter.PolicyStatus) {
			out = append(out, scan)
		}
	}
	return out, nil
}

func TestReleaseAllHeld(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "suppline.yml")
	if err := os.WriteFile(path, []byte(`version: 1
defaults:
  cooldown: 7d
sync:
  - source: docker.io/nginx
    target: registry.example.com/nginx
    type: repository
`), 0o644); err != nil {
		t.Fatal(err)
	}
	regsync := &config.RegsyncConfig{
		Version:  1,
		Defaults: config.Defaults{Cooldown: "7d"},
		Sync:     []config.SyncEntry{{Source: "docker.io/nginx", Target: "registry.example.com/nginx", Type: "repository"}},
	}
	store := &pendingScanStore{scans: []*statestore.ScanRecord{
		{Repository: "registry.example.com/nginx", Digest: "sha256:pending", Tag: "1.27.4", PolicyStatus: "pending"},
		{Repository: "registry.example.com/nginx", Digest: "sha256:both", Tag: "1.27.5", PolicyStatus: "pending"},
		{Repository: "registry.example.com/nginx", Digest: "sha256:passed", Tag: "1.27.3", PolicyStatus: "passed"},
		{Repository: "registry.example.com/nginx-old", Digest: "sha256:other", Tag: "1", PolicyStatus: "pending"},
	}}
	server := tasksTestServer(t, store, regsync)
	server.SetConfigEditor(configedit.New(
		configedit.Target{LocalPath: path, Retention: 10},
		server.policyCatalog.(*catalog.ConfigCatalog), nil, observability.NewLogger("error"),
	))
	now := time.Now()
	week := 7 * 24 * time.Hour
	held := &fakeHeld{held: []runway.HeldDigest{
		{Repository: "registry.example.com/nginx", Digest: "sha256:both", FirstSeen: now.Add(-time.Hour), Cooldown: week},
		{Repository: "registry.example.com/nginx", Digest: "sha256:runway", FirstSeen: now.Add(-time.Hour), Cooldown: week},
		{Repository: "registry.example.com/nginx", Digest: "sha256:over", FirstSeen: now.Add(-8 * 24 * time.Hour), Cooldown: week},
		{Repository: "registry.example.com/nginx", Digest: "sha256:released", FirstSeen: now.Add(-time.Hour), Cooldown: week, Released: true},
		{Repository: "registry.example.com/redis", Digest: "sha256:elsewhere", FirstSeen: now.Add(-time.Hour), Cooldown: week},
	}}
	server.SetHeldDigests(held)

	releaseAll := func(body string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		server.router.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/mirror/held/release-all", bytes.NewBufferString(body)))
		return rec
	}
	if rec := releaseAll(`{"repository":"registry.example.com/nginx"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("release-all without reason: %d %s", rec.Code, rec.Body.String())
	}
	rec := releaseAll(`{"repository":"registry.example.com/nginx","reason":"CVE hotfix"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("release-all: %d %s", rec.Code, rec.Body.String())
	}
	var result ConfigEditResult
	if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if result.Updated != 3 {
		t.Errorf("updated = %d, want 3 (pending, both, runway)", result.Updated)
	}
	for _, digest := range []string{"sha256:pending", "sha256:both", "sha256:runway"} {
		if !server.runningConfig().CooldownReleased("registry.example.com/nginx", digest) {
			t.Errorf("%s not released in the running configuration", digest)
		}
	}
	for _, digest := range []string{"sha256:passed", "sha256:over", "sha256:other"} {
		if server.runningConfig().CooldownReleased("registry.example.com/nginx", digest) {
			t.Errorf("%s released, but it was not held in its cooldown", digest)
		}
	}
	written, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Count(string(written), "- digest: "); got != 3 {
		t.Errorf("file has %d releases, want 3:\n%s", got, written)
	}
	if len(held.released) != 3 {
		t.Errorf("runway releases = %v, want 3", held.released)
	}

	if rec := releaseAll(`{"repository":"registry.example.com/redis-none","reason":"x"}`); rec.Code != http.StatusNotFound {
		t.Errorf("release-all with nothing held: %d %s", rec.Code, rec.Body.String())
	}
}

// repositoryStore serves a fixed tag list for GET /repositories/{name}.
type repositoryStore struct {
	pendingScanStore
	tags []statestore.TagInfo
}

func (m *repositoryStore) GetRepository(_ context.Context, name string, _ statestore.RepositoryTagFilter) (*statestore.RepositoryDetail, error) {
	return &statestore.RepositoryDetail{Name: name, Tags: append([]statestore.TagInfo(nil), m.tags...), Total: len(m.tags)}, nil
}

// A new tag held in its cooldown and an update the runway holds behind an
// existing tag look the same to the operator: the tag is held.
func TestRepositoryMarksHeldTags(t *testing.T) {
	now := time.Now()
	week := 7 * 24 * time.Hour
	store := &repositoryStore{
		pendingScanStore: pendingScanStore{scans: []*statestore.ScanRecord{
			{Repository: "registry.example.com/nginx", Digest: "sha256:new", Tag: "1.28.0", PolicyStatus: "pending",
				CreatedAt: now.Unix(), ReleaseAgeSeconds: 3600, MinimumReleaseAgeSeconds: int64(week.Seconds())},
			{Repository: "registry.example.com/nginx", Digest: "sha256:over", Tag: "1.26.0", PolicyStatus: "pending",
				CreatedAt: now.Unix(), ReleaseAgeSeconds: int64(week.Seconds()) + 1, MinimumReleaseAgeSeconds: int64(week.Seconds())},
		}},
		tags: []statestore.TagInfo{
			{Name: "1.28.0", Digest: "sha256:new", PolicyStatus: "pending"},
			{Name: "1.27.4", Digest: "sha256:current", PolicyStatus: "passed"},
			{Name: "1.27.3", Digest: "sha256:old", PolicyStatus: "passed"},
			{Name: "1.26.0", Digest: "sha256:over", PolicyStatus: "pending"},
		},
	}
	regsync := &config.RegsyncConfig{Version: 1, Sync: []config.SyncEntry{{Source: "docker.io/nginx", Target: "registry.example.com/nginx", Type: "repository"}}}
	server := tasksTestServer(t, store, regsync)
	server.SetHeldDigests(&fakeHeld{held: []runway.HeldDigest{
		// An update held behind 1.27.4, which still points to sha256:current.
		{Repository: "registry.example.com/nginx", Digest: "sha256:update", Tags: []string{"1.27.4"}, FirstSeen: now.Add(-time.Hour), Cooldown: week},
		// An update whose cooldown is over: only a passing scan can move it now.
		{Repository: "registry.example.com/nginx", Digest: "sha256:failing", Tags: []string{"1.27.3"}, FirstSeen: now.Add(-8 * 24 * time.Hour), Cooldown: week},
	}})

	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/repositories/registry.example.com/nginx", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("get repository: %d %s", rec.Code, rec.Body.String())
	}
	var detail statestore.RepositoryDetail
	if err := json.Unmarshal(rec.Body.Bytes(), &detail); err != nil {
		t.Fatal(err)
	}
	if detail.HeldCount != 2 {
		t.Errorf("HeldCount = %d, want 2", detail.HeldCount)
	}
	want := map[string]string{"1.28.0": "sha256:new", "1.27.4": "sha256:update", "1.27.3": "", "1.26.0": ""}
	for _, tag := range detail.Tags {
		got := ""
		if tag.Held != nil {
			got = tag.Held.Digest
			if tag.Held.RemainingSeconds == nil || *tag.Held.RemainingSeconds <= 0 {
				t.Errorf("%s: remaining = %v, want the cooldown left", tag.Name, tag.Held.RemainingSeconds)
			}
		}
		if got != want[tag.Name] {
			t.Errorf("%s held = %q, want %q", tag.Name, got, want[tag.Name])
		}
	}
}
