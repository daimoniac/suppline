package watcher

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/daimoniac/suppline/internal/types"

	"github.com/daimoniac/suppline/internal/config"
	domainerrors "github.com/daimoniac/suppline/internal/errors"
	"github.com/daimoniac/suppline/internal/observability"
	"github.com/daimoniac/suppline/internal/queue"
	"github.com/daimoniac/suppline/internal/registry"
	"github.com/daimoniac/suppline/internal/scanenqueue"
	"github.com/daimoniac/suppline/internal/statestore"
)

// Mock implementations for testing

type mockRegistryClient struct {
	repositories []string
	tags         map[string][]string
	digests      map[string]string // repo:tag -> digest
	err          error
	// manifests lists the digests stored by digest. Nil leaves GetManifest
	// unimplemented.
	manifests map[string]bool
}

func (m *mockRegistryClient) ListRepositories(ctx context.Context) ([]string, error) {
	if m.err != nil {
		return nil, m.err
	}
	return m.repositories, nil
}

func (m *mockRegistryClient) ListTags(ctx context.Context, repo string) ([]string, error) {
	if m.err != nil {
		return nil, m.err
	}
	if tags, ok := m.tags[repo]; ok {
		return tags, nil
	}
	return []string{}, nil
}

func (m *mockRegistryClient) GetDigest(ctx context.Context, repo, tag string) (string, error) {
	if m.err != nil {
		return "", m.err
	}
	key := fmt.Sprintf("%s:%s", repo, tag)
	if digest, ok := m.digests[key]; ok {
		return digest, nil
	}
	return fmt.Sprintf("sha256:mock%s%s", repo, tag), nil
}

func (m *mockRegistryClient) GetManifest(ctx context.Context, repo, digest string) (*registry.Manifest, error) {
	if m.manifests == nil {
		return nil, fmt.Errorf("not implemented")
	}
	if !m.manifests[digest] {
		return nil, domainerrors.NewManifestNotFoundf("manifest %s not found", digest)
	}
	return &registry.Manifest{Digest: digest}, nil
}

func (m *mockRegistryClient) ImageLabels(ctx context.Context, repo, digest string) (map[string]string, error) {
	return nil, nil
}

func (m *mockRegistryClient) UnpackImage(context.Context, string, string, string) error {
	return fmt.Errorf("image unpack is not available")
}

func (m *mockRegistryClient) MoveTag(context.Context, string, string, string) error {
	return fmt.Errorf("tag moves are not available")
}

func (m *mockRegistryClient) VerifyTagExists(ctx context.Context, repo, tag string) error {
	if m.err != nil {
		return m.err
	}
	// Mock implementation - just check if we have tags for this repo
	if tags, ok := m.tags[repo]; ok {
		for _, t := range tags {
			if t == tag {
				return nil
			}
		}
	}
	return fmt.Errorf("tag not found")
}

func (m *mockRegistryClient) GetManifestWithTagVerification(ctx context.Context, repo, tag, digest string) (*registry.Manifest, error) {
	// First verify tag exists
	if err := m.VerifyTagExists(ctx, repo, tag); err != nil {
		return nil, fmt.Errorf("tag verification failed: %w", err)
	}
	// Then get manifest
	return m.GetManifest(ctx, repo, digest)
}

type mockStateStore struct {
	scans        map[string]*statestore.ScanRecord
	dueForRescan []string
	err          error
	bindings     map[string]bool // "repo|digest|tag" -> exists
	boundAliases []string
}

func (m *mockStateStore) RecordScan(ctx context.Context, record *statestore.ScanRecord) error {
	if m.err != nil {
		return m.err
	}
	if m.scans == nil {
		m.scans = make(map[string]*statestore.ScanRecord)
	}
	m.scans[record.Digest] = record
	return nil
}

func (m *mockStateStore) GetLastScan(ctx context.Context, digest string) (*statestore.ScanRecord, error) {
	if m.err != nil {
		return nil, m.err
	}
	if scan, ok := m.scans[digest]; ok {
		return scan, nil
	}
	return nil, statestore.ErrScanNotFound
}

func (m *mockStateStore) GetLastRepositoryScan(ctx context.Context, repository, digest string) (*statestore.ScanRecord, error) {
	scan, err := m.GetLastScan(ctx, digest)
	if err != nil {
		return nil, err
	}
	if scan.Repository != repository {
		return nil, statestore.ErrScanNotFound
	}
	return scan, nil
}

func (m *mockStateStore) ListDueForRescan(ctx context.Context, interval time.Duration) ([]string, error) {
	if m.err != nil {
		return nil, m.err
	}
	return m.dueForRescan, nil
}

func (m *mockStateStore) CountDueForRescan(ctx context.Context, olderThan time.Duration) (int, error) {
	if m.err != nil {
		return 0, m.err
	}
	_ = olderThan
	return len(m.dueForRescan), nil
}

func (m *mockStateStore) ListDueForRescanArtifacts(ctx context.Context, olderThan time.Duration) ([]*statestore.ScanRecord, error) {
	if m.err != nil {
		return nil, m.err
	}
	_ = olderThan
	return nil, nil
}

func (m *mockStateStore) CountCurrentDigests(ctx context.Context) (total int, inUse int, err error) {
	if m.err != nil {
		return 0, 0, m.err
	}
	return 0, 0, nil
}

func (m *mockStateStore) GetFailedArtifacts(ctx context.Context) ([]*statestore.ScanRecord, error) {
	if m.err != nil {
		return nil, m.err
	}
	return nil, nil
}

func (m *mockStateStore) EnsureArtifactTagBinding(ctx context.Context, repository, digest, tag string) (bool, error) {
	if m.err != nil {
		return false, m.err
	}
	key := repository + "|" + digest + "|" + tag
	if m.bindings == nil {
		m.bindings = make(map[string]bool)
	}
	if m.bindings[key] {
		return false, nil
	}
	// Only create when this repository already scanned the digest (mirrors the store).
	scan, ok := m.scans[digest]
	if !ok || scan.Repository != repository {
		return false, nil
	}
	m.bindings[key] = true
	m.boundAliases = append(m.boundAliases, tag)
	return true, nil
}

// mockStateStore only implements the core StateStore interface
// since the watcher doesn't need query methods

func TestWatcher_Discover_NewImages(t *testing.T) {
	ctx := context.Background()

	// Setup mock registry with new images
	mockRegistry := &mockRegistryClient{
		repositories: []string{"myorg/app1", "myorg/app2"},
		tags: map[string][]string{
			"myorg/app1": {"v1.0", "v1.1"},
			"myorg/app2": {"latest"},
		},
		digests: map[string]string{
			"myorg/app1:v1.0":   "sha256:digest1",
			"myorg/app1:v1.1":   "sha256:digest2",
			"myorg/app2:latest": "sha256:digest3",
		},
	}

	// Setup mock state store with no previous scans
	mockStore := &mockStateStore{
		scans: make(map[string]*statestore.ScanRecord),
	}

	// Setup mock queue
	mockQueue := queue.NewInMemoryQueue(100)

	// Setup regsync config with VEX statements
	expiresAt := time.Now().Add(30 * 24 * time.Hour).Unix()
	regsyncCfg := &config.RegsyncConfig{
		Sync: []config.SyncEntry{
			{
				Target: "myorg/app1",
				VEX: []types.VEXStatement{
					{ID: "CVE-2024-1234", State: types.VEXStateNotAffected, Detail: "test VEX statement", ExpiresAt: &expiresAt},
				},
			},
			{
				Target: "myorg/app2",
			},
		},
	}

	// Create watcher
	logger := observability.NewLogger("error") // Use error level to reduce test output
	w := NewWatcher(mockRegistry, regsyncCfg, mockStore, mockQueue, Config{
		PollInterval:   5 * time.Second,
		RescanInterval: 24 * time.Hour,
	}, logger)

	// Run discovery
	err := w.Discover(ctx)
	if err != nil {
		t.Fatalf("Discover failed: %v", err)
	}

	// Verify tasks were enqueued
	queueDepth, _ := mockQueue.GetQueueDepth(ctx)
	if queueDepth != 3 {
		t.Errorf("Expected 3 tasks in queue, got %d", queueDepth)
	}

	// Dequeue and verify tasks
	task1, _ := mockQueue.Dequeue(ctx)
	if task1.Repository != "myorg/app1" {
		t.Errorf("Expected repository myorg/app1, got %s", task1.Repository)
	}
	if task1.IsRescan {
		t.Error("Expected IsRescan to be false for new image")
	}
	if !task1.IsFirstScan {
		t.Error("Expected IsFirstScan to be true for never-scanned image")
	}

	task2, _ := mockQueue.Dequeue(ctx)
	if task2.Repository != "myorg/app1" {
		t.Errorf("Expected repository myorg/app1, got %s", task2.Repository)
	}

	task3, _ := mockQueue.Dequeue(ctx)
	if task3.Repository != "myorg/app2" {
		t.Errorf("Expected repository myorg/app2, got %s", task3.Repository)
	}
}

func TestWatcher_Discover_RescanDue(t *testing.T) {
	ctx := context.Background()

	// Setup mock registry
	mockRegistry := &mockRegistryClient{
		repositories: []string{"myorg/app1"},
		tags: map[string][]string{
			"myorg/app1": {"v1.0"},
		},
		digests: map[string]string{
			"myorg/app1:v1.0": "sha256:digest1",
		},
	}

	// Setup mock state store with old scan
	oldScanTime := time.Now().Add(-25 * time.Hour).Unix() // 25 hours ago
	mockStore := &mockStateStore{
		scans: map[string]*statestore.ScanRecord{
			"sha256:digest1": {
				Digest:     "sha256:digest1",
				Repository: "myorg/app1",
				Tag:        "v1.0",
				CreatedAt:  oldScanTime,
			},
		},
	}

	// Setup mock queue
	mockQueue := queue.NewInMemoryQueue(100)

	// Setup regsync config with 24 hour rescan interval
	regsyncCfg := &config.RegsyncConfig{
		Defaults: config.Defaults{
			RescanInterval: "24h",
		},
		Sync: []config.SyncEntry{
			{Target: "myorg/app1"},
		},
	}

	// Create watcher
	logger := observability.NewLogger("error") // Use error level to reduce test output
	w := NewWatcher(mockRegistry, regsyncCfg, mockStore, mockQueue, Config{
		PollInterval:   5 * time.Second,
		RescanInterval: 24 * time.Hour,
	}, logger)

	// Run discovery
	err := w.Discover(ctx)
	if err != nil {
		t.Fatalf("Discover failed: %v", err)
	}

	// Verify rescan task was enqueued
	queueDepth, _ := mockQueue.GetQueueDepth(ctx)
	if queueDepth != 1 {
		t.Errorf("Expected 1 task in queue, got %d", queueDepth)
	}

	task, _ := mockQueue.Dequeue(ctx)
	if !task.IsRescan {
		t.Error("Expected IsRescan to be true for old image")
	}
	if task.IsFirstScan {
		t.Error("Expected IsFirstScan to be false for rescan")
	}
	if task.Digest != "sha256:digest1" {
		t.Errorf("Expected digest sha256:digest1, got %s", task.Digest)
	}
}

func TestWatcher_Discover_SkipRecentScan(t *testing.T) {
	ctx := context.Background()

	// Setup mock registry
	mockRegistry := &mockRegistryClient{
		repositories: []string{"myorg/app1"},
		tags: map[string][]string{
			"myorg/app1": {"v1.0"},
		},
		digests: map[string]string{
			"myorg/app1:v1.0": "sha256:digest1",
		},
	}

	// Setup mock state store with recent scan
	recentScanTime := time.Now().Add(-1 * time.Hour).Unix() // 1 hour ago
	mockStore := &mockStateStore{
		scans: map[string]*statestore.ScanRecord{
			"sha256:digest1": {
				Digest:     "sha256:digest1",
				Repository: "myorg/app1",
				Tag:        "v1.0",
				CreatedAt:  recentScanTime,
			},
		},
	}

	// Setup mock queue
	mockQueue := queue.NewInMemoryQueue(100)

	// Setup regsync config
	regsyncCfg := &config.RegsyncConfig{
		Sync: []config.SyncEntry{
			{Target: "myorg/app1"},
		},
	}

	// Create watcher with 24 hour rescan interval
	logger := observability.NewLogger("error") // Use error level to reduce test output
	w := NewWatcher(mockRegistry, regsyncCfg, mockStore, mockQueue, Config{
		PollInterval:   5 * time.Second,
		RescanInterval: 24 * time.Hour,
	}, logger)

	// Run discovery
	err := w.Discover(ctx)
	if err != nil {
		t.Fatalf("Discover failed: %v", err)
	}

	// Verify no tasks were enqueued
	queueDepth, _ := mockQueue.GetQueueDepth(ctx)
	if queueDepth != 0 {
		t.Errorf("Expected 0 tasks in queue, got %d", queueDepth)
	}
}

func TestWatcher_Discover_Deduplication(t *testing.T) {
	ctx := context.Background()

	// Setup mock registry with same digest for multiple tags
	mockRegistry := &mockRegistryClient{
		repositories: []string{"myorg/app1"},
		tags: map[string][]string{
			"myorg/app1": {"v1.0", "latest"},
		},
		digests: map[string]string{
			"myorg/app1:v1.0":   "sha256:samedigest",
			"myorg/app1:latest": "sha256:samedigest",
		},
	}

	// Setup mock state store
	mockStore := &mockStateStore{
		scans: make(map[string]*statestore.ScanRecord),
	}

	// Setup mock queue
	mockQueue := queue.NewInMemoryQueue(100)

	// Setup regsync config
	regsyncCfg := &config.RegsyncConfig{
		Sync: []config.SyncEntry{
			{Target: "myorg/app1"},
		},
	}

	// Create watcher
	logger := observability.NewLogger("error") // Use error level to reduce test output
	w := NewWatcher(mockRegistry, regsyncCfg, mockStore, mockQueue, Config{
		PollInterval:   5 * time.Second,
		RescanInterval: 24 * time.Hour,
	}, logger)

	// Run discovery
	err := w.Discover(ctx)
	if err != nil {
		t.Fatalf("Discover failed: %v", err)
	}

	// Verify only one task was enqueued (deduplication by digest)
	queueDepth, _ := mockQueue.GetQueueDepth(ctx)
	if queueDepth != 1 {
		t.Errorf("Expected 1 task in queue due to deduplication, got %d", queueDepth)
	}

	// Verify the metrics show one was dropped
	metrics := mockQueue.GetMetrics()
	if metrics.Dropped != 1 {
		t.Errorf("Expected 1 dropped task, got %d", metrics.Dropped)
	}
}

func TestWatcher_Discover_SameDigestInAnotherRepositoryIsScanned(t *testing.T) {
	ctx := context.Background()
	digest := "sha256:shared"
	dockerRepo := "hostingmaloonde/rabbitmqoperator_cluster-operator"
	ghcrRepo := "hostingmaloonde/rabbitmq_cluster-operator"

	mockRegistry := &mockRegistryClient{
		repositories: []string{dockerRepo, ghcrRepo},
		tags: map[string][]string{
			dockerRepo: {"2.19.2"},
			ghcrRepo:   {"2.19.2"},
		},
		digests: map[string]string{
			dockerRepo + ":2.19.2": digest,
			ghcrRepo + ":2.19.2":   digest,
		},
	}
	mockStore := &mockStateStore{
		scans: map[string]*statestore.ScanRecord{
			digest: {
				Digest:     digest,
				Repository: dockerRepo,
				Tag:        "2.19.2",
				CreatedAt:  time.Now().Add(-time.Hour).Unix(),
			},
		},
	}
	mockQueue := queue.NewInMemoryQueue(100)
	regsyncCfg := &config.RegsyncConfig{
		Defaults: config.Defaults{RescanInterval: "24h"},
		Sync: []config.SyncEntry{
			{Target: dockerRepo},
			{Target: ghcrRepo},
		},
	}
	logger := observability.NewLogger("error")
	w := NewWatcher(mockRegistry, regsyncCfg, mockStore, mockQueue, Config{
		PollInterval:   5 * time.Second,
		RescanInterval: 24 * time.Hour,
	}, logger)

	if err := w.Discover(ctx); err != nil {
		t.Fatalf("Discover failed: %v", err)
	}

	queueDepth, _ := mockQueue.GetQueueDepth(ctx)
	if queueDepth != 1 {
		t.Fatalf("expected 1 scan for the unattested repository, got %d", queueDepth)
	}
	task, _ := mockQueue.Dequeue(ctx)
	if task.Repository != ghcrRepo || task.Digest != digest {
		t.Fatalf("enqueued %s@%s, want %s@%s", task.Repository, task.Digest, ghcrRepo, digest)
	}
}

func TestWatcher_Discover_ErrorHandling(t *testing.T) {
	ctx := context.Background()

	// Setup mock registry that returns error
	mockRegistry := &mockRegistryClient{
		err: fmt.Errorf("registry connection failed"),
	}

	// Setup mock state store
	mockStore := &mockStateStore{
		scans: make(map[string]*statestore.ScanRecord),
	}

	// Setup mock queue
	mockQueue := queue.NewInMemoryQueue(100)

	// Setup regsync config
	regsyncCfg := &config.RegsyncConfig{
		Sync: []config.SyncEntry{
			{Target: "myorg/app1"},
		},
	}

	// Create watcher
	logger := observability.NewLogger("error") // Use error level to reduce test output
	w := NewWatcher(mockRegistry, regsyncCfg, mockStore, mockQueue, Config{
		PollInterval:   5 * time.Second,
		RescanInterval: 24 * time.Hour,
	}, logger)

	// Run discovery - should return error
	err := w.Discover(ctx)
	if err == nil {
		t.Error("Expected error from Discover, got nil")
	}

	// Verify no tasks were enqueued
	queueDepth, _ := mockQueue.GetQueueDepth(ctx)
	if queueDepth != 0 {
		t.Errorf("Expected 0 tasks in queue, got %d", queueDepth)
	}
}

// Test shouldScanImage with never scanned case
func TestShouldScanImage_NeverScanned(t *testing.T) {
	ctx := context.Background()

	// Setup mock state store with no scans
	mockStore := &mockStateStore{
		scans: make(map[string]*statestore.ScanRecord),
	}

	// Setup mock registry and queue (not used in this test)
	mockRegistry := &mockRegistryClient{}
	mockQueue := queue.NewInMemoryQueue(100)
	regsyncCfg := &config.RegsyncConfig{}

	// Create watcher
	logger := observability.NewLogger("error")
	w := &watcherImpl{
		registryClient: mockRegistry,
		currentConfig:  config.Static(regsyncCfg),
		stateStore:     mockStore,
		taskQueue:      mockQueue,
		logger:         logger,
	}

	// Test shouldScanImage
	shouldScan, reason, isRescan, err := w.shouldScanImage(
		ctx,
		"myorg/app1",
		"v1.0",
		"sha256:newdigest",
		24*time.Hour,
	)

	if err != nil {
		t.Fatalf("Unexpected error: %v", err)
	}
	if !shouldScan {
		t.Error("Expected shouldScan to be true for never scanned image")
	}
	if reason != "never scanned before" {
		t.Errorf("Expected reason 'never scanned before', got %q", reason)
	}
	if isRescan {
		t.Error("Expected isRescan to be false for never scanned image")
	}
}

// Test shouldScanImage with digest changed case
func TestShouldScanImage_DigestChanged(t *testing.T) {
	ctx := context.Background()

	// Setup mock state store with scan for new digest that has wrong digest in record
	// This simulates the case where we query by current digest but the stored record
	// has a different digest (which shouldn't happen in practice, but tests the logic)
	oldScanTime := time.Now().Add(-1 * time.Hour).Unix()
	mockStore := &mockStateStore{
		scans: map[string]*statestore.ScanRecord{
			"sha256:newdigest": {
				Digest:     "sha256:olddigest", // Different digest in record
				Repository: "myorg/app1",
				Tag:        "v1.0",
				CreatedAt:  oldScanTime,
			},
		},
	}

	// Setup mock registry and queue (not used in this test)
	mockRegistry := &mockRegistryClient{}
	mockQueue := queue.NewInMemoryQueue(100)
	regsyncCfg := &config.RegsyncConfig{}

	// Create watcher
	logger := observability.NewLogger("error")
	w := &watcherImpl{
		registryClient: mockRegistry,
		currentConfig:  config.Static(regsyncCfg),
		stateStore:     mockStore,
		taskQueue:      mockQueue,
		logger:         logger,
	}

	// Test shouldScanImage with different digest
	shouldScan, reason, isRescan, err := w.shouldScanImage(
		ctx,
		"myorg/app1",
		"v1.0",
		"sha256:newdigest",
		24*time.Hour,
	)

	if err != nil {
		t.Fatalf("Unexpected error: %v", err)
	}
	if !shouldScan {
		t.Error("Expected shouldScan to be true for changed digest")
	}
	if reason != "digest changed since last scan" {
		t.Errorf("Expected reason 'digest changed since last scan', got %q", reason)
	}
	if isRescan {
		t.Error("Expected isRescan to be false for digest change")
	}
}

// Test shouldScanImage with interval elapsed case
func TestShouldScanImage_IntervalElapsed(t *testing.T) {
	ctx := context.Background()

	// Setup mock state store with old scan (25 hours ago)
	oldScanTime := time.Now().Add(-25 * time.Hour).Unix()
	mockStore := &mockStateStore{
		scans: map[string]*statestore.ScanRecord{
			"sha256:samedigest": {
				Digest:     "sha256:samedigest",
				Repository: "myorg/app1",
				Tag:        "v1.0",
				CreatedAt:  oldScanTime,
			},
		},
	}

	// Setup mock registry and queue (not used in this test)
	mockRegistry := &mockRegistryClient{}
	mockQueue := queue.NewInMemoryQueue(100)
	regsyncCfg := &config.RegsyncConfig{}

	// Create watcher
	logger := observability.NewLogger("error")
	w := &watcherImpl{
		registryClient: mockRegistry,
		currentConfig:  config.Static(regsyncCfg),
		stateStore:     mockStore,
		taskQueue:      mockQueue,
		logger:         logger,
	}

	// Test shouldScanImage with elapsed interval (24 hours)
	shouldScan, reason, isRescan, err := w.shouldScanImage(
		ctx,
		"myorg/app1",
		"v1.0",
		"sha256:samedigest",
		24*time.Hour,
	)

	if err != nil {
		t.Fatalf("Unexpected error: %v", err)
	}
	if !shouldScan {
		t.Error("Expected shouldScan to be true for elapsed interval")
	}
	if reason == "" {
		t.Error("Expected reason to be set for elapsed interval")
	}
	if !isRescan {
		t.Error("Expected isRescan to be true for elapsed interval")
	}
}

// Test shouldScanImage with skip case (digest matches, interval not elapsed)
func TestShouldScanImage_Skip(t *testing.T) {
	ctx := context.Background()

	// Setup mock state store with recent scan (1 hour ago)
	recentScanTime := time.Now().Add(-1 * time.Hour).Unix()
	mockStore := &mockStateStore{
		scans: map[string]*statestore.ScanRecord{
			"sha256:samedigest": {
				Digest:     "sha256:samedigest",
				Repository: "myorg/app1",
				Tag:        "v1.0",
				CreatedAt:  recentScanTime,
			},
		},
	}

	// Setup mock registry and queue (not used in this test)
	mockRegistry := &mockRegistryClient{}
	mockQueue := queue.NewInMemoryQueue(100)
	regsyncCfg := &config.RegsyncConfig{}

	// Create watcher
	logger := observability.NewLogger("error")
	w := &watcherImpl{
		registryClient: mockRegistry,
		currentConfig:  config.Static(regsyncCfg),
		stateStore:     mockStore,
		taskQueue:      mockQueue,
		logger:         logger,
	}

	// Test shouldScanImage with matching digest and interval not elapsed
	shouldScan, reason, isRescan, err := w.shouldScanImage(
		ctx,
		"myorg/app1",
		"v1.0",
		"sha256:samedigest",
		24*time.Hour,
	)

	if err != nil {
		t.Fatalf("Unexpected error: %v", err)
	}
	if shouldScan {
		t.Error("Expected shouldScan to be false for recent scan with matching digest")
	}
	if reason == "" {
		t.Error("Expected reason to be set for skip decision")
	}
	if isRescan {
		t.Error("Expected isRescan to be false for skip decision")
	}
}

// Test shouldScanImage error handling
func TestShouldScanImage_ErrorHandling(t *testing.T) {
	ctx := context.Background()

	// Setup mock state store that returns error
	mockStore := &mockStateStore{
		err: fmt.Errorf("database connection failed"),
	}

	// Setup mock registry and queue (not used in this test)
	mockRegistry := &mockRegistryClient{}
	mockQueue := queue.NewInMemoryQueue(100)
	regsyncCfg := &config.RegsyncConfig{}

	// Create watcher
	logger := observability.NewLogger("error")
	w := &watcherImpl{
		registryClient: mockRegistry,
		currentConfig:  config.Static(regsyncCfg),
		stateStore:     mockStore,
		taskQueue:      mockQueue,
		logger:         logger,
	}

	// Test shouldScanImage with state store error
	shouldScan, reason, isRescan, err := w.shouldScanImage(
		ctx,
		"myorg/app1",
		"v1.0",
		"sha256:digest",
		24*time.Hour,
	)

	if err == nil {
		t.Error("Expected error from shouldScanImage")
	}
	if shouldScan {
		t.Error("Expected shouldScan to be false when error occurs")
	}
	if reason != "" {
		t.Error("Expected reason to be empty when error occurs")
	}
	if isRescan {
		t.Error("Expected isRescan to be false when error occurs")
	}
}

// Test processTag fail-safe behavior on shouldScanImage error
func TestProcessTag_FailSafeBehavior(t *testing.T) {
	ctx := context.Background()

	// Setup mock registry
	mockRegistry := &mockRegistryClient{
		digests: map[string]string{
			"myorg/app1:v1.0": "sha256:digest1",
		},
	}

	// Setup mock state store that returns error
	mockStore := &mockStateStore{
		err: fmt.Errorf("database connection failed"),
	}

	// Setup mock queue
	mockQueue := queue.NewInMemoryQueue(100)

	// Setup regsync config
	regsyncCfg := &config.RegsyncConfig{
		Sync: []config.SyncEntry{
			{Target: "myorg/app1"},
		},
	}

	// Create watcher
	logger := observability.NewLogger("error")
	w := &watcherImpl{
		registryClient: mockRegistry,
		currentConfig:  config.Static(regsyncCfg),
		stateStore:     mockStore,
		taskQueue:      mockQueue,
		scanEnqueuer:   scanenqueue.New(mockQueue, nil),
		logger:         logger,
	}

	// Process tag - should enqueue despite error (fail-safe)
	_, err := w.processTag(ctx, "myorg/app1", "v1.0")
	if err != nil {
		t.Fatalf("processTag failed: %v", err)
	}

	// Verify task was enqueued (fail-safe behavior)
	queueDepth, _ := mockQueue.GetQueueDepth(ctx)
	if queueDepth != 1 {
		t.Errorf("Expected 1 task in queue (fail-safe), got %d", queueDepth)
	}

	// Verify task details
	task, _ := mockQueue.Dequeue(ctx)
	if task.IsRescan {
		t.Error("Expected IsRescan to be false for fail-safe enqueue")
	}
}
func TestWatcher_Discover_SkipWhenManualRescanPending(t *testing.T) {
	ctx := context.Background()

	// Setup mock registry
	mockRegistry := &mockRegistryClient{
		repositories: []string{"myorg/app1"},
		tags: map[string][]string{
			"myorg/app1": {"v1.0"},
		},
		digests: map[string]string{
			"myorg/app1:v1.0": "sha256:digest1",
		},
	}

	// Setup mock state store with a recent scan
	mockStore := &mockStateStore{
		scans: map[string]*statestore.ScanRecord{
			"sha256:digest1": {
				Repository: "myorg/app1",
				Tag:        "v1.0",
				Digest:     "sha256:digest1",
				CreatedAt:  time.Now().Unix() - 3600, // 1 hour ago
			},
		},
	}

	// Setup real queue (not mock) to test pending task detection
	realQueue := queue.NewInMemoryQueue(100)
	defer realQueue.Close()

	// Setup regsync config
	regsyncCfg := &config.RegsyncConfig{
		Sync: []config.SyncEntry{
			{Target: "myorg/app1"},
		},
	}

	// Create watcher with long rescan interval
	logger := observability.NewLogger("error") // Use error level to reduce test output
	w := NewWatcher(mockRegistry, regsyncCfg, mockStore, realQueue, Config{
		PollInterval:   5 * time.Second,
		RescanInterval: 24 * time.Hour, // Long interval to ensure normal discovery would skip
	}, logger)

	// First discovery should skip due to recent scan
	err := w.Discover(ctx)
	if err != nil {
		t.Fatalf("Discover failed: %v", err)
	}

	queueDepth, _ := realQueue.GetQueueDepth(ctx)
	if queueDepth != 0 {
		t.Errorf("Expected 0 tasks after normal discovery, got %d", queueDepth)
	}

	// Enqueue a manual rescan task
	manualTask := &queue.ScanTask{
		ID:         "manual-rescan-1",
		Repository: "myorg/app1",
		Digest:     "sha256:digest1",
		Tag:        "v1.0",
		EnqueuedAt: time.Now(),
		Attempts:   0,
		IsRescan:   true,
	}

	err = realQueue.Enqueue(ctx, manualTask)
	if err != nil {
		t.Fatalf("Failed to enqueue manual task: %v", err)
	}

	// Second discovery should detect pending task and skip
	err = w.Discover(ctx)
	if err != nil {
		t.Fatalf("Discover failed: %v", err)
	}

	queueDepth, _ = realQueue.GetQueueDepth(ctx)
	if queueDepth != 1 {
		t.Errorf("Expected 1 task after discovery with pending manual rescan, got %d", queueDepth)
	}

	// Verify the task is still the manual one
	task, err := realQueue.Dequeue(ctx)
	if err != nil {
		t.Fatalf("Failed to dequeue task: %v", err)
	}

	if task.ID != "manual-rescan-1" {
		t.Errorf("Expected manual task ID 'manual-rescan-1', got %s", task.ID)
	}

	if !task.IsRescan {
		t.Error("Expected IsRescan to be true for manual task")
	}
}

// reconcilingMockStore extends mockStateStore with cleanup/reconciliation support.
type reconcilingMockStore struct {
	mockStateStore
	artifactTags map[string][]statestore.ArtifactTagBinding // repo -> bindings
	repoNames    []string
	cleanedTags  []string // "repo:tag:digest"
	cleanedRepos []string
}

func (m *reconcilingMockStore) ListArtifactTags(ctx context.Context, repository string) ([]statestore.ArtifactTagBinding, error) {
	if m.err != nil {
		return nil, m.err
	}
	return append([]statestore.ArtifactTagBinding(nil), m.artifactTags[repository]...), nil
}

func (m *reconcilingMockStore) ListStoredRepositoryNames(ctx context.Context) ([]string, error) {
	if m.err != nil {
		return nil, m.err
	}
	return append([]string(nil), m.repoNames...), nil
}

func (m *reconcilingMockStore) CleanupArtifactTag(ctx context.Context, repository, digest, tag string) error {
	if m.err != nil {
		return m.err
	}
	m.cleanedTags = append(m.cleanedTags, fmt.Sprintf("%s:%s:%s", repository, tag, digest))
	bindings := m.artifactTags[repository]
	filtered := bindings[:0]
	for _, b := range bindings {
		if b.Tag != tag || b.Digest != digest {
			filtered = append(filtered, b)
		}
	}
	m.artifactTags[repository] = filtered
	return nil
}

func (m *reconcilingMockStore) CleanupRepository(ctx context.Context, repository string) error {
	if m.err != nil {
		return m.err
	}
	m.cleanedRepos = append(m.cleanedRepos, repository)
	delete(m.artifactTags, repository)
	filtered := m.repoNames[:0]
	for _, name := range m.repoNames {
		if name != repository {
			filtered = append(filtered, name)
		}
	}
	m.repoNames = filtered
	return nil
}

func (m *reconcilingMockStore) CleanupArtifactScans(ctx context.Context, digest string) error {
	return nil
}

func (m *reconcilingMockStore) CleanupOrphanedRepositories(ctx context.Context) ([]string, error) {
	return nil, nil
}

func (m *reconcilingMockStore) CleanupExcessScans(ctx context.Context, digest string, maxScansToKeep int) error {
	return nil
}

func TestWatcher_Discover_ReconcilesStaleTags(t *testing.T) {
	ctx := context.Background()
	repo := "hostingmaloonde/n8nio_n8n"

	mockRegistry := &mockRegistryClient{
		repositories: []string{repo},
		tags: map[string][]string{
			repo: {"2.30.1", "2.33.0"},
		},
		digests: map[string]string{
			repo + ":2.30.1": "sha256:live1",
			repo + ":2.33.0": "sha256:live2",
		},
	}

	mockStore := &reconcilingMockStore{
		mockStateStore: mockStateStore{
			scans: map[string]*statestore.ScanRecord{
				"sha256:live1": {Digest: "sha256:live1", Repository: repo, Tag: "2.30.1", CreatedAt: time.Now().Unix()},
				"sha256:live2": {Digest: "sha256:live2", Repository: repo, Tag: "2.33.0", CreatedAt: time.Now().Unix()},
			},
		},
		artifactTags: map[string][]statestore.ArtifactTagBinding{
			repo: {
				{Tag: "2.22.3", Digest: "sha256:stale1"},
				{Tag: "2.30.0", Digest: "sha256:stale2"},
				{Tag: "2.30.1", Digest: "sha256:live1"},
				{Tag: "2.33.0", Digest: "sha256:live2"},
			},
		},
		repoNames: []string{repo},
	}

	mockQueue := queue.NewInMemoryQueue(100)
	regsyncCfg := &config.RegsyncConfig{
		Defaults: config.Defaults{RescanInterval: "24h"},
		Sync:     []config.SyncEntry{{Target: repo}},
	}
	logger := observability.NewLogger("error")
	w := NewWatcher(mockRegistry, regsyncCfg, mockStore, mockQueue, Config{
		PollInterval:   5 * time.Second,
		RescanInterval: 24 * time.Hour,
	}, logger)

	if err := w.Discover(ctx); err != nil {
		t.Fatalf("Discover failed: %v", err)
	}

	if len(mockStore.cleanedTags) != 2 {
		t.Fatalf("expected 2 stale tags cleaned, got %v", mockStore.cleanedTags)
	}
	want := map[string]bool{
		repo + ":2.22.3:sha256:stale1": true,
		repo + ":2.30.0:sha256:stale2": true,
	}
	for _, cleaned := range mockStore.cleanedTags {
		if !want[cleaned] {
			t.Errorf("unexpected cleaned tag %q", cleaned)
		}
	}
	remaining := mockStore.artifactTags[repo]
	if len(remaining) != 2 {
		t.Fatalf("expected 2 live tags remaining, got %+v", remaining)
	}
}

func TestWatcher_Discover_ReconcilesOrphanedRepositories(t *testing.T) {
	ctx := context.Background()
	liveRepo := "hostingmaloonde/n8nio_n8n"
	orphanRepo := "hostingmaloonde/getmeili_meilisearch"

	mockRegistry := &mockRegistryClient{
		repositories: []string{liveRepo},
		tags: map[string][]string{
			liveRepo: {"2.33.0"},
		},
		digests: map[string]string{
			liveRepo + ":2.33.0": "sha256:live",
		},
	}

	mockStore := &reconcilingMockStore{
		mockStateStore: mockStateStore{
			scans: map[string]*statestore.ScanRecord{
				"sha256:live": {Digest: "sha256:live", Repository: liveRepo, Tag: "2.33.0", CreatedAt: time.Now().Unix()},
			},
		},
		artifactTags: map[string][]statestore.ArtifactTagBinding{
			liveRepo:   {{Tag: "2.33.0", Digest: "sha256:live"}},
			orphanRepo: {{Tag: "v1.51.0", Digest: "sha256:orphan"}},
		},
		repoNames: []string{liveRepo, orphanRepo},
	}

	mockQueue := queue.NewInMemoryQueue(100)
	regsyncCfg := &config.RegsyncConfig{
		Defaults: config.Defaults{RescanInterval: "24h"},
		Sync:     []config.SyncEntry{{Target: liveRepo}},
	}
	logger := observability.NewLogger("error")
	w := NewWatcher(mockRegistry, regsyncCfg, mockStore, mockQueue, Config{
		PollInterval:   5 * time.Second,
		RescanInterval: 24 * time.Hour,
	}, logger)

	if err := w.Discover(ctx); err != nil {
		t.Fatalf("Discover failed: %v", err)
	}

	if len(mockStore.cleanedRepos) != 1 || mockStore.cleanedRepos[0] != orphanRepo {
		t.Fatalf("expected orphaned repo %q cleaned, got %v", orphanRepo, mockStore.cleanedRepos)
	}
	if _, exists := mockStore.artifactTags[orphanRepo]; exists {
		t.Fatal("expected orphaned repo artifacts removed")
	}
	if len(mockStore.repoNames) != 1 || mockStore.repoNames[0] != liveRepo {
		t.Fatalf("expected only live repo remaining, got %v", mockStore.repoNames)
	}
}

func TestWatcher_Discover_BindsAliasTagsForSharedDigest(t *testing.T) {
	ctx := context.Background()
	repo := "hostingmaloonde/kong"
	digest := "sha256:shared"

	mockRegistry := &mockRegistryClient{
		repositories: []string{repo},
		tags: map[string][]string{
			repo: {"3.0", "3.0.2"},
		},
		digests: map[string]string{
			repo + ":3.0":   digest,
			repo + ":3.0.2": digest,
		},
	}

	mockStore := &mockStateStore{
		scans: map[string]*statestore.ScanRecord{
			digest: {
				Digest:     digest,
				Repository: repo,
				Tag:        "3.0",
				CreatedAt:  time.Now().Unix(),
			},
		},
		bindings: map[string]bool{
			repo + "|" + digest + "|3.0": true,
		},
	}

	mockQueue := queue.NewInMemoryQueue(100)
	regsyncCfg := &config.RegsyncConfig{
		Defaults: config.Defaults{RescanInterval: "24h"},
		Sync:     []config.SyncEntry{{Target: repo}},
	}
	logger := observability.NewLogger("error")
	w := NewWatcher(mockRegistry, regsyncCfg, mockStore, mockQueue, Config{
		PollInterval:   5 * time.Second,
		RescanInterval: 24 * time.Hour,
	}, logger)

	if err := w.Discover(ctx); err != nil {
		t.Fatalf("Discover failed: %v", err)
	}

	if len(mockStore.boundAliases) != 1 || mockStore.boundAliases[0] != "3.0.2" {
		t.Fatalf("expected alias 3.0.2 bound, got %v", mockStore.boundAliases)
	}

	// Shared digest already scanned recently — no new scan tasks.
	queueDepth, _ := mockQueue.GetQueueDepth(ctx)
	if queueDepth != 0 {
		t.Fatalf("expected 0 scan tasks for already-scanned digest, got %d", queueDepth)
	}
}

type renewalStore struct {
	*mockStateStore
	renewals []statestore.DigestRenewal
}

func (s *renewalStore) ReconcileSupersededDigests(ctx context.Context, repository string, currentDigests []string, rescanInterval time.Duration) ([]statestore.DigestRenewal, error) {
	return s.renewals, nil
}

func TestWatcher_Discover_RenewsSupersededDigest(t *testing.T) {
	ctx := context.Background()
	repo := "hostingmaloonde/dhi_traefik"
	current := "sha256:1a64c035a0d036ffbcfa94d085a53290b0dccbfd9ad199f188f555e118f234aa"
	pinned := "sha256:f3f03c346b8ef599c1ef8a975066d96561270c9737884dab222414e8d0fee473"

	mockRegistry := &mockRegistryClient{
		repositories: []string{repo},
		tags:         map[string][]string{repo: {"3.7.13-debian13"}},
		digests:      map[string]string{repo + ":3.7.13-debian13": current},
	}
	store := &renewalStore{
		mockStateStore: &mockStateStore{scans: map[string]*statestore.ScanRecord{}},
		renewals: []statestore.DigestRenewal{{
			Repository: repo,
			Digest:     pinned,
			Tag:        "3.7.13-debian13",
		}},
	}
	mockQueue := queue.NewInMemoryQueue(100)
	logger := observability.NewLogger("error")
	w := NewWatcher(mockRegistry, &config.RegsyncConfig{
		Sync: []config.SyncEntry{{Target: repo}},
	}, store, mockQueue, Config{PollInterval: time.Second, RescanInterval: 24 * time.Hour}, logger)

	if err := w.Discover(ctx); err != nil {
		t.Fatalf("Discover failed: %v", err)
	}

	depth, err := mockQueue.GetQueueDepth(ctx)
	if err != nil {
		t.Fatalf("GetQueueDepth: %v", err)
	}
	if depth != 2 {
		t.Fatalf("queue depth = %d, want current tag scan and pinned digest renewal", depth)
	}
	var retained *queue.ScanTask
	for i := 0; i < depth; i++ {
		task, err := mockQueue.Dequeue(ctx)
		if err != nil {
			t.Fatalf("Dequeue: %v", err)
		}
		if task.Digest == pinned {
			retained = task
			continue
		}
		if task.Digest != current {
			t.Fatalf("unexpected task %+v", task)
		}
	}
	if retained == nil {
		t.Fatal("pinned digest was not enqueued for renewal")
	}
	if retained.Repository != repo || retained.Digest != pinned || retained.Tag != "3.7.13-debian13" || !retained.IsRescan {
		t.Fatalf("retained renewal = %+v", retained)
	}
}

func (m *mockStateStore) GetLastRepositoryScanSummary(ctx context.Context, repository, digest string) (*statestore.ScanRecord, error) {
	return m.GetLastRepositoryScan(ctx, repository, digest)
}

func (m *mockStateStore) GetLastScanSummary(ctx context.Context, digest string) (*statestore.ScanRecord, error) {
	return m.GetLastScan(ctx, digest)
}

func TestWatcher_Discover_SkipsRenewalWhoseClusterTagIsGone(t *testing.T) {
	ctx := context.Background()
	repo := "hostingmaloonde/minio_minio"
	current := "sha256:cc20cc81b4ba0000000000000000000000000000000000000000000000000000"
	gone := "sha256:34c8e2f52a5984492555427fee07254c80036bdb7079bb91679232abd7a4fa20"
	stored := "sha256:5fccb92755610000000000000000000000000000000000000000000000000000"

	mockRegistry := &mockRegistryClient{
		repositories: []string{repo},
		tags:         map[string][]string{repo: {"RELEASE.2025-04-03T14-56-28Z"}},
		digests:      map[string]string{repo + ":RELEASE.2025-04-03T14-56-28Z": current},
		// Retention deleted the old release, manifest included.
		manifests: map[string]bool{current: true, stored: true},
	}
	store := &renewalStore{
		mockStateStore: &mockStateStore{scans: map[string]*statestore.ScanRecord{}},
		renewals: []statestore.DigestRenewal{
			// Only the cluster knows this tag, and the registry no longer has it.
			{Repository: repo, Digest: gone, Tag: "RELEASE.2024-12-18T13-15-44Z"},
			// A stored binding still lets the scan record the digest.
			{Repository: repo, Digest: stored, Tag: "RELEASE.2025-01-18T00-31-37Z", StoredTag: true},
		},
	}
	mockQueue := queue.NewInMemoryQueue(100)
	logger := observability.NewLogger("error")
	w := NewWatcher(mockRegistry, &config.RegsyncConfig{
		Sync: []config.SyncEntry{{Target: repo}},
	}, store, mockQueue, Config{PollInterval: time.Second, RescanInterval: 24 * time.Hour}, logger)

	if err := w.Discover(ctx); err != nil {
		t.Fatalf("Discover failed: %v", err)
	}

	depth, err := mockQueue.GetQueueDepth(ctx)
	if err != nil {
		t.Fatalf("GetQueueDepth: %v", err)
	}
	seen := map[string]bool{}
	for i := 0; i < depth; i++ {
		task, err := mockQueue.Dequeue(ctx)
		if err != nil {
			t.Fatalf("Dequeue: %v", err)
		}
		seen[task.Digest] = true
	}
	if seen[gone] {
		t.Fatal("renewed a digest whose only tag is gone from the registry")
	}
	if !seen[stored] || !seen[current] {
		t.Fatalf("queued digests = %v, want current tag scan and stored-tag renewal", seen)
	}
}

// A Held digest of a new tag is scanned under a tag the registry does not
// have yet. Its stored scan stays, or the runway could never publish it.
func TestWatcher_Discover_KeepsHeldNewTagScan(t *testing.T) {
	ctx := context.Background()
	repo := "myorg/app"

	mockRegistry := &mockRegistryClient{
		repositories: []string{repo},
		tags:         map[string][]string{repo: {"1.0"}},
		digests:      map[string]string{repo + ":1.0": "sha256:live"},
	}
	mockStore := &reconcilingMockStore{
		mockStateStore: mockStateStore{scans: map[string]*statestore.ScanRecord{
			"sha256:live": {Digest: "sha256:live", Repository: repo, Tag: "1.0", CreatedAt: time.Now().Unix()},
		}},
		artifactTags: map[string][]statestore.ArtifactTagBinding{repo: {
			{Tag: "1.0", Digest: "sha256:live"},
			{Tag: "1.1", Digest: "sha256:held"},
			{Tag: "0.9", Digest: "sha256:stale"},
		}},
		repoNames: []string{repo},
	}
	w := NewWatcher(mockRegistry, &config.RegsyncConfig{Sync: []config.SyncEntry{{Target: repo}}},
		mockStore, queue.NewInMemoryQueue(100), Config{
			PollInterval:   5 * time.Second,
			RescanInterval: 24 * time.Hour,
			HeldDigests:    func(string) []string { return []string{"sha256:held"} },
		}, observability.NewLogger("error"))

	if err := w.Discover(ctx); err != nil {
		t.Fatalf("Discover failed: %v", err)
	}
	if len(mockStore.cleanedTags) != 1 || mockStore.cleanedTags[0] != repo+":0.9:sha256:stale" {
		t.Fatalf("cleaned = %v, want only the stale tag", mockStore.cleanedTags)
	}
}

// Helm charts from Docker Hardened Images pin images by digest. Such a digest
// can be in the mirror without ever being the head of the tag the chart names
// there, so suppline has no binding for it. While its manifest is stored, the
// cluster's report gets it scanned under the cluster's tag.
func TestWatcher_Discover_RenewsPinnedDigestWhoseTagIsNotInTheMirror(t *testing.T) {
	ctx := context.Background()
	repo := "hostingmaloonde/dhi_grafana"
	current := "sha256:a477125a2ea4f613f185670df5afd7f4bce50390a4d1ea4839c90f7e2f8fcd3b"
	pinned := "sha256:6a28a7ab4ad3940803a1e98721fead7691de5408cf0b87cba0dda95763fc5b41"

	mockRegistry := &mockRegistryClient{
		repositories: []string{repo},
		tags:         map[string][]string{repo: {"13.3.2"}},
		digests:      map[string]string{repo + ":13.3.2": current},
		manifests:    map[string]bool{current: true, pinned: true},
	}
	store := &renewalStore{
		mockStateStore: &mockStateStore{scans: map[string]*statestore.ScanRecord{}},
		renewals: []statestore.DigestRenewal{
			{Repository: repo, Digest: pinned, Tag: "13.3.2-debian13"},
		},
	}
	mockQueue := queue.NewInMemoryQueue(100)
	w := NewWatcher(mockRegistry, &config.RegsyncConfig{
		Sync: []config.SyncEntry{{Target: repo}},
	}, store, mockQueue, Config{PollInterval: time.Second, RescanInterval: 24 * time.Hour}, observability.NewLogger("error"))

	if err := w.Discover(ctx); err != nil {
		t.Fatalf("Discover failed: %v", err)
	}

	depth, err := mockQueue.GetQueueDepth(ctx)
	if err != nil {
		t.Fatalf("GetQueueDepth: %v", err)
	}
	var renewal *queue.ScanTask
	for i := 0; i < depth; i++ {
		task, err := mockQueue.Dequeue(ctx)
		if err != nil {
			t.Fatalf("Dequeue: %v", err)
		}
		if task.Digest == pinned {
			renewal = task
		}
	}
	if renewal == nil {
		t.Fatal("pinned digest was not enqueued")
	}
	if renewal.Repository != repo || renewal.Tag != "13.3.2-debian13" {
		t.Fatalf("renewal = %+v, want the cluster's tag", renewal)
	}
}

// inUseReconcilingStore adds cluster inventory to reconcilingMockStore.
type inUseReconcilingStore struct {
	*reconcilingMockStore
	running map[string]bool
}

func (s *inUseReconcilingStore) DigestInUse(_ context.Context, _, digest string) (bool, error) {
	return s.running[digest], nil
}

// A binding a cluster still runs survives tag reconciliation even when the
// registry has no such tag; the others go.
func TestWatcher_Discover_KeepsBindingOfRunningDigest(t *testing.T) {
	ctx := context.Background()
	repo := "hostingmaloonde/dhi_grafana"

	mockRegistry := &mockRegistryClient{
		repositories: []string{repo},
		tags:         map[string][]string{repo: {"13.3.2"}},
		digests:      map[string]string{repo + ":13.3.2": "sha256:live"},
	}
	inner := &reconcilingMockStore{
		mockStateStore: mockStateStore{scans: map[string]*statestore.ScanRecord{
			"sha256:live": {Digest: "sha256:live", Repository: repo, Tag: "13.3.2", CreatedAt: time.Now().Unix()},
		}},
		artifactTags: map[string][]statestore.ArtifactTagBinding{repo: {
			{Tag: "13.3.2", Digest: "sha256:live"},
			{Tag: "13.3.2-debian13", Digest: "sha256:pinned"},
			{Tag: "13.2.0", Digest: "sha256:stale"},
		}},
		repoNames: []string{repo},
	}
	store := &inUseReconcilingStore{reconcilingMockStore: inner, running: map[string]bool{"sha256:pinned": true}}
	w := NewWatcher(mockRegistry, &config.RegsyncConfig{Sync: []config.SyncEntry{{Target: repo}}},
		store, queue.NewInMemoryQueue(100), Config{PollInterval: time.Second, RescanInterval: 24 * time.Hour},
		observability.NewLogger("error"))

	if err := w.Discover(ctx); err != nil {
		t.Fatalf("Discover failed: %v", err)
	}
	want := []string{repo + ":13.2.0:sha256:stale"}
	if !slices.Equal(inner.cleanedTags, want) {
		t.Fatalf("cleaned = %v, want only %v", inner.cleanedTags, want)
	}
}
