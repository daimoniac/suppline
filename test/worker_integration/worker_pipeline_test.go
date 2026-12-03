package worker_integration

import (
	"context"
	"errors"
	"log/slog"
	"testing"
	"time"

	"github.com/daimoniac/suppline/internal/attestation"
	"github.com/daimoniac/suppline/internal/config"
	supplineErrors "github.com/daimoniac/suppline/internal/errors"
	"github.com/daimoniac/suppline/internal/policy"
	"github.com/daimoniac/suppline/internal/policy/catalog"
	"github.com/daimoniac/suppline/internal/queue"
	"github.com/daimoniac/suppline/internal/registry"
	"github.com/daimoniac/suppline/internal/scanenqueue"
	"github.com/daimoniac/suppline/internal/scanner"
	"github.com/daimoniac/suppline/internal/statestore"
	"github.com/daimoniac/suppline/internal/types"
	"github.com/daimoniac/suppline/internal/worker"
)

// Mock implementations for pipeline integration tests

type mockRegistry struct {
	manifestError error
	liveTags      []string
	tagDigests    map[string]string
	listTagsError error
}

func (m *mockRegistry) ListRepositories(ctx context.Context) ([]string, error) {
	return []string{"test/repo"}, nil
}

func (m *mockRegistry) ListTags(ctx context.Context, repo string) ([]string, error) {
	if m.listTagsError != nil {
		return nil, m.listTagsError
	}
	if m.liveTags != nil {
		return m.liveTags, nil
	}
	return []string{"latest"}, nil
}

func (m *mockRegistry) GetDigest(ctx context.Context, repo, tag string) (string, error) {
	if m.tagDigests != nil {
		if digest, ok := m.tagDigests[tag]; ok {
			return digest, nil
		}
		return "", supplineErrors.NewManifestNotFound(errors.New("MANIFEST_UNKNOWN"))
	}
	return "sha256:abc123", nil
}

func (m *mockRegistry) GetManifest(ctx context.Context, repository, digest string) (*registry.Manifest, error) {
	if m.manifestError != nil {
		return nil, m.manifestError
	}
	return &registry.Manifest{
		Digest:    digest,
		MediaType: "application/vnd.docker.distribution.manifest.v2+json",
	}, nil
}

func (m *mockRegistry) ImageLabels(ctx context.Context, repo, digest string) (map[string]string, error) {
	return nil, nil
}

func (m *mockRegistry) UnpackImage(context.Context, string, string, string) error {
	return errors.New("image unpack is not available")
}

func (m *mockRegistry) MoveTag(context.Context, string, string, string) error {
	return errors.New("tag moves are not available")
}

func (m *mockRegistry) VerifyTagExists(ctx context.Context, repo, tag string) error {
	_, err := m.GetDigest(ctx, repo, tag)
	return err
}

func (m *mockRegistry) GetManifestWithTagVerification(ctx context.Context, repo, tag, digest string) (*registry.Manifest, error) {
	if err := m.VerifyTagExists(ctx, repo, tag); err != nil {
		return nil, err
	}
	return m.GetManifest(ctx, repo, digest)
}

type mockScanner struct {
	sbomError error
	vulnError error
}

func (m *mockScanner) GenerateSBOM(ctx context.Context, imageRef string) (*scanner.SBOM, error) {
	if m.sbomError != nil {
		return nil, m.sbomError
	}
	return &scanner.SBOM{
		Format:  "cyclonedx",
		Version: "1.5",
		Data:    []byte(`{"bomFormat": "CycloneDX"}`),
		Created: time.Now(),
	}, nil
}

func (m *mockScanner) ScanVulnerabilities(ctx context.Context, imageRef string, vex scanner.VEXSources) (*scanner.ScanResult, error) {
	if m.vulnError != nil {
		return nil, m.vulnError
	}
	return &scanner.ScanResult{
		Vulnerabilities: []types.Vulnerability{},
	}, nil
}

func (m *mockScanner) HealthCheck(ctx context.Context) error {
	return nil
}

type mockPolicyEngine struct{}

func (m *mockPolicyEngine) Evaluate(ctx context.Context, imageRef string, scanResult *scanner.ScanResult, vexStatements []types.VEXStatement) (*policy.PolicyDecision, error) {
	return &policy.PolicyDecision{
		Passed: true,
		Reason: "no vulnerabilities found",
	}, nil
}

type mockAttestor struct{}

func (m *mockAttestor) AttestSBOM(ctx context.Context, imageRef string, sbom *scanner.SBOM) error {
	return nil
}

func (m *mockAttestor) AttestVulnerabilities(ctx context.Context, imageRef string, scanResult *scanner.ScanResult) error {
	return nil
}

func (m *mockAttestor) AttestSCAI(ctx context.Context, imageRef string, scai *attestation.SCAIAttestation) error {
	return nil
}

func (m *mockAttestor) AttestVEX(ctx context.Context, imageRef string, vexStatements []types.AppliedVEXStatement) error {
	return nil
}

type mockStateStore struct {
	recordScanError  error
	getLastScanError error
	lastScanID       int64
	cleanupCalled    map[string]bool
	cleanupErrors    map[string]error
	tagsForDigest    map[string][]statestore.TagRef
	recorded         []statestore.ScanRecord
}

func newMockStateStore() *mockStateStore {
	return &mockStateStore{
		cleanupCalled: make(map[string]bool),
		cleanupErrors: make(map[string]error),
		lastScanID:    1,
		tagsForDigest: make(map[string][]statestore.TagRef),
	}
}

func (m *mockStateStore) RecordScan(ctx context.Context, record *statestore.ScanRecord) error {
	if m.recordScanError == nil {
		m.recorded = append(m.recorded, *record)
	}
	return m.recordScanError
}

func (m *mockStateStore) GetLastRepositoryScan(ctx context.Context, repository, digest string) (*statestore.ScanRecord, error) {
	return m.GetLastScan(ctx, digest)
}

func (m *mockStateStore) GetLastScan(ctx context.Context, digest string) (*statestore.ScanRecord, error) {
	if m.getLastScanError != nil {
		return nil, m.getLastScanError
	}
	return &statestore.ScanRecord{
		ID:     m.lastScanID,
		Digest: digest,
	}, nil
}

func (m *mockStateStore) ListDueForRescan(ctx context.Context, interval time.Duration) ([]string, error) {
	return nil, nil
}

func (m *mockStateStore) CountDueForRescan(ctx context.Context, olderThan time.Duration) (int, error) {
	_ = olderThan
	return 0, nil
}

func (m *mockStateStore) ListDueForRescanArtifacts(ctx context.Context, olderThan time.Duration) ([]*statestore.ScanRecord, error) {
	_ = olderThan
	return nil, nil
}

func (m *mockStateStore) CountCurrentDigests(ctx context.Context) (total int, inUse int, err error) {
	return 0, 0, nil
}

func (m *mockStateStore) GetFailedArtifacts(ctx context.Context) ([]*statestore.ScanRecord, error) {
	return nil, nil
}

func (m *mockStateStore) EnsureArtifactTagBinding(ctx context.Context, repository, digest, tag string) (bool, error) {
	return false, nil
}

func (m *mockStateStore) GetTagsForDigest(ctx context.Context, digest string) ([]statestore.TagRef, error) {
	return m.tagsForDigest[digest], nil
}

func (m *mockStateStore) CleanupArtifactScans(ctx context.Context, digest string) error {
	m.cleanupCalled["artifact_"+digest] = true
	if err, exists := m.cleanupErrors["artifact_"+digest]; exists {
		return err
	}
	return nil
}

func (m *mockStateStore) CleanupArtifactTag(ctx context.Context, repository, digest, tag string) error {
	key := "artifact_tag_" + repository + "_" + digest + "_" + tag
	m.cleanupCalled[key] = true
	if err, exists := m.cleanupErrors[key]; exists {
		return err
	}
	if refs, ok := m.tagsForDigest[digest]; ok {
		filtered := refs[:0]
		for _, ref := range refs {
			if ref.Repository != repository || ref.Tag != tag {
				filtered = append(filtered, ref)
			}
		}
		m.tagsForDigest[digest] = filtered
	}
	return nil
}

func (m *mockStateStore) CleanupRepository(ctx context.Context, repository string) error {
	m.cleanupCalled["repository_"+repository] = true
	if err, exists := m.cleanupErrors["repository_"+repository]; exists {
		return err
	}
	return nil
}

func (m *mockStateStore) ListArtifactTags(ctx context.Context, repository string) ([]statestore.ArtifactTagBinding, error) {
	return nil, nil
}

func (m *mockStateStore) ListStoredRepositoryNames(ctx context.Context) ([]string, error) {
	return nil, nil
}

func (m *mockStateStore) CleanupOrphanedRepositories(ctx context.Context) ([]string, error) {
	m.cleanupCalled["repositories"] = true
	if err, exists := m.cleanupErrors["repositories"]; exists {
		return nil, err
	}
	return []string{}, nil
}

func (m *mockStateStore) CleanupExcessScans(ctx context.Context, digest string, maxScansToKeep int) error {
	m.cleanupCalled["excess_"+digest] = true
	if err, exists := m.cleanupErrors["excess_"+digest]; exists {
		return err
	}
	return nil
}

// Pipeline integration tests

func TestPipeline_ManifestNotFoundCleanup(t *testing.T) {
	// Setup mocks
	mockQ := queue.NewInMemoryQueue(10)
	defer mockQ.Close()

	mockReg := &mockRegistry{
		manifestError: supplineErrors.NewManifestNotFound(errors.New("MANIFEST_UNKNOWN")),
	}
	mockScan := &mockScanner{}
	mockPol := &mockPolicyEngine{}
	mockAtt := &mockAttestor{}
	mockStore := newMockStateStore()

	logger := slog.Default()
	config := worker.DefaultConfig()

	w := worker.NewImageWorker(mockQ, mockScan, mockPol, mockAtt, mockReg, mockStore, config, logger, nil)

	task := &queue.ScanTask{
		ID:         "test-1",
		Repository: "test/repo",
		Digest:     "sha256:abc123",
		Tag:        "latest",
		EnqueuedAt: time.Now(),
	}

	// Execute pipeline
	err := w.ProcessTask(context.Background(), task)

	// Should return the manifest error
	if err == nil {
		t.Fatal("expected error for manifest not found")
	}

	if !supplineErrors.IsManifestNotFound(err) {
		t.Errorf("expected manifest not found error, got: %v", err)
	}

	// Verify cleanup was called
	if !mockStore.cleanupCalled["artifact_"+task.Digest] {
		t.Error("expected artifact cleanup to be called")
	}

	if !mockStore.cleanupCalled["repositories"] {
		t.Error("expected repository cleanup to be called")
	}
}

func TestPipeline_SuccessfulScanCleanup(t *testing.T) {
	// Setup mocks
	mockQ := queue.NewInMemoryQueue(10)
	defer mockQ.Close()

	mockReg := &mockRegistry{}
	mockScan := &mockScanner{}
	mockPol := &mockPolicyEngine{}
	mockAtt := &mockAttestor{}
	mockStore := newMockStateStore()

	logger := slog.Default()
	config := worker.DefaultConfig()

	w := worker.NewImageWorker(mockQ, mockScan, mockPol, mockAtt, mockReg, mockStore, config, logger, nil)

	task := &queue.ScanTask{
		ID:         "test-1",
		Repository: "test/repo",
		Digest:     "sha256:abc123",
		Tag:        "latest",
		EnqueuedAt: time.Now(),
	}

	// Execute pipeline
	err := w.ProcessTask(context.Background(), task)

	// Should succeed
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}

	// Verify cleanup was called
	if !mockStore.cleanupCalled["excess_"+task.Digest] {
		t.Error("expected excess scan cleanup to be called")
	}

	if !mockStore.cleanupCalled["repositories"] {
		t.Error("expected repository cleanup to be called")
	}
}

func TestPipeline_CleanupErrorHandling(t *testing.T) {
	// Setup mocks with cleanup errors
	mockQ := queue.NewInMemoryQueue(10)
	defer mockQ.Close()

	mockReg := &mockRegistry{
		manifestError: supplineErrors.NewManifestNotFound(errors.New("MANIFEST_UNKNOWN")),
	}
	mockScan := &mockScanner{}
	mockPol := &mockPolicyEngine{}
	mockAtt := &mockAttestor{}
	mockStore := newMockStateStore()

	// Set cleanup to fail
	mockStore.cleanupErrors["artifact_sha256:abc123"] = errors.New("cleanup failed")

	logger := slog.Default()
	config := worker.DefaultConfig()

	w := worker.NewImageWorker(mockQ, mockScan, mockPol, mockAtt, mockReg, mockStore, config, logger, nil)

	task := &queue.ScanTask{
		ID:         "test-1",
		Repository: "test/repo",
		Digest:     "sha256:abc123",
		Tag:        "latest",
		EnqueuedAt: time.Now(),
	}

	// Execute pipeline
	err := w.ProcessTask(context.Background(), task)

	// Should still return the original manifest error, not the cleanup error
	if err == nil {
		t.Fatal("expected error for manifest not found")
	}

	if !supplineErrors.IsManifestNotFound(err) {
		t.Errorf("expected manifest not found error, got: %v", err)
	}

	// Verify cleanup was attempted
	if !mockStore.cleanupCalled["artifact_"+task.Digest] {
		t.Error("expected artifact cleanup to be attempted")
	}
}

func TestPipeline_SuccessfulScanCleanupError(t *testing.T) {
	// Setup mocks
	mockQ := queue.NewInMemoryQueue(10)
	defer mockQ.Close()

	mockReg := &mockRegistry{}
	mockScan := &mockScanner{}
	mockPol := &mockPolicyEngine{}
	mockAtt := &mockAttestor{}
	mockStore := newMockStateStore()

	// Set excess scan cleanup to fail
	mockStore.cleanupErrors["excess_sha256:abc123"] = errors.New("cleanup failed")

	logger := slog.Default()
	config := worker.DefaultConfig()

	w := worker.NewImageWorker(mockQ, mockScan, mockPol, mockAtt, mockReg, mockStore, config, logger, nil)

	task := &queue.ScanTask{
		ID:         "test-1",
		Repository: "test/repo",
		Digest:     "sha256:abc123",
		Tag:        "latest",
		EnqueuedAt: time.Now(),
	}

	// Execute pipeline
	err := w.ProcessTask(context.Background(), task)

	// Should still succeed despite cleanup error
	if err != nil {
		t.Fatalf("expected no error despite cleanup failure, got: %v", err)
	}

	// Verify cleanup was attempted
	if !mockStore.cleanupCalled["excess_"+task.Digest] {
		t.Error("expected excess scan cleanup to be attempted")
	}
}

// Tests for worker error handling with cleanup errors

func TestProcessTask_TransientCleanupErrorRetry(t *testing.T) {
	// Setup mocks
	mockQ := queue.NewInMemoryQueue(10)
	defer mockQ.Close()

	mockReg := &mockRegistry{
		manifestError: supplineErrors.NewManifestNotFound(errors.New("MANIFEST_UNKNOWN")),
	}
	mockScan := &mockScanner{}
	mockPol := &mockPolicyEngine{}
	mockAtt := &mockAttestor{}
	mockStore := newMockStateStore()

	// Set cleanup to fail with transient error
	mockStore.cleanupErrors["artifact_sha256:abc123"] = supplineErrors.NewTransientf("database connection failed")

	logger := slog.Default()
	config := worker.Config{
		RetryAttempts: 2,
		RetryBackoff:  10 * time.Millisecond, // Short backoff for testing
		Concurrency:   1,
	}

	w := worker.NewImageWorker(mockQ, mockScan, mockPol, mockAtt, mockReg, mockStore, config, logger, nil)

	task := &queue.ScanTask{
		ID:         "test-1",
		Repository: "test/repo",
		Digest:     "sha256:abc123",
		Tag:        "latest",
		EnqueuedAt: time.Now(),
	}

	// Execute pipeline - should retry due to transient cleanup error
	err := w.ProcessTask(context.Background(), task)

	// Should return transient error after retries exhausted
	if err == nil {
		t.Fatal("expected error after retries exhausted")
	}

	if !supplineErrors.IsTransient(err) {
		t.Errorf("expected transient error after retries, got: %v", err)
	}

	// Verify cleanup was attempted multiple times due to retries
	if !mockStore.cleanupCalled["artifact_"+task.Digest] {
		t.Error("expected artifact cleanup to be attempted")
	}
}

func TestProcessTask_PermanentCleanupErrorNoRetry(t *testing.T) {
	// Setup mocks
	mockQ := queue.NewInMemoryQueue(10)
	defer mockQ.Close()

	mockReg := &mockRegistry{
		manifestError: supplineErrors.NewManifestNotFound(errors.New("MANIFEST_UNKNOWN")),
	}
	mockScan := &mockScanner{}
	mockPol := &mockPolicyEngine{}
	mockAtt := &mockAttestor{}
	mockStore := newMockStateStore()

	// Set cleanup to fail with permanent error
	mockStore.cleanupErrors["artifact_sha256:abc123"] = supplineErrors.NewPermanentf("invalid digest format")

	logger := slog.Default()
	config := worker.Config{
		RetryAttempts: 3,
		RetryBackoff:  10 * time.Millisecond,
		Concurrency:   1,
	}

	w := worker.NewImageWorker(mockQ, mockScan, mockPol, mockAtt, mockReg, mockStore, config, logger, nil)

	task := &queue.ScanTask{
		ID:         "test-1",
		Repository: "test/repo",
		Digest:     "sha256:abc123",
		Tag:        "latest",
		EnqueuedAt: time.Now(),
	}

	// Execute pipeline - should not retry due to permanent cleanup error
	err := w.ProcessTask(context.Background(), task)

	// Should return the original manifest error (permanent cleanup errors are logged but don't override original error)
	if err == nil {
		t.Fatal("expected error for manifest not found")
	}

	if !supplineErrors.IsManifestNotFound(err) {
		t.Errorf("expected manifest not found error (original error should be preserved), got: %v", err)
	}

	// Verify cleanup was attempted only once (no retries)
	if !mockStore.cleanupCalled["artifact_"+task.Digest] {
		t.Error("expected artifact cleanup to be attempted")
	}
}

func TestProcessTask_SuccessfulScanTransientCleanupError(t *testing.T) {
	// Setup mocks for successful scan with transient cleanup error
	mockQ := queue.NewInMemoryQueue(10)
	defer mockQ.Close()

	mockReg := &mockRegistry{}
	mockScan := &mockScanner{}
	mockPol := &mockPolicyEngine{}
	mockAtt := &mockAttestor{}
	mockStore := newMockStateStore()

	// Set excess scan cleanup to fail with transient error
	mockStore.cleanupErrors["excess_sha256:abc123"] = supplineErrors.NewTransientf("database timeout")

	logger := slog.Default()
	config := worker.Config{
		RetryAttempts: 2,
		RetryBackoff:  10 * time.Millisecond,
		Concurrency:   1,
	}

	w := worker.NewImageWorker(mockQ, mockScan, mockPol, mockAtt, mockReg, mockStore, config, logger, nil)

	task := &queue.ScanTask{
		ID:         "test-1",
		Repository: "test/repo",
		Digest:     "sha256:abc123",
		Tag:        "latest",
		EnqueuedAt: time.Now(),
	}

	// Execute pipeline - should retry due to transient cleanup error
	err := w.ProcessTask(context.Background(), task)

	// Should return transient error after retries exhausted
	if err == nil {
		t.Fatal("expected error after retries exhausted")
	}

	if !supplineErrors.IsTransient(err) {
		t.Errorf("expected transient error after retries, got: %v", err)
	}

	// Verify cleanup was attempted
	if !mockStore.cleanupCalled["excess_"+task.Digest] {
		t.Error("expected excess scan cleanup to be attempted")
	}
}

func TestProcessTask_SuccessfulScanPermanentCleanupError(t *testing.T) {
	// Setup mocks for successful scan with permanent cleanup error
	mockQ := queue.NewInMemoryQueue(10)
	defer mockQ.Close()

	mockReg := &mockRegistry{}
	mockScan := &mockScanner{}
	mockPol := &mockPolicyEngine{}
	mockAtt := &mockAttestor{}
	mockStore := newMockStateStore()

	// Set excess scan cleanup to fail with permanent error
	mockStore.cleanupErrors["excess_sha256:abc123"] = supplineErrors.NewPermanentf("invalid scan ID")

	logger := slog.Default()
	config := worker.Config{
		RetryAttempts: 3,
		RetryBackoff:  10 * time.Millisecond,
		Concurrency:   1,
	}

	w := worker.NewImageWorker(mockQ, mockScan, mockPol, mockAtt, mockReg, mockStore, config, logger, nil)

	task := &queue.ScanTask{
		ID:         "test-1",
		Repository: "test/repo",
		Digest:     "sha256:abc123",
		Tag:        "latest",
		EnqueuedAt: time.Now(),
	}

	// Execute pipeline - should complete successfully despite permanent cleanup error
	err := w.ProcessTask(context.Background(), task)

	// Should succeed - permanent cleanup errors should be logged but not fail the task
	if err != nil {
		t.Fatalf("expected success despite permanent cleanup error, got: %v", err)
	}

	// Verify cleanup was attempted
	if !mockStore.cleanupCalled["excess_"+task.Digest] {
		t.Error("expected excess scan cleanup to be attempted")
	}
}

func TestProcessTask_ErrorClassificationIntegration(t *testing.T) {
	tests := []struct {
		name           string
		cleanupError   error
		expectedRetry  bool
		expectedResult string
	}{
		{
			name:           "transient cleanup error should retry",
			cleanupError:   supplineErrors.NewTransientf("connection timeout"),
			expectedRetry:  true,
			expectedResult: "transient",
		},
		{
			name:           "permanent cleanup error should not retry",
			cleanupError:   supplineErrors.NewPermanentf("invalid input"),
			expectedRetry:  false,
			expectedResult: "permanent",
		},
		{
			name:           "unclassified cleanup error should not retry",
			cleanupError:   errors.New("unknown error"),
			expectedRetry:  false,
			expectedResult: "unclassified",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Setup mocks
			mockQ := queue.NewInMemoryQueue(10)
			defer mockQ.Close()

			mockReg := &mockRegistry{
				manifestError: supplineErrors.NewManifestNotFound(errors.New("MANIFEST_UNKNOWN")),
			}
			mockScan := &mockScanner{}
			mockPol := &mockPolicyEngine{}
			mockAtt := &mockAttestor{}
			mockStore := newMockStateStore()

			// Set cleanup to fail with test error
			mockStore.cleanupErrors["artifact_sha256:abc123"] = tt.cleanupError

			logger := slog.Default()
			config := worker.Config{
				RetryAttempts: 2,
				RetryBackoff:  10 * time.Millisecond,
				Concurrency:   1,
			}

			w := worker.NewImageWorker(mockQ, mockScan, mockPol, mockAtt, mockReg, mockStore, config, logger, nil)

			task := &queue.ScanTask{
				ID:         "test-1",
				Repository: "test/repo",
				Digest:     "sha256:abc123",
				Tag:        "latest",
				EnqueuedAt: time.Now(),
			}

			// Execute pipeline
			err := w.ProcessTask(context.Background(), task)

			// Verify error classification behavior
			if tt.expectedResult == "transient" {
				if err == nil {
					t.Fatal("expected transient error after retries")
				}
				if !supplineErrors.IsTransient(err) {
					t.Errorf("expected transient error, got: %v", err)
				}
			} else {
				// For permanent and unclassified cleanup errors, the original manifest error should be returned
				// (cleanup errors are logged but don't override the original error)
				if err == nil {
					t.Fatal("expected error for manifest not found")
				}
				if !supplineErrors.IsManifestNotFound(err) {
					t.Errorf("expected manifest not found error (original error preserved), got: %v", err)
				}
			}

			// Verify cleanup was attempted
			if !mockStore.cleanupCalled["artifact_"+task.Digest] {
				t.Error("expected artifact cleanup to be attempted")
			}
		})
	}
}

func TestPipeline_ReconcilesStaleTagsOnDigestScan(t *testing.T) {
	mockQ := queue.NewInMemoryQueue(10)
	defer mockQ.Close()

	digest := "sha256:1234"
	repo := "library/nginx"

	mockReg := &mockRegistry{
		liveTags: []string{"8.8.0"},
		tagDigests: map[string]string{
			"8.8.0": digest,
		},
	}
	mockScan := &mockScanner{}
	mockPol := &mockPolicyEngine{}
	mockAtt := &mockAttestor{}
	mockStore := newMockStateStore()
	mockStore.tagsForDigest[digest] = []statestore.TagRef{
		{Repository: repo, Tag: "8.8"},
		{Repository: repo, Tag: "8.8.0"},
	}

	w := worker.NewImageWorker(mockQ, mockScan, mockPol, mockAtt, mockReg, mockStore, worker.DefaultConfig(), slog.Default(), nil)

	task := &queue.ScanTask{
		ID:         "test-reconcile",
		Repository: repo,
		Digest:     digest,
		Tag:        "8.8.0",
		EnqueuedAt: time.Now(),
		IsRescan:   true,
	}

	if err := w.ProcessTask(context.Background(), task); err != nil {
		t.Fatalf("expected successful scan, got: %v", err)
	}

	staleKey := "artifact_tag_" + repo + "_" + digest + "_8.8"
	if !mockStore.cleanupCalled[staleKey] {
		t.Fatalf("expected stale tag 8.8 to be cleaned up, calls=%v", mockStore.cleanupCalled)
	}

	keepKey := "artifact_tag_" + repo + "_" + digest + "_8.8.0"
	if mockStore.cleanupCalled[keepKey] {
		t.Fatal("did not expect valid tag 8.8.0 to be cleaned up")
	}

	if task.Tag != "8.8.0" {
		t.Fatalf("expected task tag to remain 8.8.0, got %q", task.Tag)
	}

	if mockStore.cleanupCalled["artifact_"+digest] {
		t.Fatal("did not expect full digest cleanup when only one alias was deleted")
	}
}

func TestPipeline_RetargetsTaskWhenOwnTagDeleted(t *testing.T) {
	mockQ := queue.NewInMemoryQueue(10)
	defer mockQ.Close()

	digest := "sha256:1234"
	repo := "library/nginx"

	mockReg := &mockRegistry{
		liveTags: []string{"8.8.0"},
		tagDigests: map[string]string{
			"8.8.0": digest,
		},
	}
	mockStore := newMockStateStore()
	mockStore.tagsForDigest[digest] = []statestore.TagRef{
		{Repository: repo, Tag: "8.8"},
		{Repository: repo, Tag: "8.8.0"},
	}

	w := worker.NewImageWorker(mockQ, &mockScanner{}, &mockPolicyEngine{}, &mockAttestor{}, mockReg, mockStore, worker.DefaultConfig(), slog.Default(), nil)

	task := &queue.ScanTask{
		ID:         "test-retarget",
		Repository: repo,
		Digest:     digest,
		Tag:        "8.8", // deleted on registry, but digest still present via 8.8.0
		EnqueuedAt: time.Now(),
		IsRescan:   true,
	}

	if err := w.ProcessTask(context.Background(), task); err != nil {
		t.Fatalf("expected successful scan after retarget, got: %v", err)
	}

	staleKey := "artifact_tag_" + repo + "_" + digest + "_8.8"
	if !mockStore.cleanupCalled[staleKey] {
		t.Fatal("expected deleted task tag 8.8 to be cleaned up")
	}
	if task.Tag != "8.8.0" {
		t.Fatalf("expected task retarget to 8.8.0, got %q", task.Tag)
	}
	if mockStore.cleanupCalled["artifact_"+digest] {
		t.Fatal("did not expect full digest cleanup")
	}
}

// A live tag that names another digest is the runway holding this digest, or
// a cluster still running it after the tag moved. The scan is recorded behind
// the tag's current binding instead of being cleaned up.
func TestPipeline_RecordsDigestBehindLiveTagThatNamesAnother(t *testing.T) {
	mockQ := queue.NewInMemoryQueue(10)
	defer mockQ.Close()

	digest := "sha256:held"
	repo := "hostingmaloonde/postgres"
	mockReg := &mockRegistry{
		liveTags:   []string{"15-alpine"},
		tagDigests: map[string]string{"15-alpine": "sha256:current"},
	}
	mockStore := newMockStateStore()
	mockStore.tagsForDigest[digest] = []statestore.TagRef{{Repository: repo, Tag: "15-alpine"}}
	observer := &scanObserver{}

	w := worker.NewImageWorker(mockQ, &mockScanner{}, &mockPolicyEngine{}, &mockAttestor{}, mockReg, mockStore, worker.DefaultConfig(), slog.Default(), nil)
	w.SetScanObserver(observer)

	for _, stored := range []bool{true, false} {
		mockStore.recorded = nil
		task := &queue.ScanTask{ID: "test-held", Repository: repo, Digest: digest, Tag: "15-alpine", EnqueuedAt: time.Now()}
		if !stored {
			mockStore.tagsForDigest[digest] = nil
		}
		if err := w.ProcessTask(context.Background(), task); err != nil {
			t.Fatalf("stored=%t: expected scan of held digest to succeed, got: %v", stored, err)
		}
		if mockStore.cleanupCalled["artifact_tag_"+repo+"_"+digest+"_15-alpine"] || mockStore.cleanupCalled["artifact_"+digest] {
			t.Fatalf("stored=%t: held digest was cleaned up: %v", stored, mockStore.cleanupCalled)
		}
		if len(mockStore.recorded) != 1 || !mockStore.recorded[0].RetainSuperseded {
			t.Fatalf("stored=%t: recorded = %+v, want one scan behind the current binding", stored, mockStore.recorded)
		}
	}
	if len(observer.scanned) != 2 || observer.scanned[0] != repo+"@"+digest {
		t.Fatalf("observer saw %v", observer.scanned)
	}
}

func TestPipeline_ScanOfTaggedDigestTakesBinding(t *testing.T) {
	mockQ := queue.NewInMemoryQueue(10)
	defer mockQ.Close()

	digest := "sha256:current"
	mockReg := &mockRegistry{
		liveTags:   []string{"15-alpine"},
		tagDigests: map[string]string{"15-alpine": digest},
	}
	mockStore := newMockStateStore()
	w := worker.NewImageWorker(mockQ, &mockScanner{}, &mockPolicyEngine{}, &mockAttestor{}, mockReg, mockStore, worker.DefaultConfig(), slog.Default(), nil)

	task := &queue.ScanTask{ID: "test-current", Repository: "hostingmaloonde/postgres", Digest: digest, Tag: "15-alpine", EnqueuedAt: time.Now()}
	if err := w.ProcessTask(context.Background(), task); err != nil {
		t.Fatal(err)
	}
	if len(mockStore.recorded) != 1 || mockStore.recorded[0].RetainSuperseded {
		t.Fatalf("recorded = %+v, want the scan to take the binding", mockStore.recorded)
	}
}

type scanObserver struct{ scanned []string }

func (o *scanObserver) Scanned(_ context.Context, repository, digest string) {
	o.scanned = append(o.scanned, repository+"@"+digest)
}

func TestPipeline_CleansDigestWhenNoLiveTagsRemain(t *testing.T) {
	mockQ := queue.NewInMemoryQueue(10)
	defer mockQ.Close()

	digest := "sha256:orphan"
	repo := "hostingmaloonde/n8nio_n8n"

	mockReg := &mockRegistry{
		liveTags:   []string{"2.33.0"}, // digest no longer referenced by any live tag
		tagDigests: map[string]string{"2.33.0": "sha256:other"},
	}
	mockStore := newMockStateStore()
	mockStore.tagsForDigest[digest] = []statestore.TagRef{
		{Repository: repo, Tag: "2.22.3"},
	}

	w := worker.NewImageWorker(mockQ, &mockScanner{}, &mockPolicyEngine{}, &mockAttestor{}, mockReg, mockStore, worker.DefaultConfig(), slog.Default(), nil)

	task := &queue.ScanTask{
		ID:         "test-no-live-tags",
		Repository: repo,
		Digest:     digest,
		Tag:        "2.22.3",
		EnqueuedAt: time.Now(),
		IsRescan:   true,
	}

	err := w.ProcessTask(context.Background(), task)
	if err == nil {
		t.Fatal("expected error when digest has no live tags")
	}
	if !supplineErrors.IsManifestNotFound(err) {
		t.Fatalf("expected manifest-not-found style error, got: %v", err)
	}
	staleKey := "artifact_tag_" + repo + "_" + digest + "_2.22.3"
	if !mockStore.cleanupCalled[staleKey] {
		t.Fatalf("expected stale tag cleanup, calls=%v", mockStore.cleanupCalled)
	}
	if !mockStore.cleanupCalled["artifact_"+digest] {
		t.Fatalf("expected full digest cleanup when no live tags remain, calls=%v", mockStore.cleanupCalled)
	}
	if task.Tag == "" {
		t.Fatal("task tag must not be rewritten to empty string")
	}
}

// recordingScanner and recordingPolicy capture the evidence a scan ran with.
type recordingScanner struct {
	mockScanner
	vex []scanner.VEXSources
}

func (m *recordingScanner) ScanVulnerabilities(ctx context.Context, imageRef string, vex scanner.VEXSources) (*scanner.ScanResult, error) {
	m.vex = append(m.vex, vex)
	return m.mockScanner.ScanVulnerabilities(ctx, imageRef, vex)
}

type recordingPolicy struct {
	statements [][]types.VEXStatement
}

func (m *recordingPolicy) Evaluate(ctx context.Context, imageRef string, scanResult *scanner.ScanResult, vexStatements []types.VEXStatement) (*policy.PolicyDecision, error) {
	m.statements = append(m.statements, vexStatements)
	return &policy.PolicyDecision{Passed: true, Reason: "recorded"}, nil
}

// A rescan requested while one is already pending is absorbed by the queue.
// The pending task must still scan with the evidence in force when it runs,
// or a triage decision waits for the next rescan interval.
func TestPipeline_PendingTaskScansWithEvidenceAtRunTime(t *testing.T) {
	ctx := context.Background()
	taskQueue := queue.NewInMemoryQueue(10)
	defer taskQueue.Close()

	repo := "test/repo"
	before := &config.RegsyncConfig{Sync: []config.SyncEntry{{Source: "src/repo", Target: repo, Type: "repository"}}}
	policyCatalog := catalog.NewConfigCatalog(before)
	enqueuer := scanenqueue.New(taskQueue, nil)
	image := scanenqueue.Image{Repository: repo, Digest: "sha256:abc123", Tag: "latest"}

	if _, err := enqueuer.EnqueueRescan(ctx, image); err != nil {
		t.Fatalf("first EnqueueRescan() error = %v", err)
	}

	vexRepo := true
	after := &config.RegsyncConfig{Sync: []config.SyncEntry{{
		Source:  "src/repo",
		Target:  repo,
		Type:    "repository",
		VEXRepo: &vexRepo,
		VEX:     []types.VEXStatement{{ID: "CVE-2026-0001", State: types.VEXStateNotAffected, Justification: "code_not_reachable"}},
	}}}
	if changed := policyCatalog.Replace(after); len(changed) != 1 {
		t.Fatalf("Replace() changed = %v, want [%s]", changed, repo)
	}
	if _, err := enqueuer.EnqueueRescan(ctx, image); err != nil {
		t.Fatalf("second EnqueueRescan() error = %v", err)
	}
	if depth, _ := taskQueue.GetQueueDepth(ctx); depth != 1 {
		t.Fatalf("queue depth = %d, want the second request absorbed into 1", depth)
	}

	scan := &recordingScanner{}
	pol := &recordingPolicy{}
	w := worker.NewImageWorkerWithCatalog(taskQueue, scan, pol, &mockAttestor{}, &mockRegistry{}, newMockStateStore(), worker.DefaultConfig(), slog.Default(), nil, policyCatalog)

	task, err := taskQueue.Dequeue(ctx)
	if err != nil {
		t.Fatalf("Dequeue() error = %v", err)
	}
	if err := w.ProcessTask(ctx, task); err != nil {
		t.Fatalf("ProcessTask() error = %v", err)
	}

	if len(pol.statements) != 1 || len(pol.statements[0]) != 1 || pol.statements[0][0].ID != "CVE-2026-0001" {
		t.Errorf("policy evaluated with %+v, want the statement written after enqueue", pol.statements)
	}
	if len(scan.vex) != 1 || !scan.vex[0].Repo || scan.vex[0].OCI {
		t.Errorf("scanner vex = %+v, want [{Repo:true OCI:false}]", scan.vex)
	}
}

func (m *mockStateStore) GetLastRepositoryScanSummary(ctx context.Context, repository, digest string) (*statestore.ScanRecord, error) {
	return m.GetLastRepositoryScan(ctx, repository, digest)
}

func (m *mockStateStore) GetLastScanSummary(ctx context.Context, digest string) (*statestore.ScanRecord, error) {
	return m.GetLastScan(ctx, digest)
}
