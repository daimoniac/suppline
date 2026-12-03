package statestore

import (
	"context"
	"errors"
	"time"

	"github.com/daimoniac/suppline/internal/types"
)

// ErrScanNotFound is returned by GetLastScan when no scan record exists for the given digest.
// This is a normal condition indicating the image has never been scanned before.
// Callers should use errors.Is() to check for this specific error.
var ErrScanNotFound = errors.New("scan not found")

// Repository represents a container image repository
type Repository struct {
	ID        int64
	Name      string
	Registry  string
	CreatedAt time.Time
}

// Artifact represents an immutable container image (digest) with optional tag
type Artifact struct {
	ID           int64
	RepositoryID int64
	Digest       string
	Tag          string
	FirstSeen    time.Time
	LastSeen     time.Time
	LastScanID   *int64
	NextScanAt   *time.Time
	CreatedAt    time.Time
}

// StateStore defines the core interface for persisting scan results.
// This interface contains only the methods used by the worker for recording
// and checking scan state. For querying and reporting, use StateStoreQuery.
type StateStore interface {
	// RecordScan saves scan results with full vulnerability details
	RecordScan(ctx context.Context, record *ScanRecord) error

	// GetLastScan retrieves the most recent scan for a digest with vulnerabilities,
	// across every repository that stores that digest.
	GetLastScan(ctx context.Context, digest string) (*ScanRecord, error)

	// GetLastScanSummary is GetLastScan without findings.
	GetLastScanSummary(ctx context.Context, digest string) (*ScanRecord, error)

	// GetLastRepositoryScan retrieves the most recent scan for a digest in one
	// repository. A scan of the same digest in another repository does not count:
	// attestations are published into the repository that was scanned.
	GetLastRepositoryScan(ctx context.Context, repository, digest string) (*ScanRecord, error)

	// GetLastRepositoryScanSummary is GetLastRepositoryScan without findings,
	// for callers that only need when and how the digest was last scanned.
	GetLastRepositoryScanSummary(ctx context.Context, repository, digest string) (*ScanRecord, error)

	// ListDueForRescan returns digests that need rescanning (where next_scan_at < now)
	ListDueForRescan(ctx context.Context, interval time.Duration) ([]string, error)

	// CountDueForRescan returns how many distinct current digests have a last scan
	// older than olderThan (aligned with watcher rescan-interval checks).
	CountDueForRescan(ctx context.Context, olderThan time.Duration) (int, error)

	// ListDueForRescanArtifacts returns the artifacts counted by CountDueForRescan,
	// including the repository and tag needed to enqueue a scan.
	ListDueForRescanArtifacts(ctx context.Context, olderThan time.Duration) ([]*ScanRecord, error)

	// CountCurrentDigests returns distinct digests among current latest-per-tag
	// artifacts, and how many of those are in runtime use (same matching as in_use filters).
	CountCurrentDigests(ctx context.Context) (total int, inUse int, err error)

	// GetFailedArtifacts returns all artifacts whose most recent scan failed policy evaluation
	GetFailedArtifacts(ctx context.Context) ([]*ScanRecord, error)

	// EnsureArtifactTagBinding ensures a (repository, digest, tag) artifact exists when the
	// digest already has a scan via a sibling tag. The new binding inherits last_scan_id so
	// alias tags appear in GetRepository without a redundant rescan. Returns true when a
	// new binding was created.
	EnsureArtifactTagBinding(ctx context.Context, repository, digest, tag string) (bool, error)
}

// ClusterImageEntry represents one runtime image entry reported by a cluster.
type ClusterImageEntry struct {
	Namespace string
	ImageRef  string
	Tag       string
	Digest    string
	// Workloads names the pod owners running the image as "Kind/name".
	Workloads []string
}

// ClusterSummary represents one cluster inventory snapshot summary.
type ClusterSummary struct {
	Name         string
	LastReported *int64 // Unix timestamp in seconds
	ImageCount   int
}

// ClusterImageSummary represents one image currently reported by a cluster.
type ClusterImageSummary struct {
	Namespace string
	ImageRef  string
	Tag       string
	Digest    string
}

// ClusterRuntimeHit is one image in the latest cluster-agent snapshot.
type ClusterRuntimeHit struct {
	Cluster   string
	Namespace string
	ImageRef  string
	Tag       string
	Digest    string
}

// RuntimeLocation describes one matched runtime inventory entry.
type RuntimeLocation struct {
	Cluster   string
	Namespace string
	ImageRef  string
	Tag       string
	Digest    string
	Workloads []string
}

// RuntimeImage contains the stored runtime image details for one runtime match.
type RuntimeImage struct {
	ImageRef string
	Tag      string
	Digest   string
	// Workloads names the pod owners running this image as "Kind/name", when the
	// cluster agent reports them. Filled for running policy failures.
	Workloads []string `json:",omitempty"`
}

// RuntimeInventory groups runtime matches by cluster then namespace.
type RuntimeInventory map[string]map[string][]RuntimeImage

// runtimeLookupInput identifies a scanned image for runtime matching.
type runtimeLookupInput struct {
	Digest     string
	Repository string
	Tag        string
}

// RuntimeUsage contains runtime usage details for one scanned image.
type RuntimeUsage struct {
	RuntimeUsed bool
	Runtime     RuntimeInventory
}

// PolicyOutcomeCounts groups current policy outcomes by artifact relevance.
type PolicyOutcomeCounts struct {
	All             int
	Runtime         int
	RuntimeAndNewer int
}

// PolicyOutcomeSummary contains failed and pending current policy outcomes.
type PolicyOutcomeSummary struct {
	Failed  PolicyOutcomeCounts
	Pending PolicyOutcomeCounts
}

// ClusterInventoryStore persists runtime cluster image inventory snapshots.
type ClusterInventoryStore interface {
	// RecordClusterInventory replaces the current image inventory snapshot for a cluster.
	RecordClusterInventory(ctx context.Context, clusterName string, images []ClusterImageEntry, reportedAt time.Time) error

	// ListClusterSummaries returns cluster inventory snapshot summaries.
	ListClusterSummaries(ctx context.Context) ([]ClusterSummary, error)

	// ListClusterImages returns all runtime images for a cluster snapshot.
	ListClusterImages(ctx context.Context, clusterName string) ([]ClusterImageSummary, error)

	// DeleteClusterInventory removes a cluster and its runtime inventory snapshot.
	DeleteClusterInventory(ctx context.Context, clusterName string) error
}

// ArtifactMetadataStore exposes optional metadata lookups used by worker policy decisions.
type ArtifactMetadataStore interface {
	// GetArtifactFirstSeen returns when a repository+digest artifact was first observed.
	// Returns (nil, nil) when the artifact is not yet present.
	GetArtifactFirstSeen(ctx context.Context, digest, repository, tag string) (*time.Time, error)
}

// StateStoreCleanup extends StateStore with cleanup operations for managing
// scan data lifecycle and maintaining database integrity.
type StateStoreCleanup interface {
	StateStore

	// CleanupArtifactScans removes all scan records for an artifact (MANIFEST_UNKNOWN case).
	// Also removes the artifact and repository if they become empty.
	// This is used when a manifest is no longer available in the registry.
	CleanupArtifactScans(ctx context.Context, digest string) error

	// CleanupArtifactTag removes a single repository+digest+tag binding when the tag was
	// deleted or retargeted in the registry while the digest itself may still exist.
	// Sibling tags for the same digest are preserved. Empty repositories are removed.
	CleanupArtifactTag(ctx context.Context, repository, digest, tag string) error

	// CleanupRepository removes all artifacts and scan records for a repository, then
	// deletes the repository row. Used when a sync target is removed from configuration.
	CleanupRepository(ctx context.Context, repository string) error

	// ListArtifactTags returns all stored (tag, digest) bindings for a repository.
	ListArtifactTags(ctx context.Context, repository string) ([]ArtifactTagBinding, error)

	// ListStoredRepositoryNames returns every repository name present in the state store.
	ListStoredRepositoryNames(ctx context.Context) ([]string, error)

	// CleanupOrphanedRepositories removes repositories with no remaining artifacts.
	// Returns a list of deleted repository names for logging purposes.
	CleanupOrphanedRepositories(ctx context.Context) ([]string, error)

	// CleanupExcessScans removes excess scan records for an artifact, keeping only the most recent N scans.
	// This provides a more robust cleanup that handles concurrent scans and ensures a maximum number of scans per artifact.
	CleanupExcessScans(ctx context.Context, digest string, maxScansToKeep int) error
}

// RepositoryInfo represents a repository with aggregated metadata
type RepositoryInfo struct {
	Name               string
	ArtifactCount      int
	LastScanTime       *int64 // Unix timestamp in seconds
	VulnerabilityCount VulnerabilityCountSummary
	PolicyPassed       bool
	PolicyStatus       string
	// PolicyExpression / PolicyDescription are filled by the API from live config
	// (not persisted). Empty when no policy is configured for the repository.
	PolicyExpression  string `json:",omitempty"`
	PolicyDescription string `json:",omitempty"`
	RuntimeUsed       bool
	Whitelisted       bool
}

// VulnerabilityCountSummary represents aggregated vulnerability counts
type VulnerabilityCountSummary struct {
	Critical int
	High     int
	Medium   int
	Low      int
	Exempted int
}

// RepositoryDetail represents a repository with its tags
type RepositoryDetail struct {
	Name  string
	Tags  []TagInfo
	Total int
	// PolicyExpression / PolicyDescription are filled by the API from live config
	// (not persisted). Empty when no policy is configured for the repository.
	PolicyExpression  string `json:",omitempty"`
	PolicyDescription string `json:",omitempty"`
	// HeldCount is the number of digests of the repository a cooldown release
	// can still speed up, across all tags (not only this page). Filled by the API.
	HeldCount int `json:",omitempty"`
}

// HeldTag says that a digest for a tag waits out its cooldown: the tag's own
// digest, or an update the tag runway holds behind the tag. Filled by the API.
type HeldTag struct {
	Digest string
	// RemainingSeconds is the cooldown left; nil when unknown.
	RemainingSeconds *int64 `json:",omitempty"`
}

// TagInfo represents a tag within a repository
type TagInfo struct {
	Name                     string
	Digest                   string
	LastScanTime             *int64 // Unix timestamp in seconds
	NextScanTime             *int64 // Unix timestamp in seconds
	VulnerabilityCount       VulnerabilityCountSummary
	PolicyPassed             bool
	PolicyStatus             string
	PolicyReason             string
	ReleaseAgeSeconds        int64
	MinimumReleaseAgeSeconds int64
	ReleaseAgeSource         string
	ScanError                string // Non-empty when the last scan failed with an error
	RuntimeUsed              bool
	Runtime                  RuntimeInventory
	Whitelisted              bool
	// Held is set when a digest for this tag waits out its cooldown and a
	// release can move it. Nil otherwise.
	Held *HeldTag `json:",omitempty"`
}

// TagRef represents a repository+tag combination pointing to a digest
type TagRef struct {
	Repository string
	Tag        string
	LastSeen   int64 // Unix timestamp in seconds
}

// ArtifactTagBinding is a stored (tag, digest) pair for a repository.
// Used by watcher reconciliation to prune tags removed from the registry.
type ArtifactTagBinding struct {
	Tag    string
	Digest string
}

// StateStoreQuery defines the extended interface for querying scan data.
// This interface is primarily used by the API layer for reporting and analysis.
// Implementations should also implement StateStore for core functionality.
type StateStoreQuery interface {
	StateStore

	// GetScanHistory returns scan history for a digest with full details
	GetScanHistory(ctx context.Context, digest string, limit int) ([]*ScanRecord, error)

	// QueryVulnerabilities searches vulnerabilities across all scans
	QueryVulnerabilities(ctx context.Context, filter VulnFilter) ([]*types.VulnerabilityRecord, error)

	// ListVulnerabilityCVEPage returns a paginated, sorted list of distinct CVE IDs
	// matching the filter, along with the total number of matching CVE groups.
	ListVulnerabilityCVEPage(ctx context.Context, filter VulnFilter, sortBy, sortDir string, limit, offset int) ([]string, int, error)

	// QueryVulnerabilitiesByCVEIDs returns vulnerability records for the selected CVE IDs
	// (typically from a paged group query), with image context.
	QueryVulnerabilitiesByCVEIDs(ctx context.Context, filter VulnFilter, cveIDs []string) ([]*types.VulnerabilityRecord, error)

	// ListVulnerabilityGroupSummariesByCVEIDs returns one grouped summary per CVE ID
	// with affected image counts, without loading per-image digest details.
	ListVulnerabilityGroupSummariesByCVEIDs(ctx context.Context, filter VulnFilter, cveIDs []string) ([]*types.VulnerabilityGroup, error)

	// CountFindingImagesByCVE returns, for each CVE, how many distinct image
	// digests contain that finding on their latest scan.
	CountFindingImagesByCVE(ctx context.Context, cveIDs []string) (map[string]int, error)

	// GetImagesByCVE returns all images affected by a specific CVE
	GetImagesByCVE(ctx context.Context, cveID string) ([]*ScanRecord, error)

	// ListScans returns scan records with optional filters
	ListScans(ctx context.Context, filter ScanFilter) ([]*ScanRecord, error)

	// CountScans returns the total number of scans matching the filters.
	// Limit/Offset in ScanFilter are ignored for counting.
	CountScans(ctx context.Context, filter ScanFilter) (int, error)

	// ListScansWithTotal returns a page of scans and the total matching count.
	// When ImageUsage requires an in-memory post-filter, both are computed in one pass.
	ListScansWithTotal(ctx context.Context, filter ScanFilter) ([]*ScanRecord, int, error)

	// ListVEXStatements returns applied VEX statements with optional filters
	ListVEXStatements(ctx context.Context, filter VEXFilter) ([]*types.VEXInfo, error)

	// GetExemptedCVEImageCounts returns a map of CVE ID → count of distinct digests
	// that have this CVE exempted (via VEX) in their latest scan.
	GetExemptedCVEImageCounts(ctx context.Context) (map[string]int, error)

	// GetInactiveVEXCount returns the count of CVE IDs that are defined in a set
	// but have never been applied via VEX in any scan record.
	GetInactiveVEXCount(ctx context.Context, definedCVEIDs []string) (int, error)

	// GetAppliedVEXCVEIDs returns the subset of provided CVE IDs that have been applied
	// via VEX in at least one scan record.
	GetAppliedVEXCVEIDs(ctx context.Context, definedCVEIDs []string) ([]string, error)

	// ListRepositories returns all repositories with aggregated metadata
	ListRepositories(ctx context.Context, filter RepositoryFilter) (*RepositoriesListResponse, error)

	// GetRepository returns a repository with all its tags
	GetRepository(ctx context.Context, name string, filter RepositoryTagFilter) (*RepositoryDetail, error)

	// GetTagsForDigest returns all repository+tag combinations that point to the given digest
	GetTagsForDigest(ctx context.Context, digest string) ([]TagRef, error)

	// GetUniqueVulnerabilityCounts returns the count of unique CVE IDs by severity across all latest scans
	GetUniqueVulnerabilityCounts(ctx context.Context) (map[string]int, error)

	// GetRuntimeUsageForScan returns runtime usage for a single image detail endpoint.
	GetRuntimeUsageForScan(ctx context.Context, digest, repository, tag string) (*RuntimeUsage, error)

	// GetPolicyOutcomeSummary returns current failed and pending policy outcomes grouped by
	// registry presence, runtime use, and runtime use plus cluster-wide newer semver tags.
	GetPolicyOutcomeSummary(ctx context.Context) (PolicyOutcomeSummary, error)

	// ListRunningPolicyFailures returns failed or pending artifacts whose digest a
	// cluster runs, including digests the tag has moved off (Superseded). It is the
	// set GetPolicyOutcomeSummary counts as Runtime.
	ListRunningPolicyFailures(ctx context.Context) ([]*ScanRecord, error)
}

// RepositoryFilter defines criteria for listing repositories
type RepositoryFilter struct {
	Search       string
	PolicyStatus string // "passed", "failed", or "pending"; empty = no filter
	MaxAge       int    // Maximum age of last scan in seconds (0 = no limit)
	ImageUsage   ImageUsage
	// AllowUnused names repositories whose sync entry sets allowUnused. They
	// count as in use and are marked Whitelisted.
	AllowUnused map[string]struct{}
	SortBy      string // Sorting option: "age_desc" (default), "name_asc", "name_desc"
	Limit       int
	Offset      int
}

// RepositoriesListResponse represents the response for listing repositories
type RepositoriesListResponse struct {
	Repositories []RepositoryInfo
	Total        int
}

// RepositoryTagFilter defines criteria for listing tags in a repository
type RepositoryTagFilter struct {
	Search     string
	ExactMatch bool // use exact equality instead of prefix match (used for rescan lookups)
	ImageUsage ImageUsage
	// AllowUnused reports that the repository's sync entry sets allowUnused:
	// in-use tag views list all its tags, marked Whitelisted.
	AllowUnused bool
	Limit       int
	Offset      int
}

// ScanRecord represents a complete scan result for an image digest
type ScanRecord struct {
	ID                       int64
	ArtifactID               int64
	ScanDurationMs           int
	CriticalVulnCount        int
	HighVulnCount            int
	MediumVulnCount          int
	LowVulnCount             int
	PolicyPassed             bool
	PolicyStatus             string
	PolicyReason             string
	SBOMAttested             bool
	VulnAttested             bool
	SCAIAttested             bool
	ErrorMessage             string
	CreatedAt                int64 // Unix timestamp in seconds
	ImageCreatedAt           int64 // Unix timestamp in seconds; 0 when unknown
	ReleaseAgeSeconds        int64
	MinimumReleaseAgeSeconds int64
	ReleaseAgeSource         string
	// Denormalized for convenience (loaded via joins)
	Digest                string
	Repository            string
	Tag                   string                      // Primary tag from the artifact that was scanned
	Tags                  []TagRef                    // All tags pointing to this digest (loaded separately)
	Vulnerabilities       []types.VulnerabilityRecord // Using canonical type
	AppliedVEXStatements  []types.AppliedVEXStatement // VEX statements applied during this scan
	PolicyFailureFindings []types.PolicyFailureFinding
	// Malicious is the malicious-package check; nil when the check is disabled
	// or the scan predates it.
	Malicious *types.MaliciousCheck
	// OSEndOfLife is true when the scanner reports the image OS as end of life.
	// Scans recorded before this column, and images with no OS metadata, are false.
	OSEndOfLife bool `json:"OSEndOfLife,omitempty"`
	VEXAttested bool
	RuntimeUsed bool
	Runtime     RuntimeInventory
	// Superseded is true when the tag has moved off this digest: the digest is no
	// longer the tag's Current tag binding. Set by ListRunningPolicyFailures.
	Superseded bool
	// CurrentDigest is the tag's Current tag binding when Superseded is true.
	CurrentDigest string
	// RetainSuperseded tells RecordScan to keep this digest behind the tag's
	// current binding. It is a write instruction, not a stored scan column.
	// The worker sets it when the registry tag does not name this digest: a
	// digest the tag runway holds, or one a cluster still runs after the tag
	// moved.
	RetainSuperseded bool
}

// DigestRenewal is an in-use digest that is no longer the tag's current
// binding and needs another scan so its attestation stays valid.
type DigestRenewal struct {
	Repository string
	Digest     string
	Tag        string
	// StoredTag is true when Tag comes from a stored artifact binding. When
	// false, Tag is what the cluster reports, and a scan can only record the
	// digest while that tag still exists in the registry.
	StoredTag bool
}

// VulnFilter defines criteria for querying vulnerabilities
type VulnFilter struct {
	CVEID       string
	Severity    string
	PackageName string
	Repository  string
	Limit       int
	// OnlyCVEIDs restricts the CVE page to these IDs (exact match). nil means
	// no restriction; an empty, non-nil slice matches nothing.
	OnlyCVEIDs []string
}

// ScanFilter defines criteria for listing scans
type ScanFilter struct {
	Repository   string
	PolicyPassed *bool  // kept for backward-compat callers; PolicyStatus takes precedence when set
	PolicyStatus string // "passed", "failed", or "pending"; empty = no filter
	ImageUsage   ImageUsage
	MaxAge       int    // Maximum age of scans in seconds (0 = no limit)
	SortBy       string // Sorting option: "age_desc" (default)
	// IncludeExemptions also loads AppliedVEXStatements. Lists leave them out by default.
	IncludeExemptions bool
	Limit             int
	Offset            int
}

// TriageRun is one automated triage decision.
type TriageRun struct {
	ID            int64
	Repository    string
	CVEID         string
	Verdict       string
	Justification string
	Confidence    float64
	EvidenceJSON  string
	Reasoning     string
	Model         string
	RepoSHAsJSON  string
	CVEHash       string
	Tokens        int
	Status        string
	SessionID     string
	CommitSHA     string
	// WrittenState is the state of the statement the run wrote, or would
	// write in dry-run mode. It is empty when the run wrote nothing.
	WrittenState string
	CreatedAt    time.Time
}

// TriageFilter selects stored triage runs.
type TriageFilter struct {
	Repository string
	CVEID      string
	Status     string
	// LatestOnly keeps the newest run of each repository and CVE and drops the
	// runs a later one replaced. Status still filters the result afterwards.
	LatestOnly bool
	Limit      int
}

// TriageStore persists triage decisions.
type TriageStore interface {
	InsertTriageRun(ctx context.Context, run *TriageRun) error
	LatestTriageRun(ctx context.Context, repository, cveID string) (*TriageRun, error)
	LatestTriageCommit(ctx context.Context) (*TriageRun, error)
	ListTriageRuns(ctx context.Context, filter TriageFilter) ([]TriageRun, error)
	TriageTokensSince(ctx context.Context, since time.Time) (int, error)
	BudgetResetAt(ctx context.Context) (time.Time, error)
	SetBudgetResetAt(ctx context.Context, at time.Time) error
}

// MirrorDeletionRetention is how long a cleanup deletion stays listed.
const MirrorDeletionRetention = 7 * 24 * time.Hour

// MirrorSync is one configured sync entry tracked for the mirror page.
type MirrorSync struct {
	Key        string
	Source     string
	Target     string
	Type       string
	Schedule   string
	Position   int
	Status     string
	FinishedAt *int64
	Error      string
}

// MirrorSyncSummary is a sync row plus current counts.
type MirrorSyncSummary struct {
	MirrorSync
	ImageCount       int
	TagDeletionCount int
}

// MirrorImage is one tag the mirror currently wants and has seen on the target.
type MirrorImage struct {
	Repository string
	Tag        string
	LastSeen   int64
}

// MirrorDeletion is one tag or Docker Hub repository removed by cleanup.
type MirrorDeletion struct {
	Repository string
	Tag        string
	DeletedAt  int64
}

// MirrorStore persists in-process mirror health, current images, and cleanup deletions.
type MirrorStore interface {
	ReplaceMirrorSyncs(ctx context.Context, syncs []MirrorSync) error
	FinishMirrorSync(ctx context.Context, key, status, errMsg string, finishedAt time.Time) error
	ObserveMirrorImage(ctx context.Context, syncKey, repository, tag string, seenAt time.Time) error
	PruneMirrorImages(ctx context.Context, syncKey string, keep []MirrorImage) error
	RecordMirrorTagDeletion(ctx context.Context, syncKey, repository, tag string, deletedAt time.Time) error
	RecordMirrorHubDeletion(ctx context.Context, repository string, deletedAt time.Time) error
	SetMirrorHubError(ctx context.Context, message string) error
	ListMirrorSyncs(ctx context.Context) ([]MirrorSyncSummary, error)
	ListMirrorImages(ctx context.Context, syncKey string, limit, offset int) ([]MirrorImage, int, error)
	ListMirrorTagDeletions(ctx context.Context, syncKey string, limit, offset int) ([]MirrorDeletion, int, error)
	ListMirrorHubDeletions(ctx context.Context, limit, offset int) ([]MirrorDeletion, int, error)
	MirrorHubError(ctx context.Context) (string, error)
}

// VEXFilter defines criteria for listing VEX statements
type VEXFilter struct {
	CVEID      string
	Repository string
	Limit      int
}
