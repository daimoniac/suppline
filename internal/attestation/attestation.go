package attestation

import (
	"context"
	"time"

	"github.com/daimoniac/suppline/internal/scanner"
	"github.com/daimoniac/suppline/internal/types"
)

// Attestor defines the interface for creating attestations and signing images
type Attestor interface {
	// AttestSBOM creates and pushes SBOM attestation using sigstore-go
	AttestSBOM(ctx context.Context, imageRef string, sbom *scanner.SBOM) error

	// AttestVulnerabilities creates and pushes vulnerability attestation using sigstore-go
	AttestVulnerabilities(ctx context.Context, imageRef string, result *scanner.ScanResult) error

	// AttestVEX creates and pushes VEX attestation using sigstore-go
	AttestVEX(ctx context.Context, imageRef string, statements []types.AppliedVEXStatement) error

	// AttestSCAI creates and pushes SCAI attestation using sigstore-go
	AttestSCAI(ctx context.Context, imageRef string, scai *SCAIAttestation) error
}

// AttestationResult represents the result of an attestation operation
type AttestationResult struct {
	ImageRef        string
	AttestationType string // "sbom" or "vulnerability"
	Success         bool
	Error           error
	Timestamp       time.Time
	DigestAttested  string // The digest that was attested
}

// SBOMAttestation represents SBOM attestation data
type SBOMAttestation struct {
	ImageRef  string
	SBOM      *scanner.SBOM
	Timestamp time.Time
	Predicate SBOMPredicate
}

// SBOMPredicate contains the SBOM attestation predicate
type SBOMPredicate struct {
	Format      string    `json:"format"`  // "cyclonedx"
	Version     string    `json:"version"` // CycloneDX version
	Content     []byte    `json:"content"` // SBOM data
	GeneratedAt time.Time `json:"generatedAt"`
}

// VulnerabilityAttestation represents vulnerability scan attestation data
type VulnerabilityAttestation struct {
	ImageRef   string
	ScanResult *scanner.ScanResult
	Timestamp  time.Time
	Predicate  VulnerabilityPredicate
}

// VulnerabilityPredicate contains the vulnerability attestation predicate
type VulnerabilityPredicate struct {
	Scanner         ScannerInfo          `json:"scanner"`
	Vulnerabilities []VulnerabilityInfo  `json:"vulnerabilities"`
	Summary         VulnerabilitySummary `json:"summary"`
	ScannedAt       time.Time            `json:"scannedAt"`
}

// ScannerInfo contains information about the scanner used
type ScannerInfo struct {
	Name    string `json:"name"`    // "trivy"
	Version string `json:"version"` // Scanner version
}

// VulnerabilityInfo represents a vulnerability in the attestation
type VulnerabilityInfo struct {
	ID           string `json:"id"`       // CVE ID
	Severity     string `json:"severity"` // CRITICAL, HIGH, MEDIUM, LOW
	PackageName  string `json:"packageName"`
	Version      string `json:"version"`      // Installed version
	FixedVersion string `json:"fixedVersion"` // Version with fix
	Title        string `json:"title"`
	Description  string `json:"description"`
	PrimaryURL   string `json:"primaryUrl"`
}

// VulnerabilitySummary provides a summary of vulnerabilities by severity
type VulnerabilitySummary struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Total    int `json:"total"`
}

// KeyBasedConfig contains configuration for key-based signing
type KeyBasedConfig struct {
	Key      string // Base64-encoded private key content
	CertPath string // Path to the certificate file (optional)
	// Note: Key password is read from ATTESTATION_KEY_PASSWORD environment variable
}

// AttestationConfig contains configuration for the attestation service
type AttestationConfig struct {
	// Key-based signing configuration
	KeyBased KeyBasedConfig

	// CommandTimeout bounds one cosign invocation. Zero uses the default.
	CommandTimeout time.Duration
	// AllowHTTPRegistry lets cosign and the referrer cleanup use plain-HTTP registries.
	AllowHTTPRegistry bool
	// NewBundleFormat writes Sigstore protobuf bundles; false writes classic
	// sha256-<digest>.att tags.
	NewBundleFormat bool
}

// SCAIAttestation represents the complete SCAI attestation structure
// following the in-toto SCAI v0.3 specification
type SCAIAttestation struct {
	Metadata   AttestationMetadata `json:"metadata"`
	Attribute  string              `json:"attribute"`
	Target     SCAITarget          `json:"target"`
	Evidence   SCAIEvidence        `json:"evidence"`
	Attributes []SCAIAttributeItem `json:"attributes"`
}

// AttestationMetadata is signed with the predicate. Kyverno reads
// predicate.metadata.timestamp to pick the newest when an image carries more
// than one attestation of a predicate type. suppline signs without a
// transparency log or timestamp authority, so this is the only timestamp
// Kyverno can use. Without it, two attestations of one predicate fail
// verification until the older one is deleted.
type AttestationMetadata struct {
	Timestamp time.Time `json:"timestamp"` // when the attestation was issued, RFC 3339 UTC
}

// SCAITarget identifies the container image being assessed
type SCAITarget struct {
	URI string `json:"uri"` // PURL format: pkg:docker/repo@sha256:digest
}

// SCAIEvidence contains the primary security assessment metadata
type SCAIEvidence struct {
	LastScanned time.Time `json:"lastScanned"` // RFC 3339 format
	ValidUntil  time.Time `json:"validUntil"`  // RFC 3339 format
	ScanStatus  string    `json:"scanStatus"`  // "passed-with-exceptions" or "passed"
}

// SCAI attribute names.
const (
	SCAIAttributeExemptedVulnerability = "vex-exempted-vulnerability"
	SCAIAttributeMaliciousPackageCheck = "malicious-package-check"
)

// SCAIAttributeItem is one attribute of the assessment. Evidence is a
// SCAIExemptedVulnEvidence for "vex-exempted-vulnerability" and a
// SCAIMaliciousCheckEvidence for "malicious-package-check".
type SCAIAttributeItem struct {
	Attribute string `json:"attribute"`
	Evidence  any    `json:"evidence"`
}

// SCAIMaliciousCheckEvidence records the malicious-package check: whether it
// ran on current data, which ossf/malicious-packages snapshot it used, and
// what it found. It is present even when nothing was found.
type SCAIMaliciousCheckEvidence struct {
	Status         string                 `json:"status"` // ok, unavailable or stale
	SnapshotCommit string                 `json:"snapshotCommit,omitempty"`
	SnapshotAt     *time.Time             `json:"snapshotAt,omitempty"` // RFC 3339 format
	Findings       []SCAIMaliciousFinding `json:"findings"`
}

// SCAIMaliciousFinding is one malicious package found in the image.
type SCAIMaliciousFinding struct {
	ID          string `json:"id"`
	Ecosystem   string `json:"ecosystem"`
	PackageName string `json:"packageName"`
	Version     string `json:"version"`
	PURL        string `json:"purl,omitempty"`
	URL         string `json:"url,omitempty"`
	// Exempted is true when a false_positive VEX statement covers the finding.
	Exempted bool `json:"exempted,omitempty"`
}

// SCAIExemptedVulnEvidence contains details about a VEX-exempted vulnerability
type SCAIExemptedVulnEvidence struct {
	CVEID         string `json:"cveId"`
	Severity      string `json:"severity"`
	PackageName   string `json:"packageName"`
	Version       string `json:"version"`
	FixedVersion  string `json:"fixedVersion,omitempty"`
	Description   string `json:"description,omitempty"`
	State         string `json:"state"`                   // VEX analysis state
	Justification string `json:"justification,omitempty"` // VEX justification
	Detail        string `json:"detail,omitempty"`
	ExpiresAt     *int64 `json:"expiresAt,omitempty"` // Unix timestamp in seconds
}

// VEXPredicate contains the VEX attestation predicate
type VEXPredicate struct {
	Metadata   AttestationMetadata `json:"metadata"`
	Statements []VEXStatementInfo  `json:"statements"`
	Summary    VEXPredicateSummary `json:"summary"`
	CreatedAt  time.Time           `json:"createdAt"`
}

// VEXStatementInfo represents a VEX statement in the attestation
type VEXStatementInfo struct {
	CVEID         string `json:"cveId"`
	State         string `json:"state"`
	Justification string `json:"justification,omitempty"`
	Detail        string `json:"detail,omitempty"`
	ExpiresAt     *int64 `json:"expiresAt,omitempty"`
}

// VEXPredicateSummary summarizes VEX statements by state
type VEXPredicateSummary struct {
	TotalStatements int `json:"totalStatements"`
	NotAffected     int `json:"notAffected"`
	Affected        int `json:"affected"`
	InTriage        int `json:"inTriage"`
	FalsePositive   int `json:"falsePositive"`
	Resolved        int `json:"resolved"`
}
