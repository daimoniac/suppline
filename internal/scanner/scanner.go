package scanner

import (
	"context"
	"time"

	"github.com/daimoniac/suppline/internal/types"
)

// Scanner defines the interface for vulnerability scanning and SBOM generation
type Scanner interface {
	// GenerateSBOM creates CycloneDX SBOM via Trivy server
	GenerateSBOM(ctx context.Context, imageRef string) (*SBOM, error)

	// ScanVulnerabilities performs vulnerability analysis via Trivy server.
	// vex selects the VEX sources Trivy applies; Trivy drops the findings their
	// not_affected statements cover.
	ScanVulnerabilities(ctx context.Context, imageRef string, vex VEXSources) (*ScanResult, error)

	// HealthCheck reports Trivy connectivity status for health endpoint integration
	HealthCheck(ctx context.Context) error
}

// VEXSources selects the VEX sources Trivy applies during a vulnerability scan.
type VEXSources struct {
	// Repo passes --vex repo: the VEX repositories configured for Trivy (VEX Hub).
	Repo bool
	// OCI passes --vex oci: the OpenVEX attestation attached to the scanned
	// image as an OCI referrer. Trivy verifies no signature, so anyone who can
	// write to the image's repository can exempt its findings.
	OCI bool
}

// args returns the Trivy flags for these sources. The image's own attestation
// comes first, so it wins over the VEX repository when both cover a finding.
// showSuppressed asks Trivy to report the findings image VEX suppressed.
func (v VEXSources) args(showSuppressed bool) []string {
	var args []string
	if v.OCI {
		args = append(args, "--vex", "oci")
	}
	if v.Repo {
		// The scan only reads the VEX repository; TrivyScanner updates it
		// between scans (see TrivyScanner.UpdateVEXRepo).
		args = append(args, "--vex", "repo", "--skip-vex-repo-update")
	}
	if v.OCI && showSuppressed {
		args = append(args, "--show-suppressed")
	}
	return args
}

// SBOM represents a Software Bill of Materials
type SBOM struct {
	Format  string    // "cyclonedx"
	Version string    // CycloneDX version (e.g., "1.5")
	Data    []byte    // CycloneDX JSON
	Created time.Time // When the SBOM was generated
}

// ScanResult contains vulnerability scan results
type ScanResult struct {
	ImageRef        string
	Vulnerabilities []types.Vulnerability // Using canonical type from internal/types
	ScannedAt       time.Time
	CosignVulnData  []byte // Pre-generated cosign-vuln format for attestation (avoids redundant Trivy call)
	SBOM            *SBOM  // Optional: SBOM generated during the same scan (avoids separate SBOM call)
	ImageCreatedAt  *time.Time
	FirstSeenAt     *time.Time
	// Malicious is the malicious-package check; nil when the check is disabled.
	Malicious *types.MaliciousCheck
	// ImageVEX lists the statements of the image's own VEX attestation that
	// suppressed findings (VEXSources.OCI). Trivy removed those findings from
	// Vulnerabilities; these record why. One entry per vulnerability ID.
	ImageVEX []types.VEXStatement
	// OSEndOfLife is true when Trivy reports the image operating system as
	// end of life. Images with no OS metadata are false.
	OSEndOfLife bool
}
