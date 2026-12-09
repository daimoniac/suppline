package attestation

import (
	"context"
	"encoding/base64"
	"encoding/json"
	stderrors "errors"
	"log/slog"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/daimoniac/suppline/internal/errors"
	"github.com/daimoniac/suppline/internal/scanner"
	"github.com/daimoniac/suppline/internal/types"
)

const defaultCosignAttestTimeout = 2 * time.Minute

// SigstoreAttestor implements the Attestor interface using cosign CLI
type SigstoreAttestor struct {
	keyPath       string // Path to temporary key file
	logger        *slog.Logger
	cleanup       func() // Cleanup function to remove temp key file
	attestTimeout time.Duration
	// allowHTTP and newBundleFormat come from AttestationConfig.
	allowHTTP       bool
	newBundleFormat bool
	// cleaner deletes previous attestations of the same predicate. Nil uses the registry.
	cleaner sameKindCleaner
	// deferred holds the image+predicate pairs with a retry collapse in flight.
	deferred sync.Map
	// shared reports repositories suppline does not own, such as in-place
	// repositories CI pushes to. Cleanup there never touches attestations of
	// other kinds than the one just written.
	shared func(repository string) bool
	// cleanups holds the image+predicate pairs with a background cleanup in flight.
	cleanups sync.Map
	// inlineCleanup runs cleanup before the attest call returns. Tests set it.
	inlineCleanup bool
	// writes serializes the registry writes for one image, see keyedLock.
	writes keyedLock
}

// SetSharedRepositories tells the attestor which repositories it shares with
// someone else. The function is asked on every attestation, so it can follow
// the running configuration.
func (a *SigstoreAttestor) SetSharedRepositories(shared func(repository string) bool) {
	a.shared = shared
}

func (a *SigstoreAttestor) isShared(imageRef string) bool {
	if a.shared == nil {
		return false
	}
	repository := imageRef
	if at := strings.Index(repository, "@"); at >= 0 {
		repository = repository[:at]
	}
	return a.shared(repository)
}

func resolveCosignAttestTimeout(configured time.Duration) time.Duration {
	if configured <= 0 {
		return defaultCosignAttestTimeout
	}
	return configured
}

// attestArgs builds a key-based cosign attest invocation.
//
// --use-signing-config=false is required: cosign v3 defaults to a TUF-provided signing config,
// which rejects --tlog-upload=false outright (and silently ignored it before v3.0.3).
//
// --new-bundle-format defaults to true: cosign v3 writes Sigstore protobuf bundles, which
// the generated Kyverno ImageValidatingPolicy verifies. Registries without the OCI referrers
// API get a sha256-<digest> fallback tag instead. attestation.newBundleFormat: false in
// suppline.yml writes classic sha256-<digest>.att tags.
func (a *SigstoreAttestor) attestArgs(predicateType, predicatePath, imageRef string) []string {
	return []string{
		"attest",
		"--key", a.keyPath,
		"--type", predicateType,
		"--predicate", predicatePath,
		"--replace=true",
		"--yes",
		"--tlog-upload=false",
		"--use-signing-config=false",
		"--new-bundle-format=" + boolString(a.newBundleFormat),
		imageRef,
	}
}

// cosignUsageErrorMarkers identify invocations cosign rejects before doing any work, such as
// unknown flags or unsupported flag combinations. Retrying those can never succeed, so they are
// classified permanent to surface the image as FAILED instead of retrying silently forever.
// Markers stay narrow on purpose: registry and network output is free-form, so a loose match like
// a bare "invalid argument" would misclassify retryable failures as permanent.
var cosignUsageErrorMarkers = []string{
	"unknown flag",
	"unknown shorthand flag",
	"flag needs an argument",
	`invalid argument "`,
	"is not supported with",
	"cannot specify service urls",
	"must provide --",
}

func isCosignUsageError(output string) bool {
	lowered := strings.ToLower(output)
	for _, marker := range cosignUsageErrorMarkers {
		if strings.Contains(lowered, marker) {
			return true
		}
	}
	return false
}

func (a *SigstoreAttestor) runCosignAttest(ctx context.Context, operation string, args ...string) ([]byte, error) {
	attestCtx, cancel := context.WithTimeout(ctx, a.attestTimeout)
	defer cancel()

	if a.allowHTTP && len(args) > 0 {
		// Insert after the subcommand (e.g. "attest").
		args = append([]string{args[0], "--allow-http-registry"}, args[1:]...)
	}

	cmd := exec.CommandContext(attestCtx, "cosign", args...)
	cmd.Env = os.Environ()
	if password := os.Getenv("ATTESTATION_KEY_PASSWORD"); password != "" {
		cmd.Env = append(cmd.Env, "COSIGN_PASSWORD="+password)
	}

	output, err := cmd.CombinedOutput()
	if err != nil {
		if stderrors.Is(attestCtx.Err(), context.DeadlineExceeded) {
			return nil, errors.NewTransientf("%s timed out after %s: %w (output: %s)", operation, a.attestTimeout, err, string(output))
		}
		if isCosignUsageError(string(output)) {
			return nil, errors.NewPermanentf("failed to %s: %w (output: %s)", operation, err, string(output))
		}
		return nil, errors.NewTransientf("failed to %s: %w (output: %s)", operation, err, string(output))
	}

	return output, nil
}

func boolString(v bool) string {
	if v {
		return "true"
	}
	return "false"
}

// writeSyncedTempFile writes predicate bytes and fsyncs before returning the path.
// Syncing first lets dirty pages flush before cosign's RSS spike; otherwise the
// cgroup can OOM when writeback to a slow PVC has not finished.
func writeSyncedTempFile(pattern string, data []byte) (string, func(), error) {
	tmpFile, err := os.CreateTemp("", pattern)
	if err != nil {
		return "", nil, errors.NewTransientf("failed to create temp file: %w", err)
	}

	cleanup := func() {
		_ = os.Remove(tmpFile.Name())
	}

	if _, err := tmpFile.Write(data); err != nil {
		tmpFile.Close()
		cleanup()
		return "", nil, errors.NewTransientf("failed to write temp file: %w", err)
	}
	if err := tmpFile.Sync(); err != nil {
		tmpFile.Close()
		cleanup()
		return "", nil, errors.NewTransientf("failed to sync temp file: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		cleanup()
		return "", nil, errors.NewTransientf("failed to close temp file: %w", err)
	}

	return tmpFile.Name(), cleanup, nil
}

// NewSigstoreAttestor creates a new Sigstore attestor
// Note: Registry authentication should be handled separately during initialization
func NewSigstoreAttestor(config AttestationConfig, logger *slog.Logger) (*SigstoreAttestor, error) {
	if logger == nil {
		logger = slog.Default()
	}

	// Validate configuration
	if config.KeyBased.Key == "" {
		return nil, errors.NewPermanentf("attestation key is required for key-based signing")
	}

	// Decode base64 key
	keyData, err := base64.StdEncoding.DecodeString(config.KeyBased.Key)
	if err != nil {
		return nil, errors.NewPermanentf("failed to decode base64 attestation key: %w", err)
	}

	// Write key to temporary file
	tmpFile, err := os.CreateTemp("", "cosign-key-*.key")
	if err != nil {
		return nil, errors.NewPermanentf("failed to create temp key file: %w", err)
	}

	if _, err := tmpFile.Write(keyData); err != nil {
		tmpFile.Close()
		os.Remove(tmpFile.Name())
		return nil, errors.NewPermanentf("failed to write key to temp file: %w", err)
	}
	tmpFile.Close()

	// Set restrictive permissions on key file
	if err := os.Chmod(tmpFile.Name(), 0600); err != nil {
		os.Remove(tmpFile.Name())
		return nil, errors.NewPermanentf("failed to set key file permissions: %w", err)
	}

	logger.Debug("created temporary key file", "path", tmpFile.Name())

	return &SigstoreAttestor{
		keyPath:         tmpFile.Name(),
		logger:          logger,
		attestTimeout:   resolveCosignAttestTimeout(config.CommandTimeout),
		allowHTTP:       config.AllowHTTPRegistry,
		newBundleFormat: config.NewBundleFormat,
		cleanup: func() {
			os.Remove(tmpFile.Name())
		},
	}, nil
}

// AttestSBOM creates and pushes SBOM attestation using cosign CLI
func (a *SigstoreAttestor) AttestSBOM(ctx context.Context, imageRef string, sbom *scanner.SBOM) error {
	startTime := time.Now()
	a.logger.Debug("starting SBOM attestation", "image_ref", imageRef)

	if sbom == nil {
		return errors.NewPermanentf("SBOM is nil")
	}

	if len(sbom.Data) == 0 {
		return errors.NewPermanentf("SBOM data is empty")
	}

	if !json.Valid(sbom.Data) {
		return errors.NewPermanentf("SBOM data is not valid JSON")
	}

	predicatePath, cleanup, err := writeSyncedTempFile("sbom-*.json", sbom.Data)
	if err != nil {
		return err
	}
	defer cleanup()

	if err = a.attestReplacingSameKind(ctx, "attest SBOM", PredicateBOM, predicatePath, imageRef); err != nil {
		a.logger.Error("cosign SBOM attestation failed",
			"image_ref", imageRef,
			"error", err)
		return err
	}

	a.logger.Debug("SBOM attestation completed",
		"image_ref", imageRef,
		"duration", time.Since(startTime))

	return nil
}

// AttestVulnerabilities creates and pushes vulnerability attestation using cosign CLI
func (a *SigstoreAttestor) AttestVulnerabilities(ctx context.Context, imageRef string, result *scanner.ScanResult) error {
	startTime := time.Now()
	a.logger.Debug("starting vulnerability attestation", "image_ref", imageRef)

	if result == nil {
		return errors.NewPermanentf("scan result is nil")
	}

	if len(result.CosignVulnData) == 0 {
		return errors.NewPermanentf("cosign-vuln data is missing from scan result")
	}

	predicatePath, cleanup, err := writeSyncedTempFile("vuln-*.json", result.CosignVulnData)
	if err != nil {
		return err
	}
	defer cleanup()

	if err = a.attestReplacingSameKind(ctx, "attest vulnerabilities", "vuln", predicatePath, imageRef); err != nil {
		a.logger.Error("cosign vulnerability attestation failed",
			"image_ref", imageRef,
			"error", err)
		return err
	}

	a.logger.Debug("vulnerability attestation completed",
		"image_ref", imageRef,
		"duration", time.Since(startTime))

	return nil
}

// AttestVEX creates and pushes VEX attestation using cosign CLI
func (a *SigstoreAttestor) AttestVEX(ctx context.Context, imageRef string, statements []types.AppliedVEXStatement) error {
	startTime := time.Now()
	a.logger.Debug("starting VEX attestation", "image_ref", imageRef, "statement_count", len(statements))

	if len(statements) == 0 {
		a.logger.Debug("no VEX statements to attest, skipping", "image_ref", imageRef)
		return nil
	}

	// Build VEX predicate
	issued := time.Now().UTC()
	predicate := VEXPredicate{
		Metadata:  AttestationMetadata{Timestamp: issued},
		CreatedAt: issued,
	}
	for _, s := range statements {
		predicate.Statements = append(predicate.Statements, VEXStatementInfo{
			CVEID:         s.CVEID,
			State:         string(s.State),
			Justification: string(s.Justification),
			Detail:        s.Detail,
			ExpiresAt:     s.ExpiresAt,
		})
		predicate.Summary.TotalStatements++
		switch s.State {
		case types.VEXStateNotAffected:
			predicate.Summary.NotAffected++
		case types.VEXStateAffected:
			predicate.Summary.Affected++
		case types.VEXStateInTriage:
			predicate.Summary.InTriage++
		case types.VEXStateFalsePositive:
			predicate.Summary.FalsePositive++
		case types.VEXStateResolved, types.VEXStateResolvedWithPedigree:
			predicate.Summary.Resolved++
		}
	}

	// Serialize predicate to JSON
	vexJSON, err := json.MarshalIndent(predicate, "", "  ")
	if err != nil {
		return errors.NewPermanentf("failed to serialize VEX predicate: %w", err)
	}

	predicatePath, cleanup, err := writeSyncedTempFile("vex-*.json", vexJSON)
	if err != nil {
		return err
	}
	defer cleanup()

	if err = a.attestReplacingSameKind(ctx, "attest VEX", "https://cyclonedx.org/vex", predicatePath, imageRef); err != nil {
		a.logger.Error("cosign VEX attestation failed",
			"image_ref", imageRef,
			"error", err)
		return err
	}

	a.logger.Debug("VEX attestation completed",
		"image_ref", imageRef,
		"statement_count", len(statements),
		"duration", time.Since(startTime))

	return nil
}

// AttestSCAI creates and pushes SCAI attestation using cosign CLI
func (a *SigstoreAttestor) AttestSCAI(ctx context.Context, imageRef string, scai *SCAIAttestation) error {
	startTime := time.Now()
	a.logger.Debug("starting SCAI attestation", "image_ref", imageRef)

	if scai == nil {
		return errors.NewPermanentf("SCAI attestation is nil")
	}

	// Serialize SCAI to JSON
	scaiJSON, err := json.MarshalIndent(scai, "", "  ")
	if err != nil {
		return errors.NewPermanentf("failed to serialize SCAI: %w", err)
	}

	predicatePath, cleanup, err := writeSyncedTempFile("scai-*.json", scaiJSON)
	if err != nil {
		return err
	}
	defer cleanup()

	if err = a.attestReplacingSameKind(ctx, "attest SCAI", "https://in-toto.io/attestation/scai/attribute-report/v0.3", predicatePath, imageRef); err != nil {
		a.logger.Error("cosign SCAI attestation failed",
			"image_ref", imageRef,
			"error", err)
		return err
	}

	a.logger.Debug("SCAI attestation completed",
		"image_ref", imageRef,
		"duration", time.Since(startTime))

	return nil
}

// Close cleans up temporary resources
func (a *SigstoreAttestor) Close() error {
	if a.cleanup != nil {
		a.cleanup()
	}
	return nil
}
