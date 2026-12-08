package worker

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/daimoniac/suppline/internal/attestation"
	"github.com/daimoniac/suppline/internal/errors"
	"github.com/daimoniac/suppline/internal/observability"
	"github.com/daimoniac/suppline/internal/policy"
	"github.com/daimoniac/suppline/internal/policy/catalog"
	"github.com/daimoniac/suppline/internal/queue"
	"github.com/daimoniac/suppline/internal/registry"
	"github.com/daimoniac/suppline/internal/scanner"
	"github.com/daimoniac/suppline/internal/statestore"
	"github.com/daimoniac/suppline/internal/types"
)

// Pipeline orchestrates the complete scan workflow
type Pipeline struct {
	worker *ImageWorker
	logger *slog.Logger
}

// NewPipeline creates a new pipeline instance
func NewPipeline(worker *ImageWorker, logger *slog.Logger) *Pipeline {
	return &Pipeline{
		worker: worker,
		logger: logger,
	}
}

// Execute runs the complete scan workflow for a single image
func (p *Pipeline) Execute(ctx context.Context, task *queue.ScanTask) error {
	startTime := time.Now()
	imageRef := fmt.Sprintf("%s@%s", task.Repository, task.Digest)

	p.logger.Debug("starting scan workflow",
		"task_id", task.ID,
		"image_ref", imageRef,
		"is_rescan", task.IsRescan)

	// Validate dependencies
	if err := p.validateDependencies(); err != nil {
		return err
	}

	// Evidence is read when the task runs, never when it was queued, so a
	// triage decision reaches every scan that starts after it is written.
	evidence := p.resolveEvidence(task.Repository)

	// Phase 1: Scan (SBOM + Vulnerabilities)
	sbom, scanResult, scanDurations, err := p.scanPhase(ctx, task, imageRef, evidence)
	if err != nil {
		// Check if this is a MANIFEST_UNKNOWN error that requires cleanup
		if errors.IsManifestNotFound(err) {
			p.logger.Info("manifest not found, performing cleanup",
				"image_ref", imageRef,
				"digest", task.Digest)

			// Perform cleanup before returning error
			if cleanupErr := p.performManifestCleanup(ctx, task.Digest); cleanupErr != nil {
				// If cleanup fails with transient error, return cleanup error for retry
				if errors.IsTransient(cleanupErr) {
					p.logger.Error("transient cleanup error after manifest not found",
						"image_ref", imageRef,
						"digest", task.Digest,
						"cleanup_error", cleanupErr)
					return cleanupErr
				}
				// Permanent cleanup errors are already logged in performManifestCleanup
			}
		} else if !errors.IsTransient(err) {
			// Permanent scan failure – record it so the image shows up as FAILED in the UI
			p.recordScanError(ctx, task, err)
		}
		return err
	}

	// Phase 1b: Malicious-package check (never fails the scan)
	p.maliciousPhase(ctx, task, imageRef, sbom, scanResult)

	// Phase 2: Policy Evaluation
	policyDecision, err := p.policyPhase(ctx, task, imageRef, scanResult, evidence)
	if err != nil {
		return err
	}

	// Phase 3: Attestations (SBOM, Vulnerabilities, VEX, SCAI)
	attestDurations, attestResult, err := p.attestationPhase(ctx, task, imageRef, sbom, scanResult, policyDecision, evidence)
	if err != nil {
		return err
	}

	// Phase 4: Persistence
	if err := p.persistencePhase(ctx, task, scanResult, policyDecision, attestResult, startTime, evidence); err != nil {
		// Check if persistence or cleanup failed with transient error
		if errors.IsTransient(err) {
			// Return transient errors to allow retry
			return err
		}
		// Log permanent errors but don't fail - attestations and signatures are already created
		p.logger.Error("permanent error during persistence phase", "image_ref", imageRef, "error", err)
	}

	// Log completion
	totalDuration := time.Since(startTime)
	p.logCompletion(task, imageRef, startTime, scanDurations, attestDurations, attestResult, policyDecision, totalDuration)

	return nil
}

// validateDependencies ensures all required components are configured
func (p *Pipeline) validateDependencies() error {
	if p.worker.registry == nil {
		return errors.NewPermanentf("registry client is not configured")
	}
	if p.worker.scanner == nil {
		return errors.NewPermanentf("scanner is not configured")
	}
	if p.worker.policy == nil {
		return errors.NewPermanentf("policy engine is not configured")
	}
	if p.worker.attestor == nil {
		return errors.NewPermanentf("attestor is not configured")
	}
	if p.worker.stateStore == nil {
		return errors.NewPermanentf("state store is not configured")
	}
	return nil
}

// scanPhase performs SBOM generation and vulnerability scanning
func (p *Pipeline) scanPhase(ctx context.Context, task *queue.ScanTask, imageRef string, evidence catalog.Evidence) (*scanner.SBOM, *scanner.ScanResult, map[string]time.Duration, error) {
	durations := make(map[string]time.Duration)
	metrics := observability.GetMetrics()

	// Fetch image metadata with tag verification if available
	p.logger.Debug("fetching image metadata", "image_ref", imageRef)
	manifest, err := p.fetchImageMetadata(ctx, task, imageRef)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("failed to fetch image metadata: %w", err)
	}
	p.logger.Debug("image metadata fetched",
		"digest", manifest.Digest,
		"architecture", manifest.Architecture,
		"os", manifest.OS,
		"created_at", manifest.CreatedAt)

	// Generate SBOM
	sbomStart := time.Now()
	p.logger.Debug("generating SBOM", "image_ref", imageRef)
	sbom, err := p.worker.scanner.GenerateSBOM(ctx, imageRef)
	if err != nil {
		// Classify scanner errors to detect MANIFEST_UNKNOWN
		classifiedErr := errors.ClassifyRegistryError(err)
		return nil, nil, nil, fmt.Errorf("failed to generate SBOM: %w", classifiedErr)
	}
	durations["sbom"] = time.Since(sbomStart)
	p.logger.Info("SBOM generated",
		"image_ref", imageRef,
		"format", sbom.Format,
		"version", sbom.Version,
		"size_bytes", len(sbom.Data),
		"duration", durations["sbom"])

	// Scan vulnerabilities
	vulnStart := time.Now()
	p.logger.Debug("scanning vulnerabilities", "image_ref", imageRef)
	scanResult, err := p.worker.scanner.ScanVulnerabilities(ctx, imageRef, scanner.VEXSources{Repo: evidence.UseVEXRepo, OCI: evidence.UseVEXOCI})
	if err != nil {
		// Classify scanner errors to detect MANIFEST_UNKNOWN
		classifiedErr := errors.ClassifyRegistryError(err)
		return nil, nil, nil, fmt.Errorf("failed to scan vulnerabilities: %w", classifiedErr)
	}
	durations["vuln_scan"] = time.Since(vulnStart)
	p.logger.Info("vulnerability scan completed",
		"image_ref", imageRef,
		"total_vulnerabilities", len(scanResult.Vulnerabilities),
		"image_vex_suppressed", len(scanResult.ImageVEX),
		"duration", durations["vuln_scan"])

	scanResult.ImageCreatedAt = manifest.CreatedAt
	firstSeenAt, err := p.cooldownFirstSeen(ctx, task, scanResult.ScannedAt)
	if err != nil {
		// Without the clock the scan could attest a digest still in its
		// cooldown. Retry instead.
		return nil, nil, nil, errors.NewTransientf("failed to read cooldown clock for %s: %w", imageRef, err)
	}
	scanResult.FirstSeenAt = firstSeenAt

	// Record scan metrics
	metrics.ScansTotal.Inc()
	metrics.ScanDuration.Observe(durations["vuln_scan"].Seconds())

	return sbom, scanResult, durations, nil
}

// maliciousPhase matches the SBOM against known-malicious packages and
// records the image's language packages. It fails open: problems are logged
// and recorded as an unavailable check, never returned.
func (p *Pipeline) maliciousPhase(ctx context.Context, task *queue.ScanTask, imageRef string, sbom *scanner.SBOM, scanResult *scanner.ScanResult) {
	checker := p.worker.malicious
	if checker == nil {
		return
	}
	if sbom == nil || len(sbom.Data) == 0 {
		scanResult.Malicious = &types.MaliciousCheck{Status: types.MaliciousCheckUnavailable}
		p.logger.Warn("malicious-package check skipped: no SBOM", "image_ref", imageRef)
		return
	}
	check, packages, err := checker.Check(sbom.Data)
	scanResult.Malicious = check
	if err != nil {
		p.logger.Warn("malicious-package check could not read the SBOM", "image_ref", imageRef, "error", err)
		return
	}
	if store, ok := p.worker.stateStore.(packageInventoryStore); ok {
		if err := store.ReplacePackageInventory(ctx, task.Digest, packages); err != nil {
			p.logger.Warn("failed to record package inventory", "image_ref", imageRef, "error", err)
		}
	}
	if check == nil {
		return
	}
	if len(check.Findings) > 0 {
		ids := make([]string, 0, len(check.Findings))
		for _, finding := range check.Findings {
			ids = append(ids, finding.ID)
		}
		p.logger.Warn("malicious packages found",
			"image_ref", imageRef,
			"count", len(check.Findings),
			"ids", strings.Join(ids, ","))
	}
	p.logger.Debug("malicious-package check completed",
		"image_ref", imageRef,
		"status", check.Status,
		"packages", len(packages),
		"findings", len(check.Findings))
}

// policyPhase evaluates policy with VEX statements
func (p *Pipeline) policyPhase(ctx context.Context, task *queue.ScanTask, imageRef string, scanResult *scanner.ScanResult, evidence catalog.Evidence) (*policy.PolicyDecision, error) {
	// Get policy engine for this repository
	policyEngine, err := p.getPolicyEngineForRepository(task.Repository)
	if err != nil {
		return nil, errors.NewPermanentf("failed to create policy engine: %w", err)
	}

	// Evaluate policy
	p.logger.Debug("evaluating policy", "image_ref", imageRef, "vex_statements", len(evidence.VEXStatements))
	policyDecision, err := policyEngine.Evaluate(ctx, imageRef, scanResult, evidence.VEXStatements)
	if err != nil {
		return nil, errors.NewPermanentf("failed to evaluate policy: %w", err)
	}

	p.logger.Info("policy evaluation completed",
		"image_ref", imageRef,
		"passed", policyDecision.Passed,
		"reason", policyDecision.Reason)

	// Record policy metrics
	metrics := observability.GetMetrics()
	if policyDecision.Passed {
		metrics.PolicyPassed.Inc()
	}

	// Log expiring VEX statements
	for _, expiring := range policyDecision.ExpiringVEXStatements {
		p.logger.Warn("VEX statement expiring soon",
			"cve_id", expiring.CVEID,
			"state", expiring.State,
			"detail", expiring.Detail,
			"expires_at", expiring.ExpiresAt,
			"days_until_expiry", expiring.DaysUntil,
			"image_ref", imageRef)
	}

	return policyDecision, nil
}

// referrerCleaner deletes every referrer of one predicate. SigstoreAttestor implements it.
type referrerCleaner interface {
	DeleteReferrers(ctx context.Context, imageRef, predicate string) error
}

// attestationResult holds the results of attestation phase
type attestationResult struct {
	SBOMAttested bool
	VulnAttested bool
	SCAIAttested bool
	VEXAttested  bool
}

// attestationPhase creates all attestations (SBOM, vulnerabilities, VEX, SCAI).
// They are independent, so they are pushed concurrently: each cosign push
// talks to the registry, and one after the other they dominate a scan.
// An SBOM or vulnerability attestation failure fails the task; VEX and SCAI
// failures are only logged, as before.
func (p *Pipeline) attestationPhase(ctx context.Context, task *queue.ScanTask, imageRef string, sbom *scanner.SBOM, scanResult *scanner.ScanResult, policyDecision *policy.PolicyDecision, evidence catalog.Evidence) (map[string]time.Duration, *attestationResult, error) {
	durations := make(map[string]time.Duration)
	metrics := observability.GetMetrics()
	result := &attestationResult{}

	if policyDecision != nil && !policyDecision.ShouldAttest {
		p.logger.Info("skipping attestations due to policy decision",
			"image_ref", imageRef,
			"policy_status", policyDecision.Status,
			"reason", policyDecision.Reason)
		return durations, result, nil
	}

	cfg := p.worker.runningConfig()
	// An in-place repository is shared with whoever builds it, so attestations
	// suppline did not write are never swept there.
	sweep := cfg == nil || !cfg.IsInPlace(task.Repository)
	cleaner, canClean := p.worker.attestor.(referrerCleaner)

	var (
		mu       sync.Mutex
		wg       sync.WaitGroup
		sbomErr  error
		vulnErr  error
		recorded = func(kind string, started time.Time, set func()) {
			mu.Lock()
			defer mu.Unlock()
			set()
			durations[kind] = time.Since(started)
		}
	)
	run := func(fn func()) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			fn()
		}()
	}

	if cfg != nil && !cfg.CreateSBOMAttestation(task.Repository) {
		p.logger.Info("skipping SBOM attestation", "image_ref", imageRef)
		if canClean && sweep {
			run(func() {
				if err := cleaner.DeleteReferrers(ctx, imageRef, attestation.PredicateBOM); err != nil {
					p.logger.Warn("failed to delete SBOM attestations", "image_ref", imageRef, "error", err)
				}
			})
		}
	} else {
		run(func() {
			started := time.Now()
			p.logger.Debug("creating SBOM attestation", "image_ref", imageRef)
			if err := p.worker.attestor.AttestSBOM(ctx, imageRef, sbom); err != nil {
				metrics.AttestationsFailed.WithLabelValues("sbom").Inc()
				sbomErr = fmt.Errorf("failed to create SBOM attestation: %w", err)
				return
			}
			recorded("sbom_attest", started, func() { result.SBOMAttested = true })
			metrics.AttestationsCreated.WithLabelValues("sbom").Inc()
			p.logger.Info("SBOM attestation created", "image_ref", imageRef, "duration", time.Since(started))
		})
	}

	if cfg != nil && !cfg.CreateVulnerabilityAttestation(task.Repository) {
		p.logger.Info("skipping vulnerability attestation", "image_ref", imageRef)
		if canClean && sweep {
			run(func() {
				if err := cleaner.DeleteReferrers(ctx, imageRef, attestation.PredicateVuln); err != nil {
					p.logger.Warn("failed to delete vulnerability attestations", "image_ref", imageRef, "error", err)
				}
			})
		}
	} else {
		run(func() {
			started := time.Now()
			p.logger.Debug("creating vulnerability attestation", "image_ref", imageRef)
			if err := p.worker.attestor.AttestVulnerabilities(ctx, imageRef, scanResult); err != nil {
				metrics.AttestationsFailed.WithLabelValues("vulnerability").Inc()
				vulnErr = fmt.Errorf("failed to create vulnerability attestation: %w", err)
				return
			}
			recorded("vuln_attest", started, func() { result.VulnAttested = true })
			metrics.AttestationsCreated.WithLabelValues("vulnerability").Inc()
			p.logger.Info("vulnerability attestation created", "image_ref", imageRef, "duration", time.Since(started))
		})
	}

	// VEX attestation (if there are applied VEX statements)
	if policyDecision != nil && len(policyDecision.ExemptedCVEs) > 0 {
		var appliedStatements []types.AppliedVEXStatement
		statements := withImageVEX(evidence.VEXStatements, scanResult.ImageVEX)
		for _, cve := range policyDecision.ExemptedCVEs {
			for _, stmt := range statements {
				if stmt.ID == cve {
					appliedStatements = append(appliedStatements, types.AppliedVEXStatement{
						CVEID:         cve,
						State:         stmt.State,
						Justification: stmt.Justification,
						Detail:        stmt.Detail,
						ExpiresAt:     stmt.ExpiresAt,
						AppliedAt:     time.Now().Unix(),
						Source:        types.AppliedVEXSource(stmt.Source),
					})
					break
				}
			}
		}
		run(func() {
			started := time.Now()
			p.logger.Debug("creating VEX attestation", "image_ref", imageRef, "exempted_cves", len(policyDecision.ExemptedCVEs))
			if err := p.worker.attestor.AttestVEX(ctx, imageRef, appliedStatements); err != nil {
				p.logger.Error("failed to create VEX attestation", "image_ref", imageRef, "error", err)
				metrics.AttestationsFailed.WithLabelValues("vex").Inc()
				return
			}
			recorded("vex_attest", started, func() { result.VEXAttested = true })
			metrics.AttestationsCreated.WithLabelValues("vex").Inc()
			p.logger.Info("VEX attestation created", "image_ref", imageRef, "duration", time.Since(started))
		})
	}

	// SCAI attestation (optional)
	if p.worker.scaiGenerator != nil {
		run(func() {
			started := time.Now()
			p.logger.Debug("generating SCAI attestation", "image_ref", imageRef)
			scai, err := p.worker.scaiGenerator.GenerateSCAI(ctx, imageRef, scanResult, task.Repository, policyDecision)
			if err != nil {
				p.logger.Error("failed to generate SCAI attestation", "image_ref", imageRef, "error", err)
				metrics.AttestationsFailed.WithLabelValues("scai").Inc()
				return
			}
			if err := p.worker.attestor.AttestSCAI(ctx, imageRef, scai); err != nil {
				p.logger.Error("failed to attest SCAI", "image_ref", imageRef, "error", err)
				metrics.AttestationsFailed.WithLabelValues("scai").Inc()
				return
			}
			recorded("scai_attest", started, func() { result.SCAIAttested = true })
			metrics.AttestationsCreated.WithLabelValues("scai").Inc()
			p.logger.Info("SCAI attestation created", "image_ref", imageRef, "duration", time.Since(started))
		})
	} else {
		p.logger.Debug("SCAI generator not configured, skipping SCAI attestation", "image_ref", imageRef)
	}

	wg.Wait()
	if sbomErr != nil {
		return nil, nil, sbomErr
	}
	if vulnErr != nil {
		return nil, nil, vulnErr
	}
	return durations, result, nil
}

// persistencePhase records scan results to state store
func (p *Pipeline) persistencePhase(ctx context.Context, task *queue.ScanTask, scanResult *scanner.ScanResult, policyDecision *policy.PolicyDecision, attestResult *attestationResult, scannedAt time.Time, evidence catalog.Evidence) error {
	// Build scan record from workflow results
	scanRecord := buildScanRecord(task, scanResult, policyDecision, attestResult, scannedAt, withImageVEX(evidence.VEXStatements, scanResult.ImageVEX))

	// Calculate and update scan duration
	scanDuration := time.Since(scannedAt)
	updateScanRecordWithDuration(scanRecord, scanDuration)

	owns, err := p.tagNamesDigest(ctx, task)
	if err != nil {
		return fmt.Errorf("resolve tag before recording scan: %w", err)
	}
	scanRecord.RetainSuperseded = !owns

	p.logger.Debug("recording scan results", "image_ref", fmt.Sprintf("%s@%s", task.Repository, task.Digest))
	if err := p.worker.stateStore.RecordScan(ctx, scanRecord); err != nil {
		return err
	}
	p.notifyScanned(ctx, task)

	p.logger.Info("scan results recorded", "image_ref", fmt.Sprintf("%s@%s", task.Repository, task.Digest))

	// Perform cleanup of excess scans after recording (regardless of success/failure)
	if err := p.performScanCleanup(ctx, task.Digest); err != nil {
		// If cleanup fails with transient error, return error for retry
		if errors.IsTransient(err) {
			p.logger.Error("transient cleanup error after scan recording",
				"image_ref", fmt.Sprintf("%s@%s", task.Repository, task.Digest),
				"digest", task.Digest,
				"cleanup_error", err)
			return err
		}
		// Permanent cleanup errors are already logged in performScanCleanup
	}

	// Check for policy failures and alerts
	p.checkPolicyFailures(ctx, task, policyDecision)
	p.notifyPolicyFailure(ctx, task, scanResult, policyDecision)

	return nil
}

func (p *Pipeline) notifyPolicyFailure(ctx context.Context, task *queue.ScanTask, scanResult *scanner.ScanResult, policyDecision *policy.PolicyDecision) {
	if p.worker.failureNotifier == nil || policyDecision == nil || policyDecision.Status != policy.PolicyStatusFailed {
		return
	}
	notice := PolicyFailureNotice{
		Repository: task.Repository,
		Digest:     task.Digest,
		Tag:        task.Tag,
		Findings:   policyDecision.PolicyFailureFindings,
	}
	if scanResult != nil {
		notice.Vulnerabilities = scanResult.Vulnerabilities
	}
	p.worker.failureNotifier.NotifyPolicyFailure(ctx, notice)
}

// updateScanRecordWithDuration updates the scan record with calculated duration
func updateScanRecordWithDuration(scanRecord *statestore.ScanRecord, duration time.Duration) {
	scanRecord.ScanDurationMs = int(duration.Milliseconds())
}

// checkPolicyFailures logs warnings and alerts for policy failures
func (p *Pipeline) checkPolicyFailures(ctx context.Context, task *queue.ScanTask, policyDecision *policy.PolicyDecision) {
	// A pending scan did not fail: it waits for its cooldown, which the
	// policy engine already logs.
	if policyDecision.Status == policy.PolicyStatusPending {
		return
	}
	if !policyDecision.Passed {
		p.logger.Warn("image failed policy evaluation",
			"digest", task.Digest,
			"repository", task.Repository,
			"tag", task.Tag,
			"critical_vulns", policyDecision.CriticalVulnCount,
			"exempted_vulns", policyDecision.ExemptedVulnCount,
			"reason", policyDecision.Reason)
	}

	// Alert if rescan shows policy failure
	if task.IsRescan && !policyDecision.Passed {
		lastScan, err := p.worker.stateStore.GetLastScanSummary(ctx, task.Digest)
		if err == nil && lastScan != nil && lastScan.PolicyPassed {
			p.logger.Error("ALERT: previously passing image now fails policy",
				"digest", task.Digest,
				"repository", task.Repository,
				"tag", task.Tag,
				"previous_scan", lastScan.CreatedAt,
				"critical_vulns", policyDecision.CriticalVulnCount,
				"reason", policyDecision.Reason)
		}
	}
}

// logCompletion logs the final workflow completion with all durations
func (p *Pipeline) logCompletion(task *queue.ScanTask, imageRef string, startTime time.Time, scanDurations, attestDurations map[string]time.Duration, attestResult *attestationResult, policyDecision *policy.PolicyDecision, totalDuration time.Duration) {
	p.logger.Info("scan workflow completed",
		"task_id", task.ID,
		"image_ref", imageRef,
		"total_duration", totalDuration,
		"sbom_generation_duration", scanDurations["sbom"],
		"vulnerability_scan_duration", scanDurations["vuln_scan"],
		"sbom_attestation_duration", attestDurations["sbom_attest"],
		"vulnerability_attestation_duration", attestDurations["vuln_attest"],
		"vex_attestation_duration", attestDurations["vex_attest"],
		"scai_attestation_duration", attestDurations["scai_attest"],
		"scai_attested", attestResult.SCAIAttested,
		"vex_attested", attestResult.VEXAttested,
		"policy_passed", policyDecision.Passed)
}

// recordScanError persists a failed-scan record so the image appears as FAILED in the UI.
// Errors here are only logged – we don't want to change the original error being returned.
func (p *Pipeline) recordScanError(ctx context.Context, task *queue.ScanTask, scanErr error) {
	if p.worker.stateStore == nil {
		return
	}
	errRecord := buildErrorScanRecord(task, scanErr)
	owns, err := p.tagNamesDigest(ctx, task)
	if err != nil {
		p.logger.Warn("cannot resolve tag for failed scan; keeping current binding",
			"image_ref", fmt.Sprintf("%s@%s", task.Repository, task.Digest),
			"error", err)
	}
	errRecord.RetainSuperseded = !owns
	if err := p.worker.stateStore.RecordScan(ctx, errRecord); err != nil {
		p.logger.Error("failed to record scan error in state store",
			"image_ref", fmt.Sprintf("%s@%s", task.Repository, task.Digest),
			"error", err)
	}
	p.notifyScanned(ctx, task)
}

// tagNamesDigest reports whether the registry tag currently resolves to the
// scanned digest. Only then does the scan take the tag's Current tag binding;
// a held or superseded digest is recorded behind it.
func (p *Pipeline) tagNamesDigest(ctx context.Context, task *queue.ScanTask) (bool, error) {
	if task.Tag == "" {
		return false, nil
	}
	current, err := p.worker.registry.GetDigest(ctx, task.Repository, task.Tag)
	if err != nil {
		classified := errors.ClassifyRegistryError(err)
		if errors.IsManifestNotFound(classified) {
			return false, nil
		}
		return false, classified
	}
	return current == task.Digest, nil
}

func (p *Pipeline) notifyScanned(ctx context.Context, task *queue.ScanTask) {
	if p.worker.scanObserver != nil {
		p.worker.scanObserver.Scanned(ctx, task.Repository, task.Digest)
	}
}

// performManifestCleanup handles cleanup when MANIFEST_UNKNOWN errors occur
func (p *Pipeline) performManifestCleanup(ctx context.Context, digest string) error {
	// Cast to cleanup interface
	cleanupStore, ok := p.worker.stateStore.(statestore.StateStoreCleanup)
	if !ok {
		p.logger.Warn("state store does not support cleanup operations", "digest", digest)
		return nil // Not an error - just log and continue
	}

	p.logger.Info("cleaning up artifact scans due to manifest not found", "digest", digest)

	// Cleanup all scans for this artifact
	if err := cleanupStore.CleanupArtifactScans(ctx, digest); err != nil {
		// Classify cleanup error for proper retry behavior
		if errors.IsTransient(err) {
			// Transient cleanup errors should allow retry
			return fmt.Errorf("failed to cleanup artifact scans: %w", err)
		}
		// Permanent cleanup errors should be logged but not fail the pipeline
		p.logger.Error("permanent error during artifact cleanup",
			"digest", digest,
			"error", err)
		// Continue with repository cleanup despite permanent error
	} else {
		p.logger.Info("artifact cleanup completed", "digest", digest)
	}

	// Cleanup orphaned repositories after artifact cleanup
	if err := p.performRepositoryCleanup(ctx, cleanupStore); err != nil {
		// Repository cleanup errors are handled within performRepositoryCleanup
		// Transient errors are returned, permanent errors are logged
		if errors.IsTransient(err) {
			return fmt.Errorf("repository cleanup failed: %w", err)
		}
	}

	return nil
}

// performScanCleanup handles cleanup after scan recording (success or failure)
func (p *Pipeline) performScanCleanup(ctx context.Context, digest string) error {
	// Cast to cleanup interface
	cleanupStore, ok := p.worker.stateStore.(statestore.StateStoreCleanup)
	if !ok {
		p.logger.Warn("state store does not support cleanup operations", "digest", digest)
		return nil // Not an error - just log and continue
	}

	// Get the most recent scan to use as the keepScanID
	lastScan, err := p.worker.stateStore.GetLastScanSummary(ctx, digest)
	if err != nil {
		// Classify GetLastScanSummary error for proper retry behavior
		if errors.IsTransient(err) {
			return fmt.Errorf("failed to get last scan for cleanup: %w", err)
		}
		// Permanent errors should be logged but not fail the pipeline
		p.logger.Error("permanent error getting last scan for cleanup",
			"digest", digest,
			"error", err)
		return nil
	}

	p.logger.Debug("cleaning up excess scans after scan recording",
		"digest", digest,
		"keep_scan_id", lastScan.ID)

	// Cleanup excess scans, keeping only the most recent scan (maxScansToKeep = 1)
	if err := cleanupStore.CleanupExcessScans(ctx, digest, 1); err != nil {
		// Classify cleanup error for proper retry behavior
		if errors.IsTransient(err) {
			// Transient cleanup errors should allow retry
			return fmt.Errorf("failed to cleanup excess scans: %w", err)
		}
		// Permanent cleanup errors should be logged but not fail the pipeline
		p.logger.Error("permanent error during excess scan cleanup",
			"digest", digest,
			"error", err)
		// Continue with repository cleanup despite permanent error
	} else {
		p.logger.Debug("excess scan cleanup completed", "digest", digest)
	}

	// Cleanup orphaned repositories after scan cleanup
	if err := p.performRepositoryCleanup(ctx, cleanupStore); err != nil {
		// Repository cleanup errors are handled within performRepositoryCleanup
		// Transient errors are returned, permanent errors are logged
		if errors.IsTransient(err) {
			return fmt.Errorf("repository cleanup failed: %w", err)
		}
	}

	return nil
}

// performRepositoryCleanup handles cleanup of orphaned repositories
func (p *Pipeline) performRepositoryCleanup(ctx context.Context, cleanupStore statestore.StateStoreCleanup) error {
	p.logger.Debug("cleaning up orphaned repositories")

	deletedRepos, err := cleanupStore.CleanupOrphanedRepositories(ctx)
	if err != nil {
		// Classify cleanup errors appropriately
		if errors.IsTransient(err) {
			// Return transient errors to allow retry
			return fmt.Errorf("transient error during repository cleanup: %w", err)
		}
		// Log permanent errors but don't fail the pipeline
		p.logger.Error("permanent error during repository cleanup", "error", err)
		return nil
	}

	if len(deletedRepos) > 0 {
		p.logger.Info("orphaned repositories cleaned up",
			"deleted_count", len(deletedRepos),
			"repositories", deletedRepos)
	} else {
		p.logger.Debug("no orphaned repositories found")
	}

	return nil
}

// fetchImageMetadata retrieves image metadata and reconciles stored tags for the digest.
// Digest availability is authoritative: a missing digest still triggers full cleanup.
// Individual tags that were deleted or retargeted are pruned without removing sibling tags.
func (p *Pipeline) fetchImageMetadata(ctx context.Context, task *queue.ScanTask, imageRef string) (*registry.Manifest, error) {
	repo := extractRepository(imageRef)
	digest := extractDigest(imageRef)

	p.logger.Debug("fetching image metadata by digest",
		"image_ref", imageRef,
		"digest", digest)

	manifest, err := p.worker.registry.GetManifest(ctx, repo, digest)
	if err != nil {
		return nil, errors.ClassifyRegistryError(err)
	}

	if err := p.reconcileStoredTags(ctx, task, repo, digest); err != nil {
		return nil, err
	}

	return manifest, nil
}

// reconcileStoredTags removes stored tag bindings whose tag is gone from the
// registry, and retargets the scan task to a still-valid tag when needed.
// A tag that still exists but names another digest keeps this binding: the
// digest is held by the tag runway or superseded while a cluster runs it, and
// the state store prunes it once neither applies.
func (p *Pipeline) reconcileStoredTags(ctx context.Context, task *queue.ScanTask, repository, digest string) error {
	tagStore, ok := p.worker.stateStore.(interface {
		GetTagsForDigest(ctx context.Context, digest string) ([]statestore.TagRef, error)
	})
	if !ok {
		return nil
	}
	cleanupStore, ok := p.worker.stateStore.(statestore.StateStoreCleanup)
	if !ok {
		p.logger.Warn("state store does not support tag cleanup during reconciliation",
			"repository", repository,
			"digest", digest)
		return nil
	}

	storedTags, err := tagStore.GetTagsForDigest(ctx, digest)
	if err != nil {
		if errors.IsTransient(err) {
			return fmt.Errorf("failed to load stored tags for reconciliation: %w", err)
		}
		p.logger.Warn("permanent error loading stored tags for reconciliation",
			"repository", repository,
			"digest", digest,
			"error", err)
		return nil
	}

	var repoTags []string
	for _, ref := range storedTags {
		if ref.Repository == repository && ref.Tag != "" {
			repoTags = append(repoTags, ref.Tag)
		}
	}

	liveTagSet := map[string]struct{}{}
	if len(repoTags) > 0 {
		liveTags, listErr := p.worker.registry.ListTags(ctx, repository)
		if listErr != nil {
			classified := errors.ClassifyRegistryError(listErr)
			if errors.IsTransient(classified) {
				return fmt.Errorf("failed to list registry tags for reconciliation: %w", classified)
			}
			p.logger.Warn("permanent error listing registry tags for reconciliation",
				"repository", repository,
				"digest", digest,
				"error", classified)
			return nil
		}
		for _, tag := range liveTags {
			liveTagSet[tag] = struct{}{}
		}
	}

	validTags := make(map[string]struct{}, len(repoTags))
	for _, tag := range repoTags {
		stale, checkErr := p.isStoredTagStale(ctx, repository, digest, tag, liveTagSet)
		if checkErr != nil {
			return checkErr
		}
		if stale {
			// A cluster still running the digest under a tag the registry
			// lost keeps the binding: the scan renews its attestation.
			inUse, err := p.digestInUse(ctx, repository, digest)
			if err != nil {
				return err
			}
			stale = !inUse
		}
		if !stale {
			validTags[tag] = struct{}{}
			continue
		}

		p.logger.Info("removing stale tag binding for digest",
			"repository", repository,
			"digest", digest,
			"tag", tag)
		if cleanupErr := cleanupStore.CleanupArtifactTag(ctx, repository, digest, tag); cleanupErr != nil {
			if errors.IsTransient(cleanupErr) {
				return fmt.Errorf("failed to cleanup stale tag %s: %w", tag, cleanupErr)
			}
			p.logger.Error("permanent error cleaning up stale tag",
				"repository", repository,
				"digest", digest,
				"tag", tag,
				"error", cleanupErr)
		}
	}

	return p.retargetTaskTag(ctx, task, repository, digest, validTags)
}

// digestInUse reports whether cluster inventory runs repository@digest.
func (p *Pipeline) digestInUse(ctx context.Context, repository, digest string) (bool, error) {
	checker, ok := p.worker.stateStore.(interface {
		DigestInUse(ctx context.Context, repository, digest string) (bool, error)
	})
	if !ok {
		return false, nil
	}
	used, err := checker.DigestInUse(ctx, repository, digest)
	if err != nil {
		return false, fmt.Errorf("failed to check cluster use of digest: %w", err)
	}
	return used, nil
}

func (p *Pipeline) isHeld(repository, digest string) bool {
	if p.worker.heldDigests == nil {
		return false
	}
	return slices.Contains(p.worker.heldDigests(repository), digest)
}

func (p *Pipeline) isStoredTagStale(ctx context.Context, repository, digest, tag string, liveTagSet map[string]struct{}) (bool, error) {
	if _, exists := liveTagSet[tag]; !exists {
		return true, nil
	}

	_, err := p.worker.registry.GetDigest(ctx, repository, tag)
	if err != nil {
		classified := errors.ClassifyRegistryError(err)
		if errors.IsManifestNotFound(classified) {
			return true, nil
		}
		if errors.IsTransient(classified) {
			return false, fmt.Errorf("failed to resolve digest for tag %s during reconciliation: %w", tag, classified)
		}
		p.logger.Warn("permanent error resolving tag digest during reconciliation; leaving tag in place",
			"repository", repository,
			"digest", digest,
			"tag", tag,
			"error", classified)
	}
	return false, nil
}

func (p *Pipeline) retargetTaskTag(ctx context.Context, task *queue.ScanTask, repository, digest string, validStoredTags map[string]struct{}) error {
	if task.Tag == "latest" {
		return nil
	}

	if task.Tag != "" {
		if _, ok := validStoredTags[task.Tag]; ok {
			return nil
		}

		// The task tag may be new (not yet stored) or may have just been pruned.
		// A live tag keeps the task even when it names another digest: the
		// runway holds this digest for it, and RecordScan stays behind the
		// tag's current binding.
		_, err := p.worker.registry.GetDigest(ctx, repository, task.Tag)
		if err == nil {
			return nil
		}
		classified := errors.ClassifyRegistryError(err)
		if errors.IsTransient(classified) {
			return fmt.Errorf("failed to verify task tag during retarget: %w", classified)
		}
		// A Held digest of a new tag: the runway creates the tag once the
		// digest is attested, so the scan keeps it.
		if p.isHeld(repository, digest) {
			return nil
		}
		// A cluster runs the digest under this tag, for example a digest a
		// Helm chart pins that was never this tag's head here. The scan
		// records it under the cluster's tag so it gets attested.
		if len(validStoredTags) == 0 {
			inUse, err := p.digestInUse(ctx, repository, digest)
			if err != nil {
				return err
			}
			if inUse {
				return nil
			}
		}
	}

	replacement := pickReplacementTag(validStoredTags)
	if replacement == "" {
		// No live tags remain for this digest. Clean DB state instead of recording an
		// untagged artifact (tag="") which would pollute repository listings.
		p.logger.Info("no live tags remain for digest; cleaning up artifact scans",
			"repository", repository,
			"digest", digest,
			"old_tag", task.Tag)
		if cleanupStore, ok := p.worker.stateStore.(statestore.StateStoreCleanup); ok {
			if cleanupErr := cleanupStore.CleanupArtifactScans(ctx, digest); cleanupErr != nil {
				if errors.IsTransient(cleanupErr) {
					return fmt.Errorf("failed to cleanup digest with no live tags: %w", cleanupErr)
				}
				p.logger.Error("permanent error cleaning digest with no live tags",
					"repository", repository,
					"digest", digest,
					"error", cleanupErr)
			}
		}
		return errors.NewManifestNotFoundf("no live tags for digest %s in repository %s", digest, repository)
	}

	if task.Tag != replacement {
		p.logger.Info("scan task tag no longer points at digest; retargeting",
			"repository", repository,
			"digest", digest,
			"old_tag", task.Tag,
			"new_tag", replacement)
		task.Tag = replacement
	}
	return nil
}

func pickReplacementTag(validStoredTags map[string]struct{}) string {
	replacement := ""
	for tag := range validStoredTags {
		if replacement == "" || tag < replacement {
			replacement = tag
		}
	}
	return replacement
}

// resolveEvidence returns the repository's exemption evidence as configured now.
func (p *Pipeline) resolveEvidence(repository string) catalog.Evidence {
	if p.worker.policyCatalog == nil {
		return catalog.Evidence{}
	}
	return p.worker.policyCatalog.ResolveEvidence(repository)
}

// getPolicyEngineForRepository returns a policy engine for the given repository
func (p *Pipeline) getPolicyEngineForRepository(repository string) (policy.PolicyEngine, error) {
	if p.worker.policyCatalog == nil {
		return p.worker.policy, nil
	}

	policyConfig, err := p.worker.policyCatalog.ResolvePolicy(repository)
	if err != nil {
		return nil, errors.NewPermanentf("failed to resolve policy for %s: %w", repository, err)
	}

	// If the policy is the implicit default and no cooldown is configured, use
	// the worker's engine, which is built from the default policy with the same
	// malicious-package gate setting. A catalog that resolves an empty
	// expression (as a test one does) lands here too.
	usesDefault := policyConfig.Expression == "" || (policy.IsDefaultExpression(policyConfig.Expression) && policyConfig.FailureMessage == policy.DefaultFailureMessage)
	if usesDefault && policyConfig.Cooldown <= 0 {
		return p.worker.policy, nil
	}

	p.logger.Debug("using repository-specific policy",
		"repository", repository,
		"expression", policyConfig.Expression)

	// Create a new policy engine with the repository-specific config
	return policy.NewEngine(p.logger, policyConfig, policy.WithMaliciousGate(p.worker.maliciousGate), policy.WithKEV(p.worker.kev))
}

// cooldownFirstSeen returns when the cooldown of task's digest started, or nil
// when none runs. The runway's clock covers mirrored repositories. Without it,
// the cooldown counts from the artifact's first scan, which starts now when
// the digest was never scanned. A Cooldown release stops either clock.
func (p *Pipeline) cooldownFirstSeen(ctx context.Context, task *queue.ScanTask, scannedAt time.Time) (*time.Time, error) {
	// In-place repositories have no cooldown and no runway; asking the runway
	// would list hold tags in a registry suppline does not own.
	if cfg := p.worker.runningConfig(); cfg != nil && cfg.IsInPlace(task.Repository) {
		return nil, nil
	}
	if p.worker.cooldownClock != nil {
		return p.worker.cooldownClock.FirstSeen(ctx, task.Repository, task.Digest)
	}
	if current := p.worker.currentConfig; current != nil {
		if cfg := current(); cfg != nil && cfg.CooldownReleased(task.Repository, task.Digest) {
			return nil, nil
		}
	}
	metadataStore, ok := p.worker.stateStore.(statestore.ArtifactMetadataStore)
	if !ok {
		return nil, nil
	}
	firstSeenAt, err := metadataStore.GetArtifactFirstSeen(ctx, task.Digest, task.Repository, task.Tag)
	if err != nil {
		return nil, err
	}
	if firstSeenAt == nil {
		if scannedAt.IsZero() {
			scannedAt = time.Now().UTC()
		}
		firstSeenAt = &scannedAt
	}
	return firstSeenAt, nil
}
