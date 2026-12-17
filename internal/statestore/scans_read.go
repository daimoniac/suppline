package statestore

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"

	"github.com/daimoniac/suppline/internal/errors"
	"github.com/daimoniac/suppline/internal/types"
	"github.com/daimoniac/suppline/internal/vulnurl"
)

func (s *Store) GetLastScan(ctx context.Context, digest string) (*ScanRecord, error) {
	return s.getLastScan(ctx, digest, "", true)
}

// GetLastScanSummary is GetLastScan without findings.
func (s *Store) GetLastScanSummary(ctx context.Context, digest string) (*ScanRecord, error) {
	return s.getLastScan(ctx, digest, "", false)
}

// GetLastRepositoryScan returns the newest scan of digest stored under repository.
func (s *Store) GetLastRepositoryScan(ctx context.Context, repository, digest string) (*ScanRecord, error) {
	if repository == "" {
		return nil, errors.NewPermanentf("repository is required")
	}
	if digest == "" {
		return nil, errors.NewPermanentf("digest is required")
	}
	return s.getLastScan(ctx, digest, repository, true)
}

// GetLastRepositoryScanSummary returns the same scan as GetLastRepositoryScan
// without its findings. Vulnerabilities stays nil; counts, policy outcome,
// attestation flags and applied VEX statements are set.
func (s *Store) GetLastRepositoryScanSummary(ctx context.Context, repository, digest string) (*ScanRecord, error) {
	if repository == "" {
		return nil, errors.NewPermanentf("repository is required")
	}
	if digest == "" {
		return nil, errors.NewPermanentf("digest is required")
	}
	return s.getLastScan(ctx, digest, repository, false)
}

func (s *Store) getLastScan(ctx context.Context, digest, repository string, withFindings bool) (*ScanRecord, error) {
	var record ScanRecord
	var vexJSON sql.NullString
	var failureFindingsJSON sql.NullString
	var maliciousJSON sql.NullString

	query := `
		SELECT sr.id, sr.artifact_id, sr.scan_duration_ms,
			sr.critical_vuln_count, sr.high_vuln_count, sr.medium_vuln_count, sr.low_vuln_count,
			sr.policy_passed, sr.policy_status, sr.policy_reason, sr.policy_failure_findings_json, sr.release_age_seconds, sr.minimum_release_age_seconds, sr.release_age_source,
			sr.sbom_attested, sr.vuln_attested, sr.scai_attested, COALESCE(sr.vex_attested, FALSE), sr.error_message, sr.created_at,
			COALESCE(a.image_created_at, 0) as image_created_at,
			a.digest, a.tag, r.name,
			sr.vex_statements_json, sr.malicious_check_json, sr.os_eosl
		FROM scan_records sr
		JOIN artifacts a ON sr.artifact_id = a.id
		JOIN repositories r ON a.repository_id = r.id
		WHERE a.digest = ?`
	args := []any{digest}
	if repository != "" {
		query += ` AND r.name = ?`
		args = append(args, repository)
	}
	query += `
		ORDER BY sr.created_at DESC, sr.id DESC
		LIMIT 1`

	err := s.db.QueryRowContext(ctx, query, args...).Scan(
		&record.ID, &record.ArtifactID, &record.ScanDurationMs,
		&record.CriticalVulnCount, &record.HighVulnCount, &record.MediumVulnCount, &record.LowVulnCount,
		&record.PolicyPassed, &record.PolicyStatus, &record.PolicyReason, &failureFindingsJSON, &record.ReleaseAgeSeconds, &record.MinimumReleaseAgeSeconds, &record.ReleaseAgeSource,
		&record.SBOMAttested, &record.VulnAttested, &record.SCAIAttested, &record.VEXAttested, &record.ErrorMessage, &record.CreatedAt,
		&record.ImageCreatedAt,
		&record.Digest, &record.Tag, &record.Repository,
		&vexJSON, &maliciousJSON, &record.OSEndOfLife,
	)
	if err == sql.ErrNoRows {
		return nil, ErrScanNotFound
	}
	if err != nil {
		return nil, errors.NewTransientf("failed to query scan record: %w", err)
	}

	if withFindings {
		vulns, err := s.loadVulnerabilitiesByScan(ctx, record.ID)
		if err != nil {
			return nil, err
		}
		record.Vulnerabilities = vulns
	}

	if err := applyStoredExemptions(&record, vexJSON); err != nil {
		return nil, err
	}
	if err := applyStoredPolicyFailureFindings(&record, failureFindingsJSON); err != nil {
		return nil, err
	}
	if err := applyStoredMaliciousCheck(&record, maliciousJSON); err != nil {
		return nil, err
	}

	return &record, nil
}

// GetArtifactFirstSeen returns when the artifact was first observed for the given repository and digest.
func (s *Store) GetArtifactFirstSeen(ctx context.Context, digest, repository, tag string) (*time.Time, error) {
	var firstSeen sql.NullInt64

	err := s.db.QueryRowContext(ctx, `
		SELECT a.first_seen
		FROM artifacts a
		JOIN repositories r ON a.repository_id = r.id
		WHERE a.digest = ? AND r.name = ?
		ORDER BY a.first_seen ASC
		LIMIT 1
	`, digest, repository).Scan(&firstSeen)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, errors.NewTransientf("failed to query artifact first_seen: %w", err)
	}

	if !firstSeen.Valid || firstSeen.Int64 <= 0 {
		return nil, nil
	}

	ts := time.Unix(firstSeen.Int64, 0).UTC()
	return &ts, nil
}

// ListDueForRescan returns digests that need rescanning
// Returns artifacts where next_scan_at is in the past (due for rescan now)
// Uses DISTINCT to avoid scanning the same digest multiple times when multiple tags point to it
func (s *Store) ListDueForRescan(ctx context.Context, interval time.Duration) ([]string, error) {
	nowUnix := time.Now().Unix()

	rows, err := s.db.QueryContext(ctx, `
		SELECT DISTINCT digest
		FROM artifacts
		WHERE last_scan_id IS NOT NULL AND next_scan_at < ?
		ORDER BY digest ASC
	`, nowUnix)
	if err != nil {
		return nil, errors.NewTransientf("failed to query due for rescan: %w", err)
	}
	defer rows.Close()

	var digests []string
	for rows.Next() {
		var digest string
		if err := rows.Scan(&digest); err != nil {
			return nil, errors.NewTransientf("failed to scan digest: %w", err)
		}
		digests = append(digests, digest)
	}

	if err := rows.Err(); err != nil {
		return nil, errors.NewTransientf("error iterating rows: %w", err)
	}

	return digests, nil
}

// CountDueForRescan returns how many distinct current digests are due for rescan
// because their last scan is older than olderThan (same basis as the watcher).
func (s *Store) CountDueForRescan(ctx context.Context, olderThan time.Duration) (int, error) {
	if olderThan <= 0 {
		olderThan = 7 * 24 * time.Hour
	}
	cutoffUnix := time.Now().UTC().Add(-olderThan).Unix()

	var count int
	err := s.db.QueryRowContext(ctx, `
		SELECT COUNT(DISTINCT a.digest)
		FROM artifacts a
		JOIN scan_records sr ON a.last_scan_id = sr.id
	`+currentArtifactTagBindingJoin+`
		WHERE sr.created_at < ?
	`, cutoffUnix).Scan(&count)
	if err != nil {
		return 0, errors.NewTransientf("failed to count due for rescan: %w", err)
	}
	return count, nil
}

// ListDueForRescanArtifacts returns the current artifacts counted by CountDueForRescan,
// carrying the repository and tag needed to enqueue a scan. Records are deduplicated by
// digest, annotated with runtime usage, and ordered oldest scan first.
func (s *Store) ListDueForRescanArtifacts(ctx context.Context, olderThan time.Duration) ([]*ScanRecord, error) {
	if olderThan <= 0 {
		olderThan = 7 * 24 * time.Hour
	}
	cutoffUnix := time.Now().UTC().Add(-olderThan).Unix()

	rows, err := s.db.QueryContext(ctx, `
		SELECT a.digest, COALESCE(a.tag, ''), r.name, sr.created_at
		FROM artifacts a
		JOIN scan_records sr ON a.last_scan_id = sr.id
		JOIN repositories r ON a.repository_id = r.id
	`+currentArtifactTagBindingJoin+`
		WHERE sr.created_at < ? AND a.digest != ''
		ORDER BY sr.created_at ASC, a.digest ASC
	`, cutoffUnix)
	if err != nil {
		return nil, errors.NewTransientf("failed to query artifacts due for rescan: %w", err)
	}
	defer rows.Close()

	records := make([]*ScanRecord, 0)
	seenDigests := make(map[string]struct{})
	for rows.Next() {
		var record ScanRecord
		if err := rows.Scan(&record.Digest, &record.Tag, &record.Repository, &record.CreatedAt); err != nil {
			return nil, errors.NewTransientf("failed to scan due for rescan row: %w", err)
		}
		if _, duplicate := seenDigests[record.Digest]; duplicate {
			continue
		}
		seenDigests[record.Digest] = struct{}{}
		records = append(records, &record)
	}

	if err := rows.Err(); err != nil {
		return nil, errors.NewTransientf("error iterating due for rescan rows: %w", err)
	}

	if err := s.annotateScanRecordsWithRuntimeUsage(ctx, records); err != nil {
		return nil, err
	}

	return records, nil
}

// CountCurrentDigests returns distinct digests among current latest-per-tag artifacts
// and how many are in runtime use. Usage matching goes through getRuntimeUsageForScans so
// the count includes the repository+tag fallback and matches the in_use list filters.
func (s *Store) CountCurrentDigests(ctx context.Context) (total int, inUse int, err error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT DISTINCT a.digest, COALESCE(a.tag, ''), r.name
		FROM artifacts a
		JOIN repositories r ON a.repository_id = r.id
	`+currentArtifactTagBindingJoin+`
		WHERE a.last_scan_id IS NOT NULL
		  AND a.digest != ''
	`)
	if err != nil {
		return 0, 0, errors.NewTransientf("failed to query current digests: %w", err)
	}
	defer rows.Close()

	lookups := make([]runtimeLookupInput, 0)
	digests := make(map[string]struct{})
	for rows.Next() {
		var digest, tag, repository string
		if err := rows.Scan(&digest, &tag, &repository); err != nil {
			return 0, 0, errors.NewTransientf("failed to scan current digest row: %w", err)
		}
		digests[digest] = struct{}{}
		lookups = append(lookups, runtimeLookupInput{
			Digest:     digest,
			Repository: repository,
			Tag:        tag,
		})
	}
	if err := rows.Err(); err != nil {
		return 0, 0, errors.NewTransientf("error iterating current digest rows: %w", err)
	}

	usageByDigest, err := s.getRuntimeUsageForScans(ctx, lookups)
	if err != nil {
		return 0, 0, err
	}

	for digest := range digests {
		if usage, ok := usageByDigest[digest]; ok && usage.RuntimeUsed {
			inUse++
		}
	}

	return len(digests), inUse, nil
}

// GetFailedArtifacts returns all artifacts whose most recent scan failed policy evaluation
func (s *Store) GetFailedArtifacts(ctx context.Context) ([]*ScanRecord, error) {
	records, err := s.queryFailedArtifacts(ctx)
	if err != nil {
		return nil, err
	}

	if err := s.annotateScanRecordsWithRuntimeUsage(ctx, records); err != nil {
		return nil, err
	}

	return records, nil
}

// ListRunningPolicyFailures returns the artifacts whose latest scan failed or is
// pending policy and whose digest a cluster runs. A digest the tag has moved off
// is included, marked Superseded with the tag's CurrentDigest. This is the set
// behind the runtime policy outcome counts (suppline_policy_failed_current{source="runtime"}).
func (s *Store) ListRunningPolicyFailures(ctx context.Context) ([]*ScanRecord, error) {
	records, err := s.queryFailedArtifacts(ctx)
	if err != nil {
		return nil, err
	}
	if err := s.annotateRunningDigests(ctx, records); err != nil {
		return nil, err
	}

	running := make([]*ScanRecord, 0)
	for _, record := range records {
		if record.RuntimeUsed {
			running = append(running, record)
		}
	}
	return running, nil
}

func (s *Store) queryFailedArtifacts(ctx context.Context) ([]*ScanRecord, error) {
	query := `
		SELECT sr.id, sr.artifact_id, sr.scan_duration_ms,
			sr.critical_vuln_count, sr.high_vuln_count, sr.medium_vuln_count, sr.low_vuln_count,
			sr.policy_passed, sr.policy_status, sr.policy_reason, sr.policy_failure_findings_json, sr.release_age_seconds, sr.minimum_release_age_seconds, sr.release_age_source,
			sr.sbom_attested, sr.vuln_attested, sr.scai_attested, sr.error_message, sr.created_at,
			COALESCE(a.image_created_at, 0) as image_created_at,
			a.digest, a.tag, r.name,
			COALESCE(current_binding.digest, '')
		FROM scan_records sr
		JOIN artifacts a ON sr.artifact_id = a.id
		JOIN repositories r ON a.repository_id = r.id
		LEFT JOIN (
			SELECT a2.repository_id, a2.tag, MAX(a2.id) AS max_id
			FROM artifacts a2
			WHERE a2.superseded = 0
			GROUP BY a2.repository_id, a2.tag
		) latest ON a.repository_id = latest.repository_id
			AND a.tag IS NOT DISTINCT FROM latest.tag
		LEFT JOIN artifacts current_binding ON current_binding.id = latest.max_id
		WHERE sr.id = a.last_scan_id
			AND NOT sr.policy_passed
		ORDER BY sr.created_at DESC
	`

	rows, err := s.db.QueryContext(ctx, query)
	if err != nil {
		return nil, errors.NewTransientf("failed to query failed artifacts: %w", err)
	}
	defer rows.Close()

	records := make([]*ScanRecord, 0)
	for rows.Next() {
		var record ScanRecord
		var failureFindingsJSON sql.NullString
		var currentDigest string

		err := rows.Scan(
			&record.ID, &record.ArtifactID, &record.ScanDurationMs,
			&record.CriticalVulnCount, &record.HighVulnCount, &record.MediumVulnCount, &record.LowVulnCount,
			&record.PolicyPassed, &record.PolicyStatus, &record.PolicyReason, &failureFindingsJSON, &record.ReleaseAgeSeconds, &record.MinimumReleaseAgeSeconds, &record.ReleaseAgeSource,
			&record.SBOMAttested, &record.VulnAttested, &record.SCAIAttested, &record.ErrorMessage, &record.CreatedAt,
			&record.ImageCreatedAt,
			&record.Digest, &record.Tag, &record.Repository,
			&currentDigest,
		)
		if err != nil {
			return nil, errors.NewTransientf("failed to scan row: %w", err)
		}
		if err := applyStoredPolicyFailureFindings(&record, failureFindingsJSON); err != nil {
			return nil, err
		}
		if currentDigest != "" && currentDigest != record.Digest {
			record.Superseded = true
			record.CurrentDigest = currentDigest
		}

		records = append(records, &record)
	}

	if err := rows.Err(); err != nil {
		return nil, errors.NewTransientf("error iterating rows: %w", err)
	}

	return records, nil
}

// GetPolicyOutcomeSummary returns current failed and pending policy outcomes grouped by
// registry presence, runtime use, and runtime use plus cluster-wide newer semver tags.
// Runtime use is the ListRunningPolicyFailures definition, so the runtime counts and
// that list always agree.
func (s *Store) GetPolicyOutcomeSummary(ctx context.Context) (PolicyOutcomeSummary, error) {
	records, err := s.queryFailedArtifacts(ctx)
	if err != nil {
		return PolicyOutcomeSummary{}, err
	}
	if err := s.annotateRunningDigests(ctx, records); err != nil {
		return PolicyOutcomeSummary{}, err
	}

	repositories := make([]string, 0, len(records))
	seenRepositories := make(map[string]struct{}, len(records))
	for _, record := range records {
		repository := strings.TrimSpace(record.Repository)
		if repository == "" {
			continue
		}
		if _, seen := seenRepositories[repository]; seen {
			continue
		}
		seenRepositories[repository] = struct{}{}
		repositories = append(repositories, repository)
	}

	// This floor intentionally comes from the complete cluster inventory. Batch list
	// filtering computes its floor only from the batch's annotated scan rows.
	minInUseTagByRepository, err := s.getMinInUseImageTagByRepositories(ctx, repositories)
	if err != nil {
		return PolicyOutcomeSummary{}, err
	}

	var summary PolicyOutcomeSummary
	for _, record := range records {
		counts := &summary.Failed
		if record.PolicyStatus == "pending" {
			counts = &summary.Pending
		}
		counts.All++
		if record.RuntimeUsed {
			counts.Runtime++
		}
		if matchesInUseOrNewer(record.RuntimeUsed, record.Repository, record.Tag, minInUseTagByRepository) {
			counts.RuntimeAndNewer++
		}
	}

	return summary, nil
}

// GetScanHistory returns scan history for a digest with full details
func (s *Store) GetScanHistory(ctx context.Context, digest string, limit int) ([]*ScanRecord, error) {
	query := `
		SELECT sr.id, sr.artifact_id, sr.scan_duration_ms,
			sr.critical_vuln_count, sr.high_vuln_count, sr.medium_vuln_count, sr.low_vuln_count,
			sr.policy_passed, sr.policy_status, sr.policy_reason, sr.policy_failure_findings_json, sr.release_age_seconds, sr.minimum_release_age_seconds, sr.release_age_source,
			sr.sbom_attested, sr.vuln_attested, sr.scai_attested, COALESCE(sr.vex_attested, FALSE), sr.error_message, sr.created_at,
			COALESCE(a.image_created_at, 0) as image_created_at,
			a.digest, a.tag, r.name,
			sr.vex_statements_json, sr.os_eosl
		FROM scan_records sr
		JOIN artifacts a ON sr.artifact_id = a.id
		JOIN repositories r ON a.repository_id = r.id
		WHERE a.digest = ?
		ORDER BY sr.created_at DESC
	`
	if limit > 0 {
		query += fmt.Sprintf(" LIMIT %d", limit)
	}

	rows, err := s.db.QueryContext(ctx, query, digest)
	if err != nil {
		return nil, errors.NewTransientf("failed to query scan history: %w", err)
	}
	defer rows.Close()

	var records []*ScanRecord
	for rows.Next() {
		var record ScanRecord
		var vexJSON sql.NullString
		var failureFindingsJSON sql.NullString

		err := rows.Scan(
			&record.ID, &record.ArtifactID, &record.ScanDurationMs,
			&record.CriticalVulnCount, &record.HighVulnCount, &record.MediumVulnCount, &record.LowVulnCount,
			&record.PolicyPassed, &record.PolicyStatus, &record.PolicyReason, &failureFindingsJSON, &record.ReleaseAgeSeconds, &record.MinimumReleaseAgeSeconds, &record.ReleaseAgeSource,
			&record.SBOMAttested, &record.VulnAttested, &record.SCAIAttested, &record.VEXAttested, &record.ErrorMessage, &record.CreatedAt,
			&record.ImageCreatedAt,
			&record.Digest, &record.Tag, &record.Repository,
			&vexJSON, &record.OSEndOfLife,
		)
		if err != nil {
			return nil, errors.NewTransientf("failed to scan row: %w", err)
		}

		// Load vulnerabilities for this scan
		vulns, err := s.loadVulnerabilitiesByScan(ctx, record.ID)
		if err != nil {
			return nil, err
		}
		record.Vulnerabilities = vulns

		if err := applyStoredExemptions(&record, vexJSON); err != nil {
			return nil, err
		}
		if err := applyStoredPolicyFailureFindings(&record, failureFindingsJSON); err != nil {
			return nil, err
		}

		records = append(records, &record)
	}

	if err := rows.Err(); err != nil {
		return nil, errors.NewTransientf("error iterating rows: %w", err)
	}

	return records, nil
}

// GetTagsForDigest returns all repository+tag combinations that point to the given digest
func (s *Store) GetTagsForDigest(ctx context.Context, digest string) ([]TagRef, error) {
	query := `
		SELECT r.name, a.tag, a.last_seen
		FROM artifacts a
		JOIN repositories r ON a.repository_id = r.id
		WHERE a.digest = ?
		ORDER BY r.name ASC, a.tag ASC
	`

	rows, err := s.db.QueryContext(ctx, query, digest)
	if err != nil {
		return nil, errors.NewTransientf("failed to query tags for digest: %w", err)
	}
	defer rows.Close()

	var tags []TagRef
	for rows.Next() {
		var tag TagRef
		if err := rows.Scan(&tag.Repository, &tag.Tag, &tag.LastSeen); err != nil {
			return nil, errors.NewTransientf("failed to scan tag row: %w", err)
		}
		tags = append(tags, tag)
	}

	if err := rows.Err(); err != nil {
		return nil, errors.NewTransientf("error iterating tag rows: %w", err)
	}

	return tags, nil
}

// LoadVulnerabilitiesByScanIDs returns the findings of many scans in a few
// queries. A scan with no findings is absent from the map.
func (s *Store) LoadVulnerabilitiesByScanIDs(ctx context.Context, scanIDs []int64) (map[int64][]types.VulnerabilityRecord, error) {
	out := make(map[int64][]types.VulnerabilityRecord)
	const chunkSize = 400
	for start := 0; start < len(scanIDs); start += chunkSize {
		end := start + chunkSize
		if end > len(scanIDs) {
			end = len(scanIDs)
		}
		if err := s.loadVulnerabilityChunk(ctx, scanIDs[start:end], out); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// CVEsInScans returns, for each scan in scanIDs that has a finding for one
// of cveIDs, which of those CVEs it has. Scans with none are absent. It lets
// a caller load full findings only for the scans a set of CVEs can affect.
func (s *Store) CVEsInScans(ctx context.Context, scanIDs []int64, cveIDs []string) (map[int64][]string, error) {
	out := make(map[int64][]string)
	if len(scanIDs) == 0 || len(cveIDs) == 0 {
		return out, nil
	}
	const scanChunk, cveChunk = 400, 5000
	for scanStart := 0; scanStart < len(scanIDs); scanStart += scanChunk {
		scans := scanIDs[scanStart:min(scanStart+scanChunk, len(scanIDs))]
		for cveStart := 0; cveStart < len(cveIDs); cveStart += cveChunk {
			cves := cveIDs[cveStart:min(cveStart+cveChunk, len(cveIDs))]
			args := make([]any, 0, len(scans)+len(cves))
			for _, id := range scans {
				args = append(args, id)
			}
			for _, id := range cves {
				args = append(args, id)
			}
			rows, err := s.db.QueryContext(ctx, `
				SELECT DISTINCT f.scan_record_id, f.cve_id
				FROM scan_findings f
				WHERE f.scan_record_id IN (`+strings.TrimSuffix(strings.Repeat("?,", len(scans)), ",")+`)
				AND f.cve_id IN (`+strings.TrimSuffix(strings.Repeat("?,", len(cves)), ",")+`)
			`, args...)
			if err != nil {
				return nil, errors.NewTransientf("failed to query CVEs in scans: %w", err)
			}
			for rows.Next() {
				var scanID int64
				var cveID string
				if err := rows.Scan(&scanID, &cveID); err != nil {
					rows.Close()
					return nil, errors.NewTransientf("failed to scan CVE in scan: %w", err)
				}
				out[scanID] = append(out[scanID], cveID)
			}
			if err := rows.Err(); err != nil {
				rows.Close()
				return nil, errors.NewTransientf("error iterating CVEs in scans: %w", err)
			}
			rows.Close()
		}
	}
	return out, nil
}

func (s *Store) loadVulnerabilityChunk(ctx context.Context, scanIDs []int64, out map[int64][]types.VulnerabilityRecord) error {
	placeholders := make([]string, len(scanIDs))
	args := make([]any, len(scanIDs))
	for i, id := range scanIDs {
		placeholders[i] = "?"
		args[i] = id
	}
	// Title, description and reference URL stay empty. They repeat per finding
	// and are not needed to re-check a severity gate; loading them for every
	// current scan dominates memory. Severity is the value recorded for this
	// finding. The catalog row is shared by every image and later scans
	// overwrite it, so it cannot stand in for the severity policy saw.
	rows, err := s.db.QueryContext(ctx, `
		SELECT f.scan_record_id, f.cve_id, COALESCE(f.severity, ''), f.package_name, f.installed_version, f.fixed_version,
			f.vendor_status, f.vendor_severity, f.attack_vector
		FROM scan_findings f
		WHERE f.scan_record_id IN (`+strings.Join(placeholders, ",")+`)
		ORDER BY f.scan_record_id, f.severity, f.cve_id
	`, args...)
	if err != nil {
		return errors.NewTransientf("failed to query vulnerabilities: %w", err)
	}
	defer rows.Close()

	for rows.Next() {
		var scanID int64
		var vuln types.VulnerabilityRecord
		err := rows.Scan(
			&scanID, &vuln.CVEID, &vuln.Severity, &vuln.PackageName, &vuln.InstalledVersion, &vuln.FixedVersion,
			&vuln.VendorStatus, &vuln.VendorSeverity, &vuln.AttackVector,
		)
		if err != nil {
			return errors.NewTransientf("failed to scan vulnerability: %w", err)
		}
		out[scanID] = append(out[scanID], vuln)
	}
	if err := rows.Err(); err != nil {
		return errors.NewTransientf("error iterating vulnerability rows: %w", err)
	}
	return nil
}

func (s *Store) loadVulnerabilitiesByScan(ctx context.Context, scanRecordID int64) ([]types.VulnerabilityRecord, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT f.cve_id, COALESCE(NULLIF(f.severity, ''), c.severity), f.package_name, f.installed_version, f.fixed_version,
			c.title, c.description, c.primary_url,
			f.vendor_status, f.vendor_severity, f.attack_vector
		FROM scan_findings f
		JOIN cve_catalog c ON c.cve_id = f.cve_id
		WHERE f.scan_record_id = ?
		ORDER BY c.severity, f.cve_id
	`, scanRecordID)
	if err != nil {
		return nil, errors.NewTransientf("failed to query vulnerabilities: %w", err)
	}
	defer rows.Close()

	var vulnerabilities []types.VulnerabilityRecord
	for rows.Next() {
		var vuln types.VulnerabilityRecord
		err := rows.Scan(
			&vuln.CVEID, &vuln.Severity, &vuln.PackageName, &vuln.InstalledVersion, &vuln.FixedVersion,
			&vuln.Title, &vuln.Description, &vuln.PrimaryURL,
			&vuln.VendorStatus, &vuln.VendorSeverity, &vuln.AttackVector,
		)
		if err != nil {
			return nil, errors.NewTransientf("failed to scan vulnerability: %w", err)
		}
		vuln.PrimaryURL = vulnurl.NormalizeRefURL(vuln.PrimaryURL)
		vulnerabilities = append(vulnerabilities, vuln)
	}

	if err := rows.Err(); err != nil {
		return nil, errors.NewTransientf("error iterating vulnerability rows: %w", err)
	}

	return vulnerabilities, nil
}

func (s *Store) buildScanFilterClause(filter ScanFilter) (string, []interface{}) {
	clause := ""
	args := []interface{}{}

	if filter.Repository != "" {
		clause += " AND LOWER(r.name) LIKE LOWER(?)"
		args = append(args, "%"+filter.Repository+"%")
	}

	switch filter.PolicyStatus {
	case "pending":
		clause += " AND sr.policy_status = 'pending'"
	case "passed":
		clause += " AND sr.policy_passed = " + s.boolTrue() + " AND sr.policy_status != 'pending'"
	case "failed":
		clause += " AND sr.policy_passed = " + s.boolFalse() + " AND sr.policy_status != 'pending'"
	default:
		if filter.PolicyPassed != nil {
			clause += " AND sr.policy_passed = ?"
			args = append(args, *filter.PolicyPassed)
		}
	}

	if filter.MaxAge > 0 {
		clause += " AND sr.created_at >= ?"
		args = append(args, time.Now().Unix()-int64(filter.MaxAge))
	}

	return clause, args
}

// ListScans returns scan records with optional filters.
// Only returns the current (latest) scan for the newest artifact per
// (repository, tag), matching GetRepository's MAX(id) semantics. This avoids
// surfacing superseded digest bindings after a tag was retargeted, as well as
// stale historical scan_records that are no longer referenced by last_scan_id.
func (s *Store) ListScans(ctx context.Context, filter ScanFilter) ([]*ScanRecord, error) {
	if needsInUsePostFilter(filter.ImageUsage) {
		filtered, err := s.listScansFilteredByImageUsage(ctx, filter)
		if err != nil {
			return nil, err
		}
		return paginateScanRecords(filtered, filter.Limit, filter.Offset), nil
	}

	records, err := s.queryScanRecords(ctx, filter)
	if err != nil {
		return nil, err
	}
	if err := s.annotateScanRecordsWithRuntimeUsage(ctx, records); err != nil {
		return nil, err
	}
	return records, nil
}

// CountScans returns the total number of scan records that match the filters.
// Pagination fields (Limit/Offset) are intentionally ignored.
func (s *Store) CountScans(ctx context.Context, filter ScanFilter) (int, error) {
	if needsInUsePostFilter(filter.ImageUsage) {
		filtered, err := s.listScansFilteredByImageUsage(ctx, filter)
		if err != nil {
			return 0, err
		}
		return len(filtered), nil
	}

	query := `
		SELECT COUNT(*)
		FROM artifacts a
		JOIN repositories r ON a.repository_id = r.id
		JOIN scan_records sr ON a.last_scan_id = sr.id
	` + currentArtifactTagBindingJoin + `
		WHERE 1=1
	`
	filterClause, args := s.buildScanFilterClause(filter)
	query += filterClause

	var total int
	err := s.db.QueryRowContext(ctx, query, args...).Scan(&total)
	if err != nil {
		return 0, errors.NewTransientf("failed to count scans: %w", err)
	}

	return total, nil
}

// ListScansWithTotal returns a page of scans and the total matching count.
// Image-usage post-filters are applied once and then paginated.
func (s *Store) ListScansWithTotal(ctx context.Context, filter ScanFilter) ([]*ScanRecord, int, error) {
	if needsInUsePostFilter(filter.ImageUsage) {
		filtered, err := s.listScansFilteredByImageUsage(ctx, filter)
		if err != nil {
			return nil, 0, err
		}
		return paginateScanRecords(filtered, filter.Limit, filter.Offset), len(filtered), nil
	}

	records, err := s.queryScanRecords(ctx, filter)
	if err != nil {
		return nil, 0, err
	}
	if err := s.annotateScanRecordsWithRuntimeUsage(ctx, records); err != nil {
		return nil, 0, err
	}
	total, err := s.CountScans(ctx, filter)
	if err != nil {
		return nil, 0, err
	}
	return records, total, nil
}

// listScansFilteredByImageUsage loads all current scans matching non-usage filters,
// annotates runtime usage, and applies the ImageUsage predicate. Limit/Offset are ignored.
func (s *Store) listScansFilteredByImageUsage(ctx context.Context, filter ScanFilter) ([]*ScanRecord, error) {
	sqlFilter := filter
	sqlFilter.Limit = 0
	sqlFilter.Offset = 0
	sqlFilter.ImageUsage = ImageUsageAll

	records, err := s.queryScanRecords(ctx, sqlFilter)
	if err != nil {
		return nil, err
	}

	lookups := make([]runtimeLookupInput, 0, len(records))
	for _, record := range records {
		lookups = append(lookups, runtimeLookupInput{
			Digest:     record.Digest,
			Repository: record.Repository,
			Tag:        record.Tag,
		})
	}

	runtimeUsageByDigest, err := s.getRuntimeUsageForScans(ctx, lookups)
	if err != nil {
		return nil, err
	}

	inUseRows := inUseTagRowsFromScanRecords(records, runtimeUsageByDigest)
	minTagByRepo := minInUseImageTagByRepository(inUseRows)
	return filterScanRecordsByImageUsage(records, runtimeUsageByDigest, minTagByRepo, filter.ImageUsage), nil
}

func (s *Store) annotateScanRecordsWithRuntimeUsage(ctx context.Context, records []*ScanRecord) error {
	lookups := make([]runtimeLookupInput, 0, len(records))
	for _, record := range records {
		lookups = append(lookups, runtimeLookupInput{
			Digest:     record.Digest,
			Repository: record.Repository,
			Tag:        record.Tag,
		})
	}

	usageByDigest, err := s.getRuntimeUsageForScans(ctx, lookups)
	if err != nil {
		return err
	}
	for _, record := range records {
		used, usage := runtimeUseForDigest(usageByDigest, record.Digest)
		record.RuntimeUsed = used
		if used {
			record.Runtime = usage.Runtime
		}
	}
	return nil
}

func paginateScanRecords(records []*ScanRecord, limit, offset int) []*ScanRecord {
	start := offset
	if start < 0 {
		start = 0
	}
	if start > len(records) {
		start = len(records)
	}

	end := len(records)
	if limit > 0 {
		candidateEnd := start + limit
		if candidateEnd < end {
			end = candidateEnd
		}
	}

	return records[start:end]
}

func (s *Store) queryScanRecords(ctx context.Context, filter ScanFilter) ([]*ScanRecord, error) {
	exemptionColumn := ""
	if filter.IncludeExemptions {
		exemptionColumn = ", sr.vex_statements_json"
	}
	query := `
		SELECT sr.id, sr.artifact_id, sr.scan_duration_ms,
			sr.critical_vuln_count, sr.high_vuln_count, sr.medium_vuln_count, sr.low_vuln_count,
			sr.policy_passed, sr.policy_status, sr.policy_reason, sr.policy_failure_findings_json, sr.release_age_seconds, sr.minimum_release_age_seconds, sr.release_age_source,
			sr.sbom_attested, sr.vuln_attested, sr.scai_attested, sr.error_message, sr.created_at,
			COALESCE(a.image_created_at, 0) as image_created_at,
			a.digest, a.tag, r.name, sr.malicious_check_json, sr.os_eosl` + exemptionColumn + `
		FROM artifacts a
		JOIN repositories r ON a.repository_id = r.id
		JOIN scan_records sr ON a.last_scan_id = sr.id
	` + currentArtifactTagBindingJoin + `
		WHERE 1=1
	`
	filterClause, args := s.buildScanFilterClause(filter)
	query += filterClause

	// Add sorting for scans list views
	switch filter.SortBy {
	case "scanned_at_desc", "age_desc", "":
		query += " ORDER BY sr.created_at DESC"
	case "scanned_at_asc", "age_asc":
		query += " ORDER BY sr.created_at ASC"
	case "repository_asc":
		query += " ORDER BY r.name ASC, a.tag ASC, sr.created_at DESC"
	case "repository_desc":
		query += " ORDER BY r.name DESC, a.tag DESC, sr.created_at DESC"
	case "tag_asc":
		query += " ORDER BY a.tag ASC, r.name ASC, sr.created_at DESC"
	case "tag_desc":
		query += " ORDER BY a.tag DESC, r.name DESC, sr.created_at DESC"
	case "digest_asc":
		query += " ORDER BY a.digest ASC"
	case "digest_desc":
		query += " ORDER BY a.digest DESC"
	case "policy_passed_asc":
		query += " ORDER BY sr.policy_passed ASC, sr.created_at DESC"
	case "policy_passed_desc":
		query += " ORDER BY sr.policy_passed DESC, sr.created_at DESC"
	default:
		// Default to age_desc for any unrecognized sort option.
		query += " ORDER BY sr.created_at DESC"
	}

	if filter.Limit > 0 {
		query += " LIMIT ?"
		args = append(args, filter.Limit)
	}

	if filter.Offset > 0 {
		query += " OFFSET ?"
		args = append(args, filter.Offset)
	}

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, errors.NewTransientf("failed to list scans: %w", err)
	}
	defer rows.Close()

	var records []*ScanRecord
	for rows.Next() {
		var record ScanRecord
		var failureFindingsJSON sql.NullString
		var vexJSON sql.NullString
		var maliciousJSON sql.NullString

		dest := []any{
			&record.ID, &record.ArtifactID, &record.ScanDurationMs,
			&record.CriticalVulnCount, &record.HighVulnCount, &record.MediumVulnCount, &record.LowVulnCount,
			&record.PolicyPassed, &record.PolicyStatus, &record.PolicyReason, &failureFindingsJSON, &record.ReleaseAgeSeconds, &record.MinimumReleaseAgeSeconds, &record.ReleaseAgeSource,
			&record.SBOMAttested, &record.VulnAttested, &record.SCAIAttested, &record.ErrorMessage, &record.CreatedAt,
			&record.ImageCreatedAt,
			&record.Digest, &record.Tag, &record.Repository, &maliciousJSON, &record.OSEndOfLife,
		}
		if filter.IncludeExemptions {
			dest = append(dest, &vexJSON)
		}
		if err := rows.Scan(dest...); err != nil {
			return nil, errors.NewTransientf("failed to scan row: %w", err)
		}
		if filter.IncludeExemptions {
			if err := applyStoredExemptions(&record, vexJSON); err != nil {
				return nil, err
			}
		}

		// Don't load vulnerabilities for list operations, and applied VEX statements only on request.
		// These are only needed for detail views, which use GetLastScan directly
		// This keeps list responses lightweight and fast
		if err := applyStoredPolicyFailureFindings(&record, failureFindingsJSON); err != nil {
			return nil, err
		}
		if err := applyStoredMaliciousCheck(&record, maliciousJSON); err != nil {
			return nil, err
		}

		records = append(records, &record)
	}

	if err := rows.Err(); err != nil {
		return nil, errors.NewTransientf("error iterating rows: %w", err)
	}

	return records, nil
}

// ListVEXStatements returns unique VEX-exempted CVEs from scan history.
// Reads from vex_statements_json.
// Returns one entry per unique repository + CVE ID combination with the earliest applied timestamp.
