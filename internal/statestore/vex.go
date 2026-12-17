package statestore

import (
	"context"
	"database/sql"
	"encoding/json"

	"github.com/daimoniac/suppline/internal/errors"
	"github.com/daimoniac/suppline/internal/types"
)

func (s *Store) ListVEXStatements(ctx context.Context, filter VEXFilter) ([]*types.VEXInfo, error) {
	// One statement per repository and CVE: the one from the newest scan.
	// Postgres unpacks the stored arrays, so only those statements are sent.
	query := `
		SELECT DISTINCT ON (r.name, e.stmt->>'CVEID') r.name, e.stmt::text
		FROM scan_records sr
		JOIN artifacts a ON sr.artifact_id = a.id
		JOIN repositories r ON a.repository_id = r.id
		CROSS JOIN LATERAL ` + appliedVEXElements("sr.vex_statements_json") + ` AS e(stmt, idx)
		WHERE ` + hasStoredVEX
	args := []interface{}{}

	if filter.Repository != "" {
		query += " AND r.name = ?"
		args = append(args, filter.Repository)
	}
	if filter.CVEID != "" {
		query += " AND e.stmt->>'CVEID' = ?"
		args = append(args, filter.CVEID)
	}

	query += " ORDER BY r.name, e.stmt->>'CVEID', sr.created_at DESC, sr.id DESC, e.idx"

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, errors.NewTransientf("failed to query VEX statements: %w", err)
	}
	defer rows.Close()

	results := make([]*types.VEXInfo, 0)
	for rows.Next() {
		var repository, statementJSON string
		if err := rows.Scan(&repository, &statementJSON); err != nil {
			return nil, errors.NewTransientf("failed to scan row: %w", err)
		}
		var vs types.AppliedVEXStatement
		if err := json.Unmarshal([]byte(statementJSON), &vs); err != nil {
			continue
		}
		results = append(results, &types.VEXInfo{
			CVEID:         vs.CVEID,
			State:         vs.State,
			Justification: vs.Justification,
			Detail:        vs.Detail,
			AppliedAt:     vs.AppliedAt,
			ExpiresAt:     vs.ExpiresAt,
			Repository:    repository,
			Source:        vs.Source,
		})
	}

	if err := rows.Err(); err != nil {
		return nil, errors.NewTransientf("error iterating rows: %w", err)
	}

	if filter.Limit > 0 && len(results) > filter.Limit {
		results = results[:filter.Limit]
	}

	return results, nil
}

// GetExemptedCVEImageCounts returns a map of CVE ID → count of artifacts that
// have this CVE exempted via VEX in their latest scan.
func (s *Store) GetExemptedCVEImageCounts(ctx context.Context) (map[string]int, error) {
	query := `
		SELECT cve_id, COUNT(*)
		FROM (
			SELECT DISTINCT a.id, e.stmt->>'CVEID' AS cve_id
			FROM artifacts a
			JOIN scan_records sr ON a.last_scan_id = sr.id
			CROSS JOIN LATERAL ` + appliedVEXElements("sr.vex_statements_json") + ` AS e(stmt, idx)
			WHERE ` + hasStoredVEX + `
		) applied
		WHERE cve_id IS NOT NULL
		GROUP BY cve_id
	`

	rows, err := s.db.QueryContext(ctx, query)
	if err != nil {
		return nil, errors.NewTransientf("failed to query exempted CVE image counts: %w", err)
	}
	defer rows.Close()

	counts := make(map[string]int)
	for rows.Next() {
		var cveID string
		var count int
		if err := rows.Scan(&cveID, &count); err != nil {
			return nil, errors.NewTransientf("failed to scan row: %w", err)
		}
		counts[cveID] = count
	}
	if err := rows.Err(); err != nil {
		return nil, errors.NewTransientf("error iterating rows: %w", err)
	}
	return counts, nil
}

// getAppliedCVESet returns a set of all CVE IDs that have been applied (exempted via VEX)
// in at least one scan record. This is a helper method for inactive VEX queries.
func (s *Store) getAppliedCVESet(ctx context.Context) (map[string]bool, error) {
	query := `
		SELECT DISTINCT e.stmt->>'CVEID'
		FROM scan_records sr
		CROSS JOIN LATERAL ` + appliedVEXElements("sr.vex_statements_json") + ` AS e(stmt, idx)
		WHERE ` + hasStoredVEX

	rows, err := s.db.QueryContext(ctx, query)
	if err != nil {
		return nil, errors.NewTransientf("failed to query applied CVEs: %w", err)
	}
	defer rows.Close()

	appliedCVEs := make(map[string]bool)

	for rows.Next() {
		var cveID sql.NullString

		if err := rows.Scan(&cveID); err != nil {
			return nil, errors.NewTransientf("failed to scan row: %w", err)
		}
		if cveID.Valid {
			appliedCVEs[cveID.String] = true
		}
	}

	if err := rows.Err(); err != nil {
		return nil, errors.NewTransientf("error iterating rows: %w", err)
	}

	return appliedCVEs, nil
}

// GetInactiveVEXCount returns the count of CVE IDs from the provided list
// that have never been applied via VEX in any scan record.
// This helps identify VEX statements defined in configuration that are no longer being used.
func (s *Store) GetInactiveVEXCount(ctx context.Context, definedCVEIDs []string) (int, error) {
	if len(definedCVEIDs) == 0 {
		return 0, nil
	}

	appliedCVEs, err := s.getAppliedCVESet(ctx)
	if err != nil {
		return 0, err
	}

	// Count CVE IDs from the defined list that are NOT in the applied set
	inactiveCount := 0
	for _, cveID := range definedCVEIDs {
		if !appliedCVEs[cveID] {
			inactiveCount++
		}
	}

	return inactiveCount, nil
}

// GetAppliedVEXCVEIDs returns the subset of provided CVE IDs that have been applied
// via VEX in at least one scan record.
func (s *Store) GetAppliedVEXCVEIDs(ctx context.Context, definedCVEIDs []string) ([]string, error) {
	if len(definedCVEIDs) == 0 {
		return []string{}, nil
	}

	appliedCVEs, err := s.getAppliedCVESet(ctx)
	if err != nil {
		return nil, err
	}

	// Filter definedCVEIDs to only those that have been applied
	result := make([]string, 0)
	for _, cveID := range definedCVEIDs {
		if appliedCVEs[cveID] {
			result = append(result, cveID)
		}
	}

	return result, nil
}

// ListRepositories returns all repositories with aggregated metadata
