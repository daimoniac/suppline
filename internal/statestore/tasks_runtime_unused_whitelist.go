package statestore

import (
	"context"

	"github.com/daimoniac/suppline/internal/errors"
)

// LegacyRuntimeUnusedWhitelist returns the repositories of the database
// whitelist that allowUnused in suppline.yml replaced. Nothing reads the table
// any more; startup lists its rows so they can be moved into the config.
func (s *Store) LegacyRuntimeUnusedWhitelist(ctx context.Context) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT repository
		FROM runtime_unused_repository_whitelist
		ORDER BY repository
	`)
	if err != nil {
		return nil, errors.NewTransientf("failed to list legacy runtime-unused whitelist: %w", err)
	}
	defer rows.Close()

	var repositories []string
	for rows.Next() {
		var repository string
		if err := rows.Scan(&repository); err != nil {
			return nil, errors.NewTransientf("failed to scan legacy runtime-unused whitelist row: %w", err)
		}
		repositories = append(repositories, repository)
	}
	if err := rows.Err(); err != nil {
		return nil, errors.NewTransientf("failed iterating legacy runtime-unused whitelist rows: %w", err)
	}
	return repositories, nil
}
