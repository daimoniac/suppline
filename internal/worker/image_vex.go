package worker

import "github.com/daimoniac/suppline/internal/types"

// withImageVEX returns the configured statements followed by the statements of
// the image's own VEX attestation that suppressed a finding.
//
// Trivy already dropped the findings image VEX covers, so the image statement
// is the reason on record for those IDs. A configured statement for the same
// ID still wins when it exempts too; one that does not (affected, in_triage)
// is replaced, because the finding is gone either way.
func withImageVEX(configured, image []types.VEXStatement) []types.VEXStatement {
	if len(image) == 0 {
		return configured
	}
	exemptingConfig := make(map[string]struct{}, len(configured))
	for _, statement := range configured {
		if statement.State.ExemptsVulnerability() {
			exemptingConfig[statement.ID] = struct{}{}
		}
	}
	imageIDs := make(map[string]struct{}, len(image))
	for _, statement := range image {
		imageIDs[statement.ID] = struct{}{}
	}

	merged := make([]types.VEXStatement, 0, len(configured)+len(image))
	for _, statement := range configured {
		if _, suppressed := imageIDs[statement.ID]; suppressed && !statement.State.ExemptsVulnerability() {
			continue
		}
		merged = append(merged, statement)
	}
	for _, statement := range image {
		if _, covered := exemptingConfig[statement.ID]; covered {
			continue
		}
		merged = append(merged, statement)
	}
	return merged
}
