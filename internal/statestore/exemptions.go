package statestore

import (
	"database/sql"
	"encoding/json"

	"github.com/daimoniac/suppline/internal/errors"
	"github.com/daimoniac/suppline/internal/types"
)

func decodeStoredExemptionsStrict(vexJSON sql.NullString) ([]types.AppliedVEXStatement, error) {
	if !vexJSON.Valid || vexJSON.String == "" || vexJSON.String == "[]" {
		return nil, nil
	}

	var vex []types.AppliedVEXStatement
	if err := json.Unmarshal([]byte(vexJSON.String), &vex); err != nil {
		return nil, errors.NewTransientf("failed to unmarshal VEX statements: %w", err)
	}

	return vex, nil
}

func applyStoredExemptions(record *ScanRecord, vexJSON sql.NullString) error {
	vex, err := decodeStoredExemptionsStrict(vexJSON)
	if err != nil {
		return err
	}

	record.AppliedVEXStatements = vex

	return nil
}

// appliedVEXElements is a FROM item that expands a stored VEX statements
// column into one jsonb element per statement, so a query can filter or
// aggregate statements without shipping the whole document. A value that is
// not a JSON array, including NULL and ”, yields no rows, like
// decodeStoredExemptionsLenient. Callers name the alias, for example
// appliedVEXElements("sr.vex_statements_json") + " AS e(stmt, idx)".
func appliedVEXElements(column string) string {
	return "jsonb_array_elements(CASE WHEN " + column + " IS JSON ARRAY THEN " + column + "::jsonb ELSE '[]'::jsonb END) WITH ORDINALITY"
}

// hasStoredVEX is a WHERE condition that skips scans without VEX statements
// before their column is parsed.
const hasStoredVEX = "sr.vex_statements_json IS NOT NULL AND sr.vex_statements_json NOT IN ('', '[]')"

func decodeStoredPolicyFailureFindingsStrict(findingsJSON sql.NullString) ([]types.PolicyFailureFinding, error) {
	if !findingsJSON.Valid || findingsJSON.String == "" {
		return []types.PolicyFailureFinding{}, nil
	}

	var findings []types.PolicyFailureFinding
	if err := json.Unmarshal([]byte(findingsJSON.String), &findings); err != nil {
		return nil, errors.NewTransientf("failed to unmarshal policy failure findings: %w", err)
	}
	if findings == nil {
		return []types.PolicyFailureFinding{}, nil
	}

	return findings, nil
}

func applyStoredPolicyFailureFindings(record *ScanRecord, findingsJSON sql.NullString) error {
	findings, err := decodeStoredPolicyFailureFindingsStrict(findingsJSON)
	if err != nil {
		return err
	}

	record.PolicyFailureFindings = findings
	return nil
}
