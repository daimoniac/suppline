package statestore

import (
	"context"
	"testing"

	"github.com/daimoniac/suppline/internal/types"
)

func recordVEXScan(t *testing.T, store *Store, repository, digest string, statements ...types.AppliedVEXStatement) {
	t.Helper()
	record := &ScanRecord{Digest: digest, Repository: repository, Tag: "v1", PolicyPassed: true, AppliedVEXStatements: statements}
	if err := store.RecordScan(context.Background(), record); err != nil {
		t.Fatalf("record scan: %v", err)
	}
}

// The VEX reads unpack stored statements in SQL. They must keep the newest
// statement per repository and CVE, count each artifact once, and skip a
// stored value that is not a JSON array instead of failing.
func TestVEXReadsUnpackStoredStatementsInSQL(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()

	recordVEXScan(t, store, "reg/app", "sha256:a",
		types.AppliedVEXStatement{CVEID: "CVE-1", State: types.VEXStateNotAffected, AppliedAt: 100})
	recordVEXScan(t, store, "reg/app", "sha256:a",
		types.AppliedVEXStatement{CVEID: "CVE-1", State: types.VEXStateNotAffected, AppliedAt: 200, Detail: "newest"},
		types.AppliedVEXStatement{CVEID: "CVE-1", State: types.VEXStateNotAffected, AppliedAt: 300, Detail: "duplicate in one scan"})
	recordVEXScan(t, store, "reg/other", "sha256:b",
		types.AppliedVEXStatement{CVEID: "CVE-1", State: types.VEXStateFalsePositive, AppliedAt: 50},
		types.AppliedVEXStatement{CVEID: "CVE-2", State: types.VEXStateNotAffected, AppliedAt: 60})
	recordVEXScan(t, store, "reg/broken", "sha256:c",
		types.AppliedVEXStatement{CVEID: "CVE-9", State: types.VEXStateNotAffected})
	if _, err := store.db.ExecContext(ctx, `
		UPDATE scan_records SET vex_statements_json = '{not json'
		WHERE artifact_id IN (SELECT id FROM artifacts WHERE digest = 'sha256:c')
	`); err != nil {
		t.Fatalf("corrupt stored statements: %v", err)
	}

	statements, err := store.ListVEXStatements(ctx, VEXFilter{})
	if err != nil {
		t.Fatalf("ListVEXStatements: %v", err)
	}
	got := map[string]*types.VEXInfo{}
	for _, statement := range statements {
		got[statement.Repository+":"+statement.CVEID] = statement
	}
	if len(got) != 3 || len(statements) != 3 {
		t.Fatalf("statements = %+v, want reg/app:CVE-1, reg/other:CVE-1, reg/other:CVE-2", got)
	}
	if app := got["reg/app:CVE-1"]; app == nil || app.Detail != "newest" || app.AppliedAt != 200 {
		t.Fatalf("reg/app:CVE-1 = %+v, want the newest scan's first statement", app)
	}
	if other := got["reg/other:CVE-1"]; other == nil || other.State != types.VEXStateFalsePositive {
		t.Fatalf("reg/other:CVE-1 = %+v", other)
	}

	filtered, err := store.ListVEXStatements(ctx, VEXFilter{Repository: "reg/other", CVEID: "CVE-2"})
	if err != nil {
		t.Fatalf("ListVEXStatements filtered: %v", err)
	}
	if len(filtered) != 1 || filtered[0].CVEID != "CVE-2" || filtered[0].Repository != "reg/other" {
		t.Fatalf("filtered = %+v", filtered)
	}

	counts, err := store.GetExemptedCVEImageCounts(ctx)
	if err != nil {
		t.Fatalf("GetExemptedCVEImageCounts: %v", err)
	}
	if len(counts) != 2 || counts["CVE-1"] != 2 || counts["CVE-2"] != 1 {
		t.Fatalf("counts = %v, want CVE-1: 2 (one per artifact), CVE-2: 1", counts)
	}

	applied, err := store.GetAppliedVEXCVEIDs(ctx, []string{"CVE-1", "CVE-2", "CVE-9"})
	if err != nil {
		t.Fatalf("GetAppliedVEXCVEIDs: %v", err)
	}
	if len(applied) != 2 {
		t.Fatalf("applied = %v, want CVE-1 and CVE-2", applied)
	}
}
