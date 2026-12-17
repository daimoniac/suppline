package vexaudit

import (
	"context"
	"database/sql"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/daimoniac/suppline/internal/policy"
	"github.com/daimoniac/suppline/internal/policy/catalog"
	"github.com/daimoniac/suppline/internal/statestore"
	"github.com/daimoniac/suppline/internal/statestore/storetest"
	"github.com/daimoniac/suppline/internal/types"
)

const testRepository = "registry.local/app"

type fakeCatalog struct {
	statements []types.VEXStatement
	shadowed   []types.VEXStatement
	policy     policy.PolicyConfig
}

func (f fakeCatalog) Repositories() []string { return []string{testRepository} }

func (f fakeCatalog) ResolvePolicy(string) (policy.PolicyConfig, error) { return f.policy, nil }

func (f fakeCatalog) ResolveEvidence(string) catalog.Evidence {
	return catalog.Evidence{VEXStatements: append([]types.VEXStatement(nil), f.statements...)}
}

func (f fakeCatalog) SyncVEX(string) []types.VEXStatement { return f.statements }

func (f fakeCatalog) ShadowedSyncVEX(string) []types.VEXStatement { return f.shadowed }

type fakeScans struct {
	records []*statestore.ScanRecord
	vulns   map[int64][]types.VulnerabilityRecord
	// loaded records the scan ids whose findings were requested, when set.
	loaded *[]int64
}

func (f fakeScans) ListScans(context.Context, statestore.ScanFilter) ([]*statestore.ScanRecord, error) {
	return f.records, nil
}

func (f fakeScans) LoadVulnerabilitiesByScanIDs(_ context.Context, scanIDs []int64) (map[int64][]types.VulnerabilityRecord, error) {
	if f.loaded != nil {
		*f.loaded = append(*f.loaded, scanIDs...)
	}
	out := make(map[int64][]types.VulnerabilityRecord)
	for _, id := range scanIDs {
		if vulns, ok := f.vulns[id]; ok {
			out[id] = vulns
		}
	}
	return out, nil
}

func (f fakeScans) CVEsInScans(_ context.Context, scanIDs []int64, cveIDs []string) (map[int64][]string, error) {
	wanted := make(map[string]struct{}, len(cveIDs))
	for _, id := range cveIDs {
		wanted[id] = struct{}{}
	}
	out := make(map[int64][]string)
	for _, scanID := range scanIDs {
		for _, vuln := range f.vulns[scanID] {
			if _, ok := wanted[vuln.CVEID]; ok {
				out[scanID] = append(out[scanID], vuln.CVEID)
			}
		}
	}
	return out, nil
}

func engineFor(cfg policy.PolicyConfig) (policy.PolicyEngine, error) {
	return policy.NewEngine(slog.New(slog.NewTextHandler(io.Discard, nil)), cfg)
}

func expiredAt(t time.Time) *int64 {
	unix := t.Add(-time.Hour).Unix()
	return &unix
}

// A LOW not_affected statement changes nothing under criticalCount == 0. A
// CRITICAL one decides the outcome, so removing it would fail the image.
func TestAuditFindsOnlyStatementsWithoutPolicyEffect(t *testing.T) {
	statements := []types.VEXStatement{
		{ID: "CVE-LOW", State: types.VEXStateNotAffected, Source: types.VEXSourceManual},
		{ID: "CVE-CRIT", State: types.VEXStateNotAffected, Source: types.VEXSourceManual},
		{ID: "CVE-AFFECTED", State: types.VEXStateAffected, Source: types.VEXSourceManual},
		{ID: "CVE-EXPIRED", State: types.VEXStateNotAffected, Source: types.VEXSourceAuto, ExpiresAt: expiredAt(time.Now())},
	}
	vulns := []types.VulnerabilityRecord{
		{CVEID: "CVE-LOW", Severity: "LOW", PackageName: "libc", InstalledVersion: "1", FixedVersion: "2"},
		{CVEID: "CVE-CRIT", Severity: "CRITICAL", PackageName: "openssl", InstalledVersion: "1", FixedVersion: "2"},
		{CVEID: "CVE-AFFECTED", Severity: "HIGH", PackageName: "zlib", InstalledVersion: "1"},
		{CVEID: "CVE-EXPIRED", Severity: "LOW", PackageName: "tar", InstalledVersion: "1"},
	}
	auditor := New(slog.New(slog.NewTextHandler(io.Discard, nil)),
		fakeCatalog{statements: statements, policy: policy.PolicyConfig{Expression: "criticalCount == 0"}},
		fakeScans{
			records: []*statestore.ScanRecord{{ID: 7, Repository: testRepository, Digest: "sha256:one", Tag: "v1", CreatedAt: time.Now().Unix(), PolicyStatus: "passed"}},
			vulns:   map[int64][]types.VulnerabilityRecord{7: vulns},
		},
		engineFor,
	)

	findings, err := auditor.Audit(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 {
		t.Fatalf("findings = %+v, want only CVE-LOW", findings)
	}
	got := findings[0]
	if got.CVEID != "CVE-LOW" || got.Repository != testRepository || got.Source != types.VEXSourceManual {
		t.Fatalf("finding = %+v", got)
	}
}

func TestAuditKeepsStatementThatDecidesHighCount(t *testing.T) {
	statements := []types.VEXStatement{
		{ID: "CVE-HIGH", State: types.VEXStateNotAffected, Source: types.VEXSourceManual},
		{ID: "CVE-LOW", State: types.VEXStateNotAffected, Source: types.VEXSourceAuto},
	}
	auditor := New(slog.New(slog.NewTextHandler(io.Discard, nil)),
		fakeCatalog{statements: statements, policy: policy.PolicyConfig{Expression: "highCount == 0"}},
		fakeScans{
			records: []*statestore.ScanRecord{{
				ID: 3, Repository: testRepository, Digest: "sha256:two", CreatedAt: time.Now().Unix(), PolicyStatus: "passed",
			}},
			vulns: map[int64][]types.VulnerabilityRecord{3: {
				{CVEID: "CVE-HIGH", Severity: "HIGH", PackageName: "openssl", InstalledVersion: "1", FixedVersion: "2"},
				{CVEID: "CVE-LOW", Severity: "LOW", PackageName: "libc", InstalledVersion: "1"},
			}},
		},
		engineFor,
	)
	findings, err := auditor.Audit(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 || findings[0].CVEID != "CVE-LOW" || findings[0].Source != types.VEXSourceAuto {
		t.Fatalf("findings = %+v, want only CVE-LOW", findings)
	}
}

// A cooldown only holds a passing scan back, so it does not stop the audit.
func TestAuditIgnoresCooldown(t *testing.T) {
	statements := []types.VEXStatement{{ID: "CVE-LOW", State: types.VEXStateNotAffected, Source: types.VEXSourceManual}}
	auditor := New(slog.New(slog.NewTextHandler(io.Discard, nil)),
		fakeCatalog{statements: statements, policy: policy.PolicyConfig{Expression: "criticalCount == 0", Cooldown: time.Hour}},
		fakeScans{
			records: []*statestore.ScanRecord{{ID: 7, Repository: testRepository, Digest: "sha256:one", CreatedAt: time.Now().Unix(), PolicyStatus: "passed"}},
			vulns:   map[int64][]types.VulnerabilityRecord{7: {{CVEID: "CVE-LOW", Severity: "LOW"}}},
		},
		engineFor,
	)
	findings, err := auditor.Audit(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 || findings[0].CVEID != "CVE-LOW" {
		t.Fatalf("findings = %+v, want CVE-LOW: a cooldown never depends on a VEX statement", findings)
	}
}

// The gate used in production ignores a critical finding until it has a fix.
// Reloading that finding must keep the severity recorded on the scan. A later
// scan of another image rewrites the shared CVE catalog, and trusting that
// rewrite makes a load-bearing not_affected statement look unused.
func TestAuditKeepsFixableCriticalAfterCatalogSeverityRewrite(t *testing.T) {
	store, err := statestore.NewPostgresStore(storetest.URL(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })

	ctx := context.Background()
	if err := store.RecordScan(ctx, &statestore.ScanRecord{
		Repository:   testRepository,
		Digest:       "sha256:app",
		Tag:          "v1",
		PolicyPassed: true,
		PolicyStatus: "passed",
		Vulnerabilities: []types.VulnerabilityRecord{
			{CVEID: "CVE-CRIT", Severity: "CRITICAL", PackageName: "stdlib", InstalledVersion: "1", FixedVersion: "2"},
			{CVEID: "CVE-LOW", Severity: "LOW", PackageName: "libc", InstalledVersion: "1"},
		},
	}); err != nil {
		t.Fatal(err)
	}
	// A later image rates the same CVE as HIGH and rewrites the shared catalog row.
	if err := store.RecordScan(ctx, &statestore.ScanRecord{
		Repository:   "registry.local/other",
		Digest:       "sha256:other",
		Tag:          "v1",
		PolicyPassed: true,
		PolicyStatus: "passed",
		Vulnerabilities: []types.VulnerabilityRecord{{
			CVEID: "CVE-CRIT", Severity: "HIGH", PackageName: "stdlib", InstalledVersion: "1", FixedVersion: "2",
		}},
	}); err != nil {
		t.Fatal(err)
	}

	statements := []types.VEXStatement{
		{ID: "CVE-CRIT", State: types.VEXStateNotAffected, Source: types.VEXSourceManual},
		{ID: "CVE-LOW", State: types.VEXStateNotAffected, Source: types.VEXSourceManual},
	}
	auditor := New(slog.New(slog.NewTextHandler(io.Discard, nil)),
		fakeCatalog{statements: statements, policy: policy.PolicyConfig{Expression: `vulnerabilities.filter(v, v.severity == "CRITICAL" && v.fixedVersion != "" && !v.exempted).size() == 0`}},
		store,
		engineFor,
	)
	findings, err := auditor.Audit(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 || findings[0].CVEID != "CVE-LOW" {
		t.Fatalf("findings = %+v, want only CVE-LOW; removing CVE-CRIT fails the fixable-critical gate", findings)
	}
}

// Findings stored before per-scan severity have only the shared catalog value.
// That value may already have been rewritten, so those statements stay put.
func TestAuditKeepsStatementWhenFindingSeverityWasNotRecorded(t *testing.T) {
	url := storetest.URL(t)
	store, err := statestore.NewPostgresStore(url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })

	ctx := context.Background()
	if err := store.RecordScan(ctx, &statestore.ScanRecord{
		Repository:   testRepository,
		Digest:       "sha256:app",
		Tag:          "v1",
		PolicyPassed: true,
		PolicyStatus: "passed",
		Vulnerabilities: []types.VulnerabilityRecord{{
			CVEID: "CVE-CRIT", Severity: "CRITICAL", PackageName: "stdlib", InstalledVersion: "1", FixedVersion: "2",
		}},
	}); err != nil {
		t.Fatal(err)
	}
	legacy, err := sql.Open("pgx", url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = legacy.Close() })
	if _, err := legacy.ExecContext(ctx, `UPDATE scan_findings SET severity = NULL`); err != nil {
		t.Fatal(err)
	}
	if _, err := legacy.ExecContext(ctx, `UPDATE cve_catalog SET severity = 'HIGH' WHERE cve_id = 'CVE-CRIT'`); err != nil {
		t.Fatal(err)
	}

	auditor := New(slog.New(slog.NewTextHandler(io.Discard, nil)),
		fakeCatalog{
			statements: []types.VEXStatement{{ID: "CVE-CRIT", State: types.VEXStateNotAffected, Source: types.VEXSourceManual}},
			policy:     policy.PolicyConfig{Expression: `vulnerabilities.filter(v, v.severity == "CRITICAL" && v.fixedVersion != "" && !v.exempted).size() == 0`},
		},
		store,
		engineFor,
	)
	findings, err := auditor.Audit(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 0 {
		t.Fatalf("findings = %+v, want none while the scan's own severity is missing", findings)
	}
}

// A statement removed after the audit ran, by any task, must not stay listed.
func TestSnapshotLeavesOutStatementsNoLongerConfigured(t *testing.T) {
	cat := fakeCatalog{
		statements: []types.VEXStatement{{ID: "CVE-2", Source: types.VEXSourceAuto}},
		shadowed:   []types.VEXStatement{{ID: "CVE-3", Source: types.VEXSourceManual}},
	}
	auditor := New(slog.New(slog.NewTextHandler(io.Discard, nil)), cat, fakeScans{}, engineFor)
	auditor.findings = []Finding{
		{Repository: testRepository, CVEID: "CVE-1", Source: types.VEXSourceManual, Reason: ReasonNoEffect},
		{Repository: testRepository, CVEID: "CVE-2", Source: types.VEXSourceAuto, Reason: ReasonNoEffect},
		{Repository: testRepository, CVEID: "CVE-2", Source: types.VEXSourceManual, Reason: ReasonNoEffect},
		{Repository: testRepository, CVEID: "CVE-3", Source: types.VEXSourceManual, Reason: ReasonShadowedByDefaults},
	}

	findings, computedAt := auditor.Snapshot()
	if len(findings) != 2 ||
		findings[0].CVEID != "CVE-2" || findings[0].Source != types.VEXSourceAuto ||
		findings[1].CVEID != "CVE-3" {
		t.Fatalf("findings = %+v", findings)
	}
	if len(auditor.findings) != 4 {
		t.Fatalf("stored findings = %d, want 4: Snapshot must not change them", len(auditor.findings))
	}
	if !computedAt.IsZero() {
		t.Fatalf("computedAt = %v, want zero before any refresh", computedAt)
	}
}

// An image that already fails for another CVE hides the effect of a statement:
// removing it leaves the result at failed. The statement still decides the
// outcome once the other CVE is fixed or exempted, so it must stay.
func TestAuditKeepsStatementMaskedByAnotherBlockingCVE(t *testing.T) {
	statements := []types.VEXStatement{
		{ID: "CVE-MASKED", State: types.VEXStateNotAffected, Source: types.VEXSourceAuto},
		{ID: "CVE-UNFIXED", State: types.VEXStateNotAffected, Source: types.VEXSourceManual},
	}
	expression := `vulnerabilities.filter(v, v.severity == "CRITICAL" && v.fixedVersion != "" && !v.exempted).size() == 0`
	auditor := New(slog.New(slog.NewTextHandler(io.Discard, nil)),
		fakeCatalog{statements: statements, policy: policy.PolicyConfig{Expression: expression}},
		fakeScans{
			records: []*statestore.ScanRecord{{
				ID: 9, Repository: testRepository, Digest: "sha256:alpine", Tag: "v1-alpine", CreatedAt: time.Now().Unix(), PolicyStatus: "failed",
			}},
			vulns: map[int64][]types.VulnerabilityRecord{9: {
				{CVEID: "CVE-MASKED", Severity: "CRITICAL", PackageName: "apache2", InstalledVersion: "1", FixedVersion: "2"},
				{CVEID: "CVE-BLOCKER", Severity: "CRITICAL", PackageName: "brotli-libs", InstalledVersion: "1", FixedVersion: "2"},
				{CVEID: "CVE-UNFIXED", Severity: "CRITICAL", PackageName: "zlib", InstalledVersion: "1"},
			}},
		},
		engineFor,
	)
	findings, err := auditor.Audit(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 || findings[0].CVEID != "CVE-UNFIXED" {
		t.Fatalf("findings = %+v, want only CVE-UNFIXED", findings)
	}
}

// A sync-entry statement whose id is also in defaults.vex never applies, so it
// is reported whatever its state, expiry, or the scans say.
func TestAuditReportsStatementsShadowedByDefaults(t *testing.T) {
	shadowed := []types.VEXStatement{
		{ID: "CVE-SHADOWED", State: types.VEXStateNotAffected, Source: types.VEXSourceManual, ExpiresAt: expiredAt(time.Now())},
	}
	auditor := New(slog.New(slog.NewTextHandler(io.Discard, nil)),
		fakeCatalog{shadowed: shadowed, policy: policy.PolicyConfig{Expression: "criticalCount == 0"}},
		fakeScans{},
		engineFor,
	)
	findings, err := auditor.Audit(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 {
		t.Fatalf("findings = %+v, want CVE-SHADOWED", findings)
	}
	got := findings[0]
	if got.CVEID != "CVE-SHADOWED" || got.Source != types.VEXSourceManual || got.Reason != ReasonShadowedByDefaults || got.ExpiresAt == nil {
		t.Fatalf("finding = %+v", got)
	}
}

// Only scans that contain a candidate CVE can change a finding, so the audit
// loads findings for those and leaves every other scan alone.
func TestAuditLoadsFindingsOnlyForScansWithCandidateCVEs(t *testing.T) {
	statements := []types.VEXStatement{
		{ID: "CVE-LOW", State: types.VEXStateNotAffected, Source: types.VEXSourceManual},
	}
	var loaded []int64
	now := time.Now().Unix()
	auditor := New(slog.New(slog.NewTextHandler(io.Discard, nil)),
		fakeCatalog{statements: statements, policy: policy.PolicyConfig{Expression: "criticalCount == 0"}},
		fakeScans{
			records: []*statestore.ScanRecord{
				{ID: 1, Repository: testRepository, Digest: "sha256:with", Tag: "v1", CreatedAt: now, PolicyStatus: "passed"},
				{ID: 2, Repository: testRepository, Digest: "sha256:without", Tag: "v2", CreatedAt: now, PolicyStatus: "passed"},
				{ID: 3, Repository: "registry.local/unlisted", Digest: "sha256:other", Tag: "v1", CreatedAt: now, PolicyStatus: "passed"},
			},
			vulns: map[int64][]types.VulnerabilityRecord{
				1: {{CVEID: "CVE-LOW", Severity: "LOW", PackageName: "libc", InstalledVersion: "1"}},
				2: {{CVEID: "CVE-OTHER", Severity: "CRITICAL", PackageName: "zlib", InstalledVersion: "1"}},
				3: {{CVEID: "CVE-LOW", Severity: "LOW", PackageName: "libc", InstalledVersion: "1"}},
			},
			loaded: &loaded,
		},
		engineFor,
	)
	findings, err := auditor.Audit(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded) != 1 || loaded[0] != 1 {
		t.Fatalf("loaded findings of scans %v, want only scan 1", loaded)
	}
	if len(findings) != 1 || findings[0].CVEID != "CVE-LOW" {
		t.Fatalf("findings = %+v, want CVE-LOW without effect", findings)
	}
}
