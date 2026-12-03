package triage

import (
	"context"
	"strings"
	"testing"

	"github.com/daimoniac/suppline/internal/statestore"
	"github.com/daimoniac/suppline/internal/types"
)

func TestCVEHashIgnoresDigestAndDescription(t *testing.T) {
	base := Job{
		CVEID:    "CVE-1",
		Severity: "HIGH",
		Packages: []PackageFact{
			{Name: "nginx", Installed: "1.2.3", Fixed: "1.2.4"},
			{Name: "nginx", Installed: "1.1.0", Fixed: "1.2.4"},
		},
		Description: "first",
		Digest:      "sha256:aaa",
	}
	same := base
	same.Description = "different wording"
	same.Digest = "sha256:bbb"
	same.Packages = []PackageFact{
		{Name: "nginx", Installed: "1.1.0", Fixed: "1.2.4"},
		{Name: "nginx", Installed: "1.2.3", Fixed: "1.2.4"},
	}
	if base.cveHash() != same.cveHash() {
		t.Fatalf("hash changed for the same package set: %s vs %s", base.cveHash(), same.cveHash())
	}
	changed := base
	changed.Packages = []PackageFact{{Name: "nginx", Installed: "1.2.3", Fixed: "1.2.5"}}
	if base.cveHash() == changed.cveHash() {
		t.Fatal("hash ignored a fixed-version change")
	}
	legacy := Job{CVEID: "CVE-1", PackageName: "nginx", Version: "1.2.3", FixedVersion: "1.2.4", Severity: "HIGH", Description: "ignored"}
	other := legacy
	other.Description = "still ignored"
	if legacy.cveHash() != other.cveHash() {
		t.Fatal("legacy hash still includes the description")
	}
}

func TestResolveGroupPicksNewestInUseDigest(t *testing.T) {
	records := []*statestore.ScanRecord{
		scanRow("app", "sha256:old", "9.4.0", 100, true, 1, "CVE-1", "nginx", "1.1.0", "1.3.0", "HIGH"),
		scanRow("app", "sha256:new", "9.5.1", 200, true, 4, "CVE-1", "nginx", "1.2.3", "1.3.0", "HIGH"),
		scanRow("app", "sha256:idle", "8.0.0", 300, false, 0, "CVE-1", "nginx", "1.0.0", "1.3.0", "CRITICAL"),
		scanRow("app", "sha256:new", "9.5.1-extra", 200, true, 4, "CVE-2", "openssl", "3", "4", "MEDIUM"),
	}
	jobs := resolveGroup(records, "app", []string{"CVE-1", "CVE-2", "CVE-missing"}, true)
	if len(jobs) != 2 {
		t.Fatalf("jobs = %+v", jobs)
	}
	if jobs[0].CVEID != "CVE-1" || jobs[0].Digest != "sha256:new" || jobs[0].Tag != "9.5.1" {
		t.Fatalf("representative = %+v", jobs[0])
	}
	if jobs[0].Version != "1.2.3" || jobs[0].Severity != "CRITICAL" {
		t.Fatalf("facts = %+v", jobs[0])
	}
	if len(jobs[0].Packages) != 3 {
		t.Fatalf("packages = %+v", jobs[0].Packages)
	}
	if len(jobs[0].InUse) != 2 {
		t.Fatalf("in use = %+v", jobs[0].InUse)
	}
	if jobs[1].CVEID != "CVE-2" || jobs[1].Digest != "sha256:new" {
		t.Fatalf("second = %+v", jobs[1])
	}
	if jobs[0].cveHash() == jobs[1].cveHash() {
		t.Fatal("different CVEs hashed the same")
	}
}

func TestResolveGroupDropsIdleOnlyCVEWhenInUse(t *testing.T) {
	records := []*statestore.ScanRecord{
		scanRow("app", "sha256:run", "1", 10, true, 1, "CVE-run", "nginx", "1", "2", "LOW"),
		scanRow("app", "sha256:idle", "2", 20, false, 0, "CVE-idle", "nginx", "1", "2", "LOW"),
	}
	jobs := resolveGroup(records, "app", []string{"CVE-idle", "CVE-run"}, true)
	if len(jobs) != 1 || jobs[0].CVEID != "CVE-run" {
		t.Fatalf("jobs = %+v", jobs)
	}
	all := resolveGroup(records, "app", []string{"CVE-idle"}, false)
	if len(all) != 1 || all[0].CVEID != "CVE-idle" || all[0].Digest != "sha256:run" || all[0].Version != "1" {
		t.Fatalf("representative should stay the in-use digest: %+v", all)
	}
	idleOnly := []*statestore.ScanRecord{
		scanRow("app", "sha256:idle", "2", 20, false, 0, "CVE-idle", "nginx", "1", "2", "LOW"),
	}
	fallback := resolveGroup(idleOnly, "app", []string{"CVE-idle"}, false)
	if len(fallback) != 1 || fallback[0].Digest != "sha256:idle" {
		t.Fatalf("idle fallback = %+v", fallback)
	}
	if resolveGroup(records, "app", []string{"CVE-idle"}, true) != nil {
		t.Fatal("idle CVE was triaged while only_in_use is on")
	}
}

func TestResolveGroupSkipsWhenNothingIsRunning(t *testing.T) {
	records := []*statestore.ScanRecord{
		scanRow("app", "sha256:idle", "1", 10, false, 0, "CVE-1", "nginx", "1", "2", "LOW"),
	}
	if resolveGroup(records, "app", []string{"CVE-1"}, true) != nil {
		t.Fatal("queued a repository with no in-use digest")
	}
}

func scanRow(repo, digest, tag string, created int64, inUse bool, placements int, cve, pkg, installed, fixed, severity string) *statestore.ScanRecord {
	record := &statestore.ScanRecord{
		Repository:     repo,
		Digest:         digest,
		Tag:            tag,
		ImageCreatedAt: created,
		RuntimeUsed:    inUse,
		Vulnerabilities: []types.VulnerabilityRecord{{
			CVEID:            cve,
			PackageName:      pkg,
			InstalledVersion: installed,
			FixedVersion:     fixed,
			Severity:         severity,
			Description:      "details for " + cve,
		}},
		PolicyFailureFindings: []types.PolicyFailureFinding{{CVEID: cve, PackageName: pkg}},
	}
	if placements > 0 {
		images := make([]statestore.RuntimeImage, placements)
		for i := range images {
			images[i] = statestore.RuntimeImage{ImageRef: repo, Tag: tag, Digest: digest}
		}
		record.Runtime = statestore.RuntimeInventory{"c": {"ns": images}}
	}
	return record
}

type findingsOnlyStore struct {
	statestore.StateStoreQuery
	list []*statestore.ScanRecord
	full map[string]*statestore.ScanRecord
}

func (f findingsOnlyStore) ListScans(context.Context, statestore.ScanFilter) ([]*statestore.ScanRecord, error) {
	return f.list, nil
}

func (f findingsOnlyStore) GetLastRepositoryScan(_ context.Context, _ string, digest string) (*statestore.ScanRecord, error) {
	return f.full[digest], nil
}

func TestResolveJobsLoadsFindingsListScansOmits(t *testing.T) {
	listed := &statestore.ScanRecord{
		Repository:            "app",
		Digest:                "sha256:run",
		Tag:                   "1.0",
		RuntimeUsed:           true,
		PolicyFailureFindings: []types.PolicyFailureFinding{{CVEID: "CVE-1", PackageName: "handlebars"}},
	}
	svc := &Service{
		settings: Settings{OnlyInUse: true},
		scans: findingsOnlyStore{
			list: []*statestore.ScanRecord{listed},
			full: map[string]*statestore.ScanRecord{"sha256:run": {Vulnerabilities: []types.VulnerabilityRecord{{
				CVEID: "CVE-1", Severity: "CRITICAL", PackageName: "handlebars",
				InstalledVersion: "4.7.9", FixedVersion: "4.7.10", Description: "lookupProperty bypass",
			}}}},
		},
	}
	jobs, _, err := svc.resolveJobs(context.Background(), []Job{{Repository: "app", CVEID: "CVE-1"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(jobs) != 1 {
		t.Fatalf("jobs = %+v", jobs)
	}
	job := jobs[0]
	if job.PackageName != "handlebars" || job.Version != "4.7.9" || job.FixedVersion != "4.7.10" || job.Severity != "CRITICAL" || job.Description != "lookupProperty bypass" {
		t.Fatalf("job facts = %+v", job)
	}
	prompt := cvePrompt(job, nil)
	for _, want := range []string{"Installed: 4.7.9", "Fixed: 4.7.10", "Severity: CRITICAL", "lookupProperty bypass", "dependency_sources"} {
		if !strings.Contains(prompt, want) {
			t.Fatalf("cve prompt is missing %q:\n%s", want, prompt)
		}
	}
}

// internal-1, 2026-12-03: discovery scanned idle tags of a new repository first.
// Their failures queued triage before the running digest had a scan, and the
// UI said the CVE was "no longer in the current scans".
func TestResolveJobsSaysWhenNoRunningDigestIsScanned(t *testing.T) {
	idle := &statestore.ScanRecord{
		Repository:            "app",
		Digest:                "sha256:idle",
		Tag:                   "sha-1",
		PolicyFailureFindings: []types.PolicyFailureFinding{{CVEID: "CVE-1", PackageName: "form-data"}},
	}
	svc := &Service{settings: Settings{OnlyInUse: true}, scans: findingsOnlyStore{list: []*statestore.ScanRecord{idle}}}

	jobs, code, err := svc.resolveJobs(context.Background(), []Job{{Repository: "app", CVEID: "CVE-1"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(jobs) != 0 || code != SkipRunningNotScanned {
		t.Fatalf("jobs = %+v, code = %q; want none and %q", jobs, code, SkipRunningNotScanned)
	}

	// Once the running digest is scanned but does not report the CVE, it is gone.
	running := &statestore.ScanRecord{Repository: "app", Digest: "sha256:run", Tag: "sha-2", RuntimeUsed: true}
	svc.scans = findingsOnlyStore{list: []*statestore.ScanRecord{idle, running}}
	jobs, code, err = svc.resolveJobs(context.Background(), []Job{{Repository: "app", CVEID: "CVE-1"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(jobs) != 0 || code != SkipNotInScans {
		t.Fatalf("jobs = %+v, code = %q; want none and %q", jobs, code, SkipNotInScans)
	}
}

// A failure that arrives while the same repository and CVE is pending runs once
// more after the pending job, which may have read the scans before it.
func TestEnqueueRerunsAFailureThatArrivesWhilePending(t *testing.T) {
	svc := &Service{jobs: make(chan Job, 4), pending: map[string]ActiveJob{}}

	if !svc.enqueue(Job{Repository: "app", CVEID: "CVE-1", ImageRef: "app:sha-1"}) {
		t.Fatal("first enqueue rejected")
	}
	first := <-svc.jobs
	// Already queued as far as callers are concerned, but remembered for a rerun.
	if svc.enqueue(Job{Repository: "app", CVEID: "CVE-1", ImageRef: "app:sha-2"}) {
		t.Fatal("second enqueue for a pending job reported a new queue entry")
	}
	svc.enqueue(Job{Repository: "app", CVEID: "CVE-1", ImageRef: "app:sha-3", Force: true})
	if len(svc.jobs) != 0 {
		t.Fatalf("queued %d jobs while one is pending, want 0", len(svc.jobs))
	}

	svc.finish(first)
	if len(svc.jobs) != 1 {
		t.Fatalf("after finish %d jobs queued, want 1 rerun", len(svc.jobs))
	}
	rerun := <-svc.jobs
	if rerun.ImageRef != "app:sha-3" || !rerun.Force {
		t.Errorf("rerun = %+v, want the newest failure, forced", rerun)
	}
	// A second finish of the old job must not drop the rerun's pending entry.
	svc.finish(first)
	if svc.Pending() != 1 {
		t.Errorf("pending = %d, want the rerun", svc.Pending())
	}
	svc.finish(rerun)
	if svc.Pending() != 0 || len(svc.jobs) != 0 {
		t.Errorf("after the rerun pending = %d, queued = %d; want 0, 0", svc.Pending(), len(svc.jobs))
	}
}
