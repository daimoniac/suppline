package scanner

import (
	"encoding/json"
	"testing"

	"github.com/daimoniac/suppline/internal/types"
)

func TestFindingsFromTrivyReadsDistroFacts(t *testing.T) {
	const raw = `{
		"Metadata": {"OS": {"Family": "ubuntu", "Name": "24.04", "EOSL": true}},
		"Results": [{
			"Vulnerabilities": [
				{
					"VulnerabilityID": "CVE-2026-1",
					"PkgName": "openssl",
					"InstalledVersion": "1",
					"FixedVersion": "2",
					"Severity": "CRITICAL",
					"Status": "affected",
					"VendorSeverity": {"ubuntu": "low", "nvd": 4},
					"CVSS": {
						"ubuntu": {"V3Vector": "CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
						"nvd": {"V3Vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}
					}
				},
				{
					"VulnerabilityID": "CVE-2026-2",
					"PkgName": "libc",
					"InstalledVersion": "1",
					"Severity": "CRITICAL",
					"Status": "will_not_fix",
					"VendorSeverity": {"nvd": "CRITICAL"},
					"CVSS": {"nvd": {"V3Vector": "CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}
				},
				{
					"VulnerabilityID": "CVE-2026-3",
					"PkgName": "brotli",
					"InstalledVersion": "1",
					"Severity": "HIGH",
					"CVSS": {"redhat": {"V2Vector": "AV:P/AC:L/Au:N/C:P/I:N/A:N"}}
				}
			]
		}]
	}`

	var response trivyScanResponse
	if err := json.Unmarshal([]byte(raw), &response); err != nil {
		t.Fatal(err)
	}
	vulns, eosl := findingsFromTrivy(response)
	if !eosl {
		t.Fatal("OS end of life was not read")
	}
	if len(vulns) != 3 {
		t.Fatalf("findings = %d", len(vulns))
	}
	if vulns[0].VendorStatus != "affected" || vulns[0].VendorSeverity != "LOW" || vulns[0].AttackVector != "LOCAL" {
		t.Fatalf("ubuntu finding = %+v", vulns[0])
	}
	if vulns[1].VendorSeverity != "" || vulns[1].AttackVector != "ADJACENT" || vulns[1].VendorStatus != "will_not_fix" {
		t.Fatalf("nvd-only finding = %+v", vulns[1])
	}
	if vulns[2].AttackVector != "" || vulns[2].VendorSeverity != "" {
		t.Fatalf("unrelated source must not fill ubuntu facts: %+v", vulns[2])
	}
}

func TestDistroSeverityFollowsOSFamilyAlias(t *testing.T) {
	vendors := trivyVendorSeverity{"redhat": "MEDIUM", "nvd": "CRITICAL"}
	if got := distroSeverity("rocky", vendors); got != "MEDIUM" {
		t.Fatalf("rocky severity = %q", got)
	}
	if got := distroSeverity("", vendors); got != "" {
		t.Fatalf("missing OS family severity = %q", got)
	}
}

func TestVendorSeverityAcceptsNumericCodes(t *testing.T) {
	var vendors trivyVendorSeverity
	if err := json.Unmarshal([]byte(`{"debian": 3, "ubuntu": "medium"}`), &vendors); err != nil {
		t.Fatal(err)
	}
	if vendors["debian"] != "HIGH" || vendors["ubuntu"] != "MEDIUM" {
		t.Fatalf("severities = %#v", vendors)
	}
}

func TestImageVEXFromTrivy(t *testing.T) {
	// Shape of `trivy image --format json --vex oci --vex repo --show-suppressed` (v0.76.2).
	raw := `{"Results":[{"Target":"Node.js","Vulnerabilities":[{"VulnerabilityID":"CVE-2026-1","PkgName":"tar"}],
	"ExperimentalModifiedFindings":[
	 {"Type":"vulnerability","Status":"not_affected","Statement":"exempted via yarnrc.yml by developers",
	  "Source":"VEX attestation in OCI registry (pkg:oci/app@sha256:abc?repository_url=registry.example%2Fapp)",
	  "Finding":{"VulnerabilityID":"CVE-2026-137199","PkgName":"cross-spawn"}},
	 {"Type":"vulnerability","Status":"not_affected","Source":"VEX attestation in OCI registry (pkg:oci/app@sha256:abc)",
	  "Finding":{"VulnerabilityID":"CVE-2026-137199","PkgName":"cross-spawn","PkgPath":"other/node_modules/cross-spawn"}},
	 {"Type":"vulnerability","Status":"fixed","Source":"VEX attestation in OCI registry (pkg:oci/app@sha256:abc)",
	  "Finding":{"VulnerabilityID":"CVE-2026-2"}},
	 {"Type":"vulnerability","Status":"not_affected","Source":"VEX Repository: default (https://github.com/aquasecurity/vexhub)",
	  "Finding":{"VulnerabilityID":"CVE-2026-3"}},
	 {"Type":"vulnerability","Status":"ignored","Source":".trivyignore","Finding":{"VulnerabilityID":"CVE-2026-4"}}
	]}]}`
	var response trivyScanResponse
	if err := json.Unmarshal([]byte(raw), &response); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}

	got := imageVEXFromTrivy(response)
	want := []types.VEXStatement{
		{ID: "CVE-2026-137199", State: types.VEXStateNotAffected, Detail: "exempted via yarnrc.yml by developers", Source: types.VEXSourceImage},
		{ID: "CVE-2026-2", State: types.VEXStateResolved, Source: types.VEXSourceImage},
	}
	if len(got) != len(want) {
		t.Fatalf("imageVEXFromTrivy() = %+v, want %+v", got, want)
	}
	for i := range want {
		if got[i].ID != want[i].ID || got[i].State != want[i].State || got[i].Detail != want[i].Detail || got[i].Source != want[i].Source {
			t.Errorf("statement %d = %+v, want %+v", i, got[i], want[i])
		}
	}
}
