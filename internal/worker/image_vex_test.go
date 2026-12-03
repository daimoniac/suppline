package worker

import (
	"testing"

	"github.com/daimoniac/suppline/internal/types"
)

func TestWithImageVEX(t *testing.T) {
	configured := []types.VEXStatement{
		{ID: "CVE-config-exempt", State: types.VEXStateNotAffected, Detail: "hand-written", Source: types.VEXSourceManual},
		{ID: "CVE-config-affected", State: types.VEXStateAffected, Source: types.VEXSourceManual},
		{ID: "CVE-config-only", State: types.VEXStateNotAffected, Source: types.VEXSourceAuto},
	}
	image := []types.VEXStatement{
		{ID: "CVE-config-exempt", State: types.VEXStateNotAffected, Source: types.VEXSourceImage},
		{ID: "CVE-config-affected", State: types.VEXStateNotAffected, Source: types.VEXSourceImage},
		{ID: "CVE-image-only", State: types.VEXStateNotAffected, Source: types.VEXSourceImage},
	}

	got := withImageVEX(configured, image)

	want := []struct{ id, source string }{
		{"CVE-config-exempt", types.VEXSourceManual},  // configured exemption wins
		{"CVE-config-only", types.VEXSourceAuto},      // untouched
		{"CVE-config-affected", types.VEXSourceImage}, // Trivy suppressed it: image statement is the reason
		{"CVE-image-only", types.VEXSourceImage},
	}
	if len(got) != len(want) {
		t.Fatalf("withImageVEX() = %+v, want %d statements", got, len(want))
	}
	for i, w := range want {
		if got[i].ID != w.id || got[i].Source != w.source {
			t.Errorf("statement %d = %s/%s, want %s/%s", i, got[i].ID, got[i].Source, w.id, w.source)
		}
	}

	if same := withImageVEX(configured, nil); len(same) != len(configured) {
		t.Errorf("without image VEX the configured statements must pass through, got %+v", same)
	}
}

func TestFilterAppliedVEXStatementsRecordsImageSource(t *testing.T) {
	statements := []types.VEXStatement{
		{ID: "CVE-1", State: types.VEXStateNotAffected, Source: types.VEXSourceManual},
		{ID: "CVE-2", State: types.VEXStateNotAffected, Source: types.VEXSourceImage},
	}
	applied := types.FilterAppliedVEXStatements(statements, map[string]bool{"CVE-1": true, "CVE-2": true}, 1)
	if len(applied) != 2 || applied[0].Source != "" || applied[1].Source != types.VEXSourceImage {
		t.Errorf("applied = %+v, want config source unrecorded and image source kept", applied)
	}
}
