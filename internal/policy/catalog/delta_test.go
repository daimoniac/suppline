package catalog

import (
	"strings"
	"testing"

	"github.com/daimoniac/suppline/internal/config"
	"github.com/daimoniac/suppline/internal/types"
)

func deltaConfig(mutate func(*config.RegsyncConfig)) *config.RegsyncConfig {
	cfg := &config.RegsyncConfig{
		Defaults: config.Defaults{
			Policy: &config.PolicyConfig{Expression: "criticalCount == 0"},
			VEX: []types.VEXStatement{
				{ID: "CVE-shared", State: types.VEXStateNotAffected, Detail: "all repositories"},
				{ID: "MAL-2026-1", State: types.VEXStateFalsePositive},
			},
		},
		Sync: []config.SyncEntry{
			{Target: "registry.example/app", Type: "repository"},
			{Target: "registry.example/other", Type: "repository",
				VEX: []types.VEXStatement{{ID: "CVE-other", State: types.VEXStateNotAffected}}},
		},
	}
	if mutate != nil {
		mutate(cfg)
	}
	return cfg
}

func TestDecisionDeltaOf(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*config.RegsyncConfig)
		want   map[string]string // repository -> "all" or comma-joined IDs
	}{
		{
			name:   "unchanged",
			mutate: nil,
			want:   map[string]string{},
		},
		{
			name:   "removing a defaults statement scopes every repository to that ID",
			mutate: func(c *config.RegsyncConfig) { c.Defaults.VEX = c.Defaults.VEX[1:] },
			want:   map[string]string{"registry.example/app": "CVE-shared", "registry.example/other": "CVE-shared"},
		},
		{
			name: "editing and adding entry statements scopes to those IDs",
			mutate: func(c *config.RegsyncConfig) {
				c.Sync[1].VEX = []types.VEXStatement{
					{ID: "CVE-other", State: types.VEXStateNotAffected, Detail: "new reason"},
					{ID: "CVE-added", State: types.VEXStateNotAffected},
				}
			},
			want: map[string]string{"registry.example/other": "CVE-added,CVE-other"},
		},
		{
			name:   "a malicious-package statement rescans whole repositories",
			mutate: func(c *config.RegsyncConfig) { c.Defaults.VEX = c.Defaults.VEX[:1] },
			want:   map[string]string{"registry.example/app": "all", "registry.example/other": "all"},
		},
		{
			name:   "a policy change rescans whole repositories",
			mutate: func(c *config.RegsyncConfig) { c.Sync[0].Policy = &config.PolicyConfig{Expression: "highCount == 0"} },
			want:   map[string]string{"registry.example/app": "all"},
		},
		{
			name: "a VEX source toggle rescans whole repositories",
			mutate: func(c *config.RegsyncConfig) {
				on := true
				c.Sync[1].VEXOCI = &on
			},
			want: map[string]string{"registry.example/other": "all"},
		},
		{
			name: "an added repository is rescanned whole",
			mutate: func(c *config.RegsyncConfig) {
				c.Sync = append(c.Sync, config.SyncEntry{Target: "registry.example/new", Type: "repository"})
			},
			want: map[string]string{"registry.example/new": "all"},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := map[string]string{}
			for repository, scope := range DecisionDeltaOf(deltaConfig(nil), deltaConfig(test.mutate)) {
				if scope.All {
					got[repository] = "all"
				} else {
					got[repository] = strings.Join(scope.IDs, ",")
				}
			}
			if len(got) != len(test.want) {
				t.Fatalf("delta = %v, want %v", got, test.want)
			}
			for repository, want := range test.want {
				if got[repository] != want {
					t.Errorf("%s = %q, want %q (delta %v)", repository, got[repository], want, got)
				}
			}
		})
	}
}
