package yamledit

import (
	"errors"
	"strings"
	"testing"

	"github.com/daimoniac/suppline/internal/config"
	"gopkg.in/yaml.v3"
)

func TestSetAllowUnusedAddsKeyBelowTarget(t *testing.T) {
	updated, n, err := SetAllowUnused([]byte(sampleConfig), "registry.local/drop", true)
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("updated %d", n)
	}
	text := string(updated)
	if !strings.Contains(text, "    target: registry.local/drop:1.2.3\n    allowUnused: true\n    type: image\n") {
		t.Fatalf("allowUnused not placed below target:\n%s", text)
	}
	var parsed config.RegsyncConfig
	if err := yaml.Unmarshal(updated, &parsed); err != nil {
		t.Fatal(err)
	}
	if parsed.Sync[0].AllowUnused || !parsed.Sync[1].AllowUnused {
		t.Fatalf("allowUnused = %v, %v", parsed.Sync[0].AllowUnused, parsed.Sync[1].AllowUnused)
	}
	if !strings.HasPrefix(text, "# keep\n") {
		t.Fatal("comment lost")
	}
}

func TestSetAllowUnusedOnDashTargetLine(t *testing.T) {
	doc := "sync:\n  - target: registry.local/app\n    source: example.com/app\n    type: repository\n"
	updated, _, err := SetAllowUnused([]byte(doc), "registry.local/app", true)
	if err != nil {
		t.Fatal(err)
	}
	want := "sync:\n  - target: registry.local/app\n    allowUnused: true\n    source: example.com/app\n    type: repository\n"
	if string(updated) != want {
		t.Fatalf("got:\n%s", updated)
	}
}

func TestSetAllowUnusedInPlaceEntry(t *testing.T) {
	doc := "in-place:\n  - repository: registry.local/ci/app\n    scan-requesters: [ci]\n"
	updated, n, err := SetAllowUnused([]byte(doc), "registry.local/ci/app", true)
	if err != nil || n != 1 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	if !strings.Contains(string(updated), "  - repository: registry.local/ci/app\n    allowUnused: true\n") {
		t.Fatalf("got:\n%s", updated)
	}
}

func TestSetAllowUnusedRemovesKey(t *testing.T) {
	added, _, err := SetAllowUnused([]byte(sampleConfig), "registry.local/keep", true)
	if err != nil {
		t.Fatal(err)
	}
	removed, n, err := SetAllowUnused(added, "registry.local/keep", false)
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 || string(removed) != sampleConfig {
		t.Fatalf("n=%d, got:\n%s", n, removed)
	}
}

func TestSetAllowUnusedIsIdempotent(t *testing.T) {
	added, _, err := SetAllowUnused([]byte(sampleConfig), "registry.local/keep", true)
	if err != nil {
		t.Fatal(err)
	}
	again, n, err := SetAllowUnused(added, "registry.local/keep", true)
	if err != nil || n != 0 || string(again) != string(added) {
		t.Fatalf("n=%d err=%v", n, err)
	}
	unchanged, n, err := SetAllowUnused([]byte(sampleConfig), "registry.local/keep", false)
	if err != nil || n != 0 || string(unchanged) != sampleConfig {
		t.Fatalf("n=%d err=%v", n, err)
	}
}

func TestSetAllowUnusedReplacesFalse(t *testing.T) {
	doc := "sync:\n  - source: a\n    target: registry.local/app\n    allowUnused: false\n    type: repository\n"
	updated, n, err := SetAllowUnused([]byte(doc), "registry.local/app", true)
	if err != nil || n != 1 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	want := "sync:\n  - source: a\n    target: registry.local/app\n    allowUnused: true\n    type: repository\n"
	if string(updated) != want {
		t.Fatalf("got:\n%s", updated)
	}
}

func TestSetAllowUnusedUnknownRepository(t *testing.T) {
	_, _, err := SetAllowUnused([]byte(sampleConfig), "registry.local/missing", true)
	if !errors.Is(err, ErrNoMatch) {
		t.Fatalf("err = %v", err)
	}
}
