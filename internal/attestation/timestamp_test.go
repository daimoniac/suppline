package attestation

import (
	"context"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/daimoniac/suppline/internal/config"
	"github.com/daimoniac/suppline/internal/policy"
	"github.com/daimoniac/suppline/internal/scanner"
	"github.com/daimoniac/suppline/internal/types"
)

// signedTimestamp reads the issue time the way Kyverno 1.20 does when an image carries
// more than one attestation of a predicate type: predicate.metadata.timestamp, RFC 3339.
// Kyverno fails verification when any candidate lacks it, because suppline's bundles
// carry neither a Rekor entry nor an RFC 3161 timestamp.
func signedTimestamp(t *testing.T, predicate []byte) time.Time {
	t.Helper()
	var doc struct {
		Metadata map[string]any `json:"metadata"`
	}
	if err := json.Unmarshal(predicate, &doc); err != nil {
		t.Fatalf("predicate is not JSON: %v", err)
	}
	raw, ok := doc.Metadata["timestamp"].(string)
	if !ok {
		t.Fatalf("predicate has no metadata.timestamp string: %s", predicate)
	}
	ts, err := time.Parse(time.RFC3339Nano, raw)
	if err != nil {
		t.Fatalf("metadata.timestamp %q is not RFC 3339: %v", raw, err)
	}
	return ts
}

func TestSCAIIsStampedWithItsIssueTime(t *testing.T) {
	generator := NewSCAIGenerator(&config.RegsyncConfig{}, slog.Default())
	issued := time.Date(2026, 12, 9, 7, 20, 44, 123456789, time.FixedZone("CET", 3600))
	generator.now = func() time.Time { return issued }

	// The scan time is older than the issue time, as with a cached scan result.
	result := &scanner.ScanResult{ScannedAt: time.Date(2026, 12, 8, 19, 7, 25, 0, time.UTC)}
	scai, err := generator.GenerateSCAI(context.Background(), "repo/app@sha256:abc", result, "repo/app", &policy.PolicyDecision{Passed: true})
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(scai)
	if err != nil {
		t.Fatal(err)
	}

	got := signedTimestamp(t, data)
	if !got.Equal(issued) {
		t.Fatalf("metadata.timestamp = %s, want the issue time %s", got, issued)
	}
	if got.Location() != time.UTC {
		t.Fatalf("metadata.timestamp must be UTC, got %s", got)
	}
}

func TestSCAIReissuedForOneDigestOrdersNewestLast(t *testing.T) {
	generator := NewSCAIGenerator(&config.RegsyncConfig{}, slog.Default())
	clock := time.Date(2026, 12, 7, 18, 58, 32, 0, time.UTC)
	generator.now = func() time.Time { return clock }
	result := &scanner.ScanResult{ScannedAt: clock}

	older, err := generator.GenerateSCAI(context.Background(), "repo/app@sha256:abc", result, "repo/app", &policy.PolicyDecision{Passed: true})
	if err != nil {
		t.Fatal(err)
	}
	clock = clock.Add(24 * time.Hour)
	newer, err := generator.GenerateSCAI(context.Background(), "repo/app@sha256:abc", result, "repo/app", &policy.PolicyDecision{Passed: true})
	if err != nil {
		t.Fatal(err)
	}

	olderJSON, _ := json.Marshal(older)
	newerJSON, _ := json.Marshal(newer)
	if !signedTimestamp(t, newerJSON).After(signedTimestamp(t, olderJSON)) {
		t.Fatalf("a reissued SCAI must carry a later metadata.timestamp\nolder: %s\nnewer: %s", olderJSON, newerJSON)
	}
}

func TestVEXPredicateIsStampedWithItsIssueTime(t *testing.T) {
	captured := filepath.Join(t.TempDir(), "predicate.json")
	// Copy the --predicate file before AttestVEX removes it.
	fakeBinDir := writeFakeCosign(t, `#!/bin/sh
while [ $# -gt 0 ]; do
  if [ "$1" = "--predicate" ]; then cp "$2" `+captured+`; fi
  shift
done
`)
	t.Setenv("PATH", fakeBinDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	before := time.Now().UTC()
	statements := []types.AppliedVEXStatement{{CVEID: "CVE-2026-1", State: types.VEXStateNotAffected}}
	if err := testAttestor(t).AttestVEX(context.Background(), "test-image:latest", statements); err != nil {
		t.Fatalf("AttestVEX: %v", err)
	}

	data, err := os.ReadFile(captured)
	if err != nil {
		t.Fatalf("fake cosign did not receive a predicate: %v", err)
	}
	got := signedTimestamp(t, data)
	if got.Before(before) || got.After(time.Now().UTC()) {
		t.Fatalf("metadata.timestamp %s is not the issue time", got)
	}
	var predicate VEXPredicate
	if err := json.Unmarshal(data, &predicate); err != nil {
		t.Fatal(err)
	}
	if !predicate.CreatedAt.Equal(got) {
		t.Fatalf("createdAt %s and metadata.timestamp %s must name the same moment", predicate.CreatedAt, got)
	}
}
