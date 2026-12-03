package policy

import (
	"context"
	"fmt"
	"log/slog"
	"testing"
	"time"

	"github.com/daimoniac/suppline/internal/scanner"
	"github.com/daimoniac/suppline/internal/types"
)

func TestEngine_Evaluate_NoCriticalVulnerabilities(t *testing.T) {
	engine, err := NewEngine(slog.Default(), PolicyConfig{
		Expression: "criticalCount == 0",
	})
	if err != nil {
		t.Fatalf("failed to create engine: %v", err)
	}
	ctx := context.Background()

	result := &scanner.ScanResult{
		ImageRef: "test/image:v1",
		Vulnerabilities: []types.Vulnerability{
			{ID: "CVE-2024-0001", Severity: "HIGH", PackageName: "pkg1"},
			{ID: "CVE-2024-0002", Severity: "MEDIUM", PackageName: "pkg2"},
			{ID: "CVE-2024-0003", Severity: "LOW", PackageName: "pkg3"},
		},
	}

	decision, err := engine.Evaluate(ctx, "test/image:v1", result, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if !decision.Passed {
		t.Errorf("expected policy to pass, got failed")
	}

	if !decision.ShouldAttest {
		t.Errorf("expected ShouldAttest to be true")
	}

	if decision.CriticalVulnCount != 0 {
		t.Errorf("expected 0 critical vulnerabilities, got %d", decision.CriticalVulnCount)
	}
}

func TestEngine_Evaluate_CriticalVulnerabilitiesPresent(t *testing.T) {
	engine, err := NewEngine(slog.Default(), PolicyConfig{
		Expression: "criticalCount == 0",
	})
	if err != nil {
		t.Fatalf("failed to create engine: %v", err)
	}
	ctx := context.Background()

	result := &scanner.ScanResult{
		ImageRef: "test/image:v1",
		Vulnerabilities: []types.Vulnerability{
			{ID: "CVE-2024-0001", Severity: "CRITICAL", PackageName: "pkg1"},
			{ID: "CVE-2024-0002", Severity: "CRITICAL", PackageName: "pkg2"},
			{ID: "CVE-2024-0003", Severity: "HIGH", PackageName: "pkg3"},
		},
	}

	decision, err := engine.Evaluate(ctx, "test/image:v1", result, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if decision.Passed {
		t.Errorf("expected policy to fail, got passed")
	}

	if !decision.ShouldAttest {
		t.Errorf("expected ShouldAttest to be true")
	}

	if decision.CriticalVulnCount != 2 {
		t.Errorf("expected 2 critical vulnerabilities, got %d", decision.CriticalVulnCount)
	}
}

func TestEngine_Evaluate_ExemptedCVEs(t *testing.T) {
	engine, err := NewEngine(slog.Default(), PolicyConfig{
		Expression: "criticalCount == 0",
	})
	if err != nil {
		t.Fatalf("failed to create engine: %v", err)
	}
	ctx := context.Background()

	result := &scanner.ScanResult{
		ImageRef: "test/image:v1",
		Vulnerabilities: []types.Vulnerability{
			{ID: "CVE-2024-0001", Severity: "CRITICAL", PackageName: "pkg1"},
			{ID: "CVE-2024-0002", Severity: "CRITICAL", PackageName: "pkg2"},
			{ID: "CVE-2024-0003", Severity: "CRITICAL", PackageName: "pkg3"},
		},
	}

	vexStatements := []types.VEXStatement{
		{
			ID:     "CVE-2024-0001",
			State:  types.VEXStateNotAffected,
			Detail: "accepted risk, no fix available",
		},
		{
			ID:     "CVE-2024-0002",
			State:  types.VEXStateNotAffected,
			Detail: "temporary VEX statement",
		},
	}

	decision, err := engine.Evaluate(ctx, "test/image:v1", result, vexStatements)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if decision.Passed {
		t.Errorf("expected policy to fail (1 critical remaining), got passed")
	}

	if decision.CriticalVulnCount != 1 {
		t.Errorf("expected 1 critical vulnerability, got %d", decision.CriticalVulnCount)
	}

	if decision.ExemptedVulnCount != 2 {
		t.Errorf("expected 2 exempted vulnerabilities, got %d", decision.ExemptedVulnCount)
	}

	if len(decision.ExemptedCVEs) != 2 {
		t.Errorf("expected 2 exempted CVE IDs, got %d", len(decision.ExemptedCVEs))
	}
}

func TestEngine_Evaluate_AllCriticalVulnerabilitiesExempted(t *testing.T) {
	engine, err := NewEngine(slog.Default(), PolicyConfig{
		Expression: "criticalCount == 0",
	})
	if err != nil {
		t.Fatalf("failed to create engine: %v", err)
	}
	ctx := context.Background()

	result := &scanner.ScanResult{
		ImageRef: "test/image:v1",
		Vulnerabilities: []types.Vulnerability{
			{ID: "CVE-2024-0001", Severity: "CRITICAL", PackageName: "pkg1"},
			{ID: "CVE-2024-0002", Severity: "CRITICAL", PackageName: "pkg2"},
		},
	}

	vexStatements := []types.VEXStatement{
		{
			ID:     "CVE-2024-0001",
			State:  types.VEXStateNotAffected,
			Detail: "accepted risk",
		},
		{
			ID:     "CVE-2024-0002",
			State:  types.VEXStateNotAffected,
			Detail: "no fix available",
		},
	}

	decision, err := engine.Evaluate(ctx, "test/image:v1", result, vexStatements)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if !decision.Passed {
		t.Errorf("expected policy to pass (all critical exempted), got failed")
	}

	if decision.CriticalVulnCount != 0 {
		t.Errorf("expected 0 critical vulnerabilities, got %d", decision.CriticalVulnCount)
	}

	if decision.ExemptedVulnCount != 2 {
		t.Errorf("expected 2 exempted vulnerabilities, got %d", decision.ExemptedVulnCount)
	}
}

func TestEngine_Evaluate_ExpiredVEXStatement(t *testing.T) {
	engine, err := NewEngine(slog.Default(), PolicyConfig{
		Expression: "criticalCount == 0",
	})
	if err != nil {
		t.Fatalf("failed to create engine: %v", err)
	}
	ctx := context.Background()

	result := &scanner.ScanResult{
		ImageRef: "test/image:v1",
		Vulnerabilities: []types.Vulnerability{
			{ID: "CVE-2024-0001", Severity: "CRITICAL", PackageName: "pkg1"},
		},
	}

	expiredTime := time.Now().Add(-24 * time.Hour).Unix()
	vexStatements := []types.VEXStatement{
		{
			ID:        "CVE-2024-0001",
			State:     types.VEXStateNotAffected,
			Detail:    "temporary VEX statement",
			ExpiresAt: &expiredTime,
		},
	}

	decision, err := engine.Evaluate(ctx, "test/image:v1", result, vexStatements)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if decision.Passed {
		t.Errorf("expected policy to fail (VEX statement expired), got passed")
	}

	if decision.CriticalVulnCount != 1 {
		t.Errorf("expected 1 critical vulnerability, got %d", decision.CriticalVulnCount)
	}

	if decision.ExemptedVulnCount != 0 {
		t.Errorf("expected 0 exempted vulnerabilities (expired), got %d", decision.ExemptedVulnCount)
	}
}

func TestEngine_Evaluate_ActiveVEXStatement(t *testing.T) {
	engine, err := NewEngine(slog.Default(), PolicyConfig{
		Expression: "criticalCount == 0",
	})
	if err != nil {
		t.Fatalf("failed to create engine: %v", err)
	}
	ctx := context.Background()

	result := &scanner.ScanResult{
		ImageRef: "test/image:v1",
		Vulnerabilities: []types.Vulnerability{
			{ID: "CVE-2024-0001", Severity: "CRITICAL", PackageName: "pkg1"},
		},
	}

	futureTime := time.Now().Add(30 * 24 * time.Hour).Unix()
	vexStatements := []types.VEXStatement{
		{
			ID:        "CVE-2024-0001",
			State:     types.VEXStateNotAffected,
			Detail:    "temporary VEX statement",
			ExpiresAt: &futureTime,
		},
	}

	decision, err := engine.Evaluate(ctx, "test/image:v1", result, vexStatements)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if !decision.Passed {
		t.Errorf("expected policy to pass (VEX statement active), got failed")
	}

	if decision.CriticalVulnCount != 0 {
		t.Errorf("expected 0 critical vulnerabilities, got %d", decision.CriticalVulnCount)
	}

	if decision.ExemptedVulnCount != 1 {
		t.Errorf("expected 1 exempted vulnerability, got %d", decision.ExemptedVulnCount)
	}
}

func TestEngine_Evaluate_ExpiringVEXStatementWarning(t *testing.T) {
	engine, err := NewEngine(slog.Default(), PolicyConfig{
		Expression: "criticalCount == 0",
	})
	if err != nil {
		t.Fatalf("failed to create engine: %v", err)
	}
	ctx := context.Background()

	result := &scanner.ScanResult{
		ImageRef: "test/image:v1",
		Vulnerabilities: []types.Vulnerability{
			{ID: "CVE-2024-0001", Severity: "CRITICAL", PackageName: "pkg1"},
		},
	}

	// VEX statement expires in 3 days (within 7-day warning window)
	expiringTime := time.Now().Add(3 * 24 * time.Hour).Unix()
	vexStatements := []types.VEXStatement{
		{
			ID:        "CVE-2024-0001",
			State:     types.VEXStateNotAffected,
			Detail:    "expiring soon",
			ExpiresAt: &expiringTime,
		},
	}

	decision, err := engine.Evaluate(ctx, "test/image:v1", result, vexStatements)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if !decision.Passed {
		t.Errorf("expected policy to pass (VEX statement still active), got failed")
	}

	if len(decision.ExpiringVEXStatements) != 1 {
		t.Errorf("expected 1 expiring VEX statement warning, got %d", len(decision.ExpiringVEXStatements))
	}

	if len(decision.ExpiringVEXStatements) > 0 {
		expiring := decision.ExpiringVEXStatements[0]
		if expiring.CVEID != "CVE-2024-0001" {
			t.Errorf("expected CVE-2024-0001, got %s", expiring.CVEID)
		}
		if expiring.DaysUntil != 3 { // 3 days = 72 hours, integer division gives 3
			t.Errorf("expected 3 days until expiry, got %d", expiring.DaysUntil)
		}
	}
}

func TestEngine_Evaluate_NoExpiringVEXStatementWarning(t *testing.T) {
	engine, err := NewEngine(slog.Default(), PolicyConfig{
		Expression: "criticalCount == 0",
	})
	if err != nil {
		t.Fatalf("failed to create engine: %v", err)
	}
	ctx := context.Background()

	result := &scanner.ScanResult{
		ImageRef: "test/image:v1",
		Vulnerabilities: []types.Vulnerability{
			{ID: "CVE-2024-0001", Severity: "CRITICAL", PackageName: "pkg1"},
		},
	}

	// VEX statement expires in 30 days (outside 7-day warning window)
	futureTime := time.Now().Add(30 * 24 * time.Hour).Unix()
	vexStatements := []types.VEXStatement{
		{
			ID:        "CVE-2024-0001",
			State:     types.VEXStateNotAffected,
			Detail:    "not expiring soon",
			ExpiresAt: &futureTime,
		},
	}

	decision, err := engine.Evaluate(ctx, "test/image:v1", result, vexStatements)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(decision.ExpiringVEXStatements) != 0 {
		t.Errorf("expected 0 expiring VEX statement warnings, got %d", len(decision.ExpiringVEXStatements))
	}
}

func TestEngine_Evaluate_PermanentVEXStatement(t *testing.T) {
	engine, err := NewEngine(slog.Default(), PolicyConfig{
		Expression: "criticalCount == 0",
	})
	if err != nil {
		t.Fatalf("failed to create engine: %v", err)
	}
	ctx := context.Background()

	result := &scanner.ScanResult{
		ImageRef: "test/image:v1",
		Vulnerabilities: []types.Vulnerability{
			{ID: "CVE-2024-0001", Severity: "CRITICAL", PackageName: "pkg1"},
		},
	}

	// VEX statement with no expiry date (permanent)
	vexStatements := []types.VEXStatement{
		{
			ID:        "CVE-2024-0001",
			State:     types.VEXStateNotAffected,
			Detail:    "permanent VEX statement",
			ExpiresAt: nil,
		},
	}

	decision, err := engine.Evaluate(ctx, "test/image:v1", result, vexStatements)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if !decision.Passed {
		t.Errorf("expected policy to pass (permanent VEX statement), got failed")
	}

	if len(decision.ExpiringVEXStatements) != 0 {
		t.Errorf("expected 0 expiring VEX statement warnings for permanent VEX statement, got %d", len(decision.ExpiringVEXStatements))
	}
}

func TestEngine_Evaluate_NilScanResult(t *testing.T) {
	engine, err := NewEngine(slog.Default(), PolicyConfig{
		Expression: "criticalCount == 0",
	})
	if err != nil {
		t.Fatalf("failed to create engine: %v", err)
	}
	ctx := context.Background()

	_, err = engine.Evaluate(ctx, "test/image:v1", nil, nil)
	if err == nil {
		t.Errorf("expected error for nil scan result, got nil")
	}
}

func TestEngine_Evaluate_EmptyVulnerabilities(t *testing.T) {
	engine, err := NewEngine(slog.Default(), PolicyConfig{
		Expression: "criticalCount == 0",
	})
	if err != nil {
		t.Fatalf("failed to create engine: %v", err)
	}
	ctx := context.Background()

	result := &scanner.ScanResult{
		ImageRef:        "test/image:v1",
		Vulnerabilities: []types.Vulnerability{},
	}

	decision, err := engine.Evaluate(ctx, "test/image:v1", result, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if !decision.Passed {
		t.Errorf("expected policy to pass (no vulnerabilities), got failed")
	}

	if decision.CriticalVulnCount != 0 {
		t.Errorf("expected 0 critical vulnerabilities, got %d", decision.CriticalVulnCount)
	}
}

func TestEngine_SetExpiryWarningWindow(t *testing.T) {
	engine, err := NewEngine(slog.Default(), PolicyConfig{
		Expression: "criticalCount == 0",
	})
	if err != nil {
		t.Fatalf("failed to create engine: %v", err)
	}

	// Set custom warning window to 14 days
	engine.SetExpiryWarningWindow(14 * 24 * time.Hour)

	ctx := context.Background()
	result := &scanner.ScanResult{
		ImageRef: "test/image:v1",
		Vulnerabilities: []types.Vulnerability{
			{ID: "CVE-2024-0001", Severity: "CRITICAL", PackageName: "pkg1"},
		},
	}

	// VEX statement expires in 10 days (within 14-day window)
	expiringTime := time.Now().Add(10 * 24 * time.Hour).Unix()
	vexStatements := []types.VEXStatement{
		{
			ID:        "CVE-2024-0001",
			State:     types.VEXStateNotAffected,
			Detail:    "expiring within custom window",
			ExpiresAt: &expiringTime,
		},
	}

	decision, err := engine.Evaluate(ctx, "test/image:v1", result, vexStatements)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(decision.ExpiringVEXStatements) != 1 {
		t.Errorf("expected 1 expiring VEX statement warning with custom window, got %d", len(decision.ExpiringVEXStatements))
	}
}

// CEL-specific tests

func TestEngine_CEL_BlockHighAndCritical(t *testing.T) {
	engine, err := NewEngine(slog.Default(), PolicyConfig{
		Expression:     "criticalCount == 0 && highCount == 0",
		FailureMessage: "critical or high vulnerabilities found",
	})
	if err != nil {
		t.Fatalf("failed to create engine: %v", err)
	}
	ctx := context.Background()

	result := &scanner.ScanResult{
		ImageRef: "test/image:v1",
		Vulnerabilities: []types.Vulnerability{
			{ID: "CVE-2024-0001", Severity: "HIGH", PackageName: "pkg1"},
			{ID: "CVE-2024-0002", Severity: "MEDIUM", PackageName: "pkg2"},
		},
	}

	decision, err := engine.Evaluate(ctx, "test/image:v1", result, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if decision.Passed {
		t.Errorf("expected policy to fail (high vulnerability present), got passed")
	}

	if decision.Reason != "critical or high vulnerabilities found" {
		t.Errorf("expected custom failure message, got: %s", decision.Reason)
	}
}

func TestEngine_CEL_PolicyFailureFindings_ByExpressionMatch(t *testing.T) {
	engine, err := NewEngine(slog.Default(), PolicyConfig{
		Expression: `vulnerabilities.filter(v, v.id == "CVE-2024-7777" && v.packageName == "openssl" && !v.exempted).size() == 0`,
	})
	if err != nil {
		t.Fatalf("failed to create engine: %v", err)
	}

	result := &scanner.ScanResult{
		ImageRef: "test/image:v1",
		Vulnerabilities: []types.Vulnerability{
			{ID: "CVE-2024-7777", Severity: "HIGH", PackageName: "openssl"},
			{ID: "CVE-2024-1111", Severity: "LOW", PackageName: "zlib"},
		},
	}

	decision, err := engine.Evaluate(context.Background(), "test/image:v1", result, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if decision.Passed {
		t.Fatal("expected policy failure")
	}
	if len(decision.PolicyFailureFindings) != 1 {
		t.Fatalf("expected exactly one finding, got %d", len(decision.PolicyFailureFindings))
	}
	if decision.PolicyFailureFindings[0].CVEID != "CVE-2024-7777" || decision.PolicyFailureFindings[0].PackageName != "openssl" {
		t.Fatalf("unexpected finding: %+v", decision.PolicyFailureFindings[0])
	}
}

func TestEngine_CEL_PolicyFailureFindings_CooperativeContributors(t *testing.T) {
	engine, err := NewEngine(slog.Default(), PolicyConfig{
		Expression: "highCount == 0",
	})
	if err != nil {
		t.Fatalf("failed to create engine: %v", err)
	}

	result := &scanner.ScanResult{
		ImageRef: "test/image:v1",
		Vulnerabilities: []types.Vulnerability{
			{ID: "CVE-2024-0001", Severity: "HIGH", PackageName: "pkg1"},
			{ID: "CVE-2024-0002", Severity: "HIGH", PackageName: "pkg2"},
		},
	}

	decision, err := engine.Evaluate(context.Background(), "test/image:v1", result, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if decision.Passed {
		t.Fatal("expected policy failure")
	}
	if len(decision.PolicyFailureFindings) != 2 {
		t.Fatalf("expected two cooperative contributors, got %+v", decision.PolicyFailureFindings)
	}
}

func TestEngine_CEL_PolicyFailureFindings_AllExpressionMatches(t *testing.T) {
	engine, err := NewEngine(slog.Default(), PolicyConfig{
		Expression: `vulnerabilities.filter(v,
			v.severity == "CRITICAL" &&
			v.fixedVersion != "" &&
			!v.exempted
		).size() == 0`,
	})
	if err != nil {
		t.Fatalf("failed to create engine: %v", err)
	}

	const count = 100
	vulnerabilities := make([]types.Vulnerability, 0, count+1)
	for i := 0; i < count; i++ {
		vulnerabilities = append(vulnerabilities, types.Vulnerability{
			ID:           fmt.Sprintf("CVE-2026-%04d", i),
			Severity:     "CRITICAL",
			PackageName:  fmt.Sprintf("pkg-%03d", i),
			FixedVersion: "2.0.0",
		})
	}
	vulnerabilities = append(vulnerabilities, types.Vulnerability{
		ID:          "CVE-2026-9999",
		Severity:    "CRITICAL",
		PackageName: "unfixed",
	})

	decision, err := engine.Evaluate(context.Background(), "test/image:v1", &scanner.ScanResult{
		ImageRef:        "test/image:v1",
		Vulnerabilities: vulnerabilities,
	}, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if decision.Passed {
		t.Fatal("expected policy failure")
	}
	if len(decision.PolicyFailureFindings) != count {
		t.Fatalf("expected all %d fixable critical findings, got %d", count, len(decision.PolicyFailureFindings))
	}
}

func TestEngine_CEL_PolicyFailureFindings_ThresholdAlternatives(t *testing.T) {
	engine, err := NewEngine(slog.Default(), PolicyConfig{
		Expression: "highCount < 5",
	})
	if err != nil {
		t.Fatalf("failed to create engine: %v", err)
	}

	const count = 10
	vulnerabilities := make([]types.Vulnerability, 0, count)
	for i := 0; i < count; i++ {
		vulnerabilities = append(vulnerabilities, types.Vulnerability{
			ID:          fmt.Sprintf("CVE-2026-%04d", i),
			Severity:    "HIGH",
			PackageName: fmt.Sprintf("pkg-%03d", i),
		})
	}

	decision, err := engine.Evaluate(context.Background(), "test/image:v1", &scanner.ScanResult{
		ImageRef:        "test/image:v1",
		Vulnerabilities: vulnerabilities,
	}, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if decision.Passed {
		t.Fatal("expected policy failure")
	}
	if len(decision.PolicyFailureFindings) != count {
		t.Fatalf("expected all %d interchangeable threshold findings, got %+v", count, decision.PolicyFailureFindings)
	}
}

func TestEngine_CEL_BlockMediumAndAbove(t *testing.T) {
	engine, err := NewEngine(slog.Default(), PolicyConfig{
		Expression: "criticalCount == 0 && highCount == 0 && mediumCount == 0",
	})
	if err != nil {
		t.Fatalf("failed to create engine: %v", err)
	}
	ctx := context.Background()

	result := &scanner.ScanResult{
		ImageRef: "test/image:v1",
		Vulnerabilities: []types.Vulnerability{
			{ID: "CVE-2024-0001", Severity: "MEDIUM", PackageName: "pkg1"},
			{ID: "CVE-2024-0002", Severity: "LOW", PackageName: "pkg2"},
		},
	}

	decision, err := engine.Evaluate(ctx, "test/image:v1", result, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if decision.Passed {
		t.Errorf("expected policy to fail (medium vulnerability present), got passed")
	}
}

func TestEngine_CEL_AllowVulnsWithoutFix(t *testing.T) {
	engine, err := NewEngine(slog.Default(), PolicyConfig{
		Expression: `vulnerabilities.filter(v, v.severity == "CRITICAL" && v.fixedVersion != "" && !v.exempted).size() == 0`,
	})
	if err != nil {
		t.Fatalf("failed to create engine: %v", err)
	}
	ctx := context.Background()

	result := &scanner.ScanResult{
		ImageRef: "test/image:v1",
		Vulnerabilities: []types.Vulnerability{
			{ID: "CVE-2024-0001", Severity: "CRITICAL", PackageName: "pkg1", FixedVersion: ""},      // No fix - should pass
			{ID: "CVE-2024-0002", Severity: "CRITICAL", PackageName: "pkg2", FixedVersion: "1.2.3"}, // Has fix - should fail
		},
	}

	decision, err := engine.Evaluate(ctx, "test/image:v1", result, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if decision.Passed {
		t.Errorf("expected policy to fail (critical with fix available), got passed")
	}
}

func TestEngine_CEL_ComplexExpression(t *testing.T) {
	engine, err := NewEngine(slog.Default(), PolicyConfig{
		Expression: `(criticalCount == 0 && highCount <= 2) || exemptedCount >= 5`,
	})
	if err != nil {
		t.Fatalf("failed to create engine: %v", err)
	}
	ctx := context.Background()

	result := &scanner.ScanResult{
		ImageRef: "test/image:v1",
		Vulnerabilities: []types.Vulnerability{
			{ID: "CVE-2024-0001", Severity: "HIGH", PackageName: "pkg1"},
			{ID: "CVE-2024-0002", Severity: "HIGH", PackageName: "pkg2"},
		},
	}

	decision, err := engine.Evaluate(ctx, "test/image:v1", result, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if !decision.Passed {
		t.Errorf("expected policy to pass (2 high vulns allowed), got failed")
	}
}

func TestEngine_CEL_InvalidExpression(t *testing.T) {
	_, err := NewEngine(slog.Default(), PolicyConfig{
		Expression: "invalid syntax here!",
	})
	if err == nil {
		t.Errorf("expected error for invalid CEL expression, got nil")
	}
}

func TestEngine_CEL_NonBooleanExpression(t *testing.T) {
	_, err := NewEngine(slog.Default(), PolicyConfig{
		Expression: "criticalCount + highCount", // Returns int, not bool
	})
	if err == nil {
		t.Errorf("expected error for non-boolean expression, got nil")
	}
}

func TestEngine_CEL_DefaultPolicy(t *testing.T) {
	// Test that empty config gets default policy
	engine, err := NewEngine(slog.Default(), PolicyConfig{})
	if err != nil {
		t.Fatalf("failed to create engine with default policy: %v", err)
	}

	ctx := context.Background()
	result := &scanner.ScanResult{
		ImageRef: "test/image:v1",
		Vulnerabilities: []types.Vulnerability{
			{ID: "CVE-2024-0001", Severity: "HIGH", PackageName: "pkg1"},
		},
	}

	decision, err := engine.Evaluate(ctx, "test/image:v1", result, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Default policy should only block critical
	if !decision.Passed {
		t.Errorf("expected default policy to pass (only high vuln), got failed")
	}
}

func TestEngine_Evaluate_MixedExpiredAndActiveVEXStatements(t *testing.T) {
	engine, err := NewEngine(slog.Default(), PolicyConfig{
		Expression: "criticalCount == 0",
	})
	if err != nil {
		t.Fatalf("failed to create engine: %v", err)
	}
	ctx := context.Background()

	result := &scanner.ScanResult{
		ImageRef: "test/image:v1",
		Vulnerabilities: []types.Vulnerability{
			{ID: "CVE-2024-0001", Severity: "CRITICAL", PackageName: "pkg1"},
			{ID: "CVE-2024-0002", Severity: "CRITICAL", PackageName: "pkg2"},
			{ID: "CVE-2024-0003", Severity: "CRITICAL", PackageName: "pkg3"},
			{ID: "CVE-2024-0004", Severity: "HIGH", PackageName: "pkg4"},
		},
	}

	expiredTime := time.Now().Add(-24 * time.Hour).Unix()
	futureTime := time.Now().Add(30 * 24 * time.Hour).Unix()

	vexStatements := []types.VEXStatement{
		{
			ID:        "CVE-2024-0001",
			State:     types.VEXStateNotAffected,
			Detail:    "expired VEX statement",
			ExpiresAt: &expiredTime,
		},
		{
			ID:        "CVE-2024-0002",
			State:     types.VEXStateNotAffected,
			Detail:    "active VEX statement",
			ExpiresAt: &futureTime,
		},
		{
			ID:        "CVE-2024-0003",
			State:     types.VEXStateNotAffected,
			Detail:    "permanent VEX statement",
			ExpiresAt: nil,
		},
	}

	decision, err := engine.Evaluate(ctx, "test/image:v1", result, vexStatements)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Should fail because CVE-2024-0001 VEX statement is expired (1 critical remains)
	if decision.Passed {
		t.Errorf("expected policy to fail (1 critical with expired VEX statement), got passed")
	}

	// Should have 1 critical (CVE-2024-0001 with expired VEX statement)
	if decision.CriticalVulnCount != 1 {
		t.Errorf("expected 1 critical vulnerability, got %d", decision.CriticalVulnCount)
	}

	// Should have 2 exempted (CVE-2024-0002 and CVE-2024-0003)
	if decision.ExemptedVulnCount != 2 {
		t.Errorf("expected 2 exempted vulnerabilities, got %d", decision.ExemptedVulnCount)
	}

	// Check that only active VEX statements are in the list
	if len(decision.ExemptedCVEs) != 2 {
		t.Errorf("expected 2 exempted CVE IDs, got %d", len(decision.ExemptedCVEs))
	}

	// Verify the expired CVE is not in the exempted list
	for _, cveID := range decision.ExemptedCVEs {
		if cveID == "CVE-2024-0001" {
			t.Errorf("expired CVE-2024-0001 should not be in exempted list")
		}
	}
}

func TestEngine_Evaluate_AllVEXStatementsExpired(t *testing.T) {
	engine, err := NewEngine(slog.Default(), PolicyConfig{
		Expression: "criticalCount == 0 && highCount == 0",
	})
	if err != nil {
		t.Fatalf("failed to create engine: %v", err)
	}
	ctx := context.Background()

	result := &scanner.ScanResult{
		ImageRef: "test/image:v1",
		Vulnerabilities: []types.Vulnerability{
			{ID: "CVE-2024-0001", Severity: "CRITICAL", PackageName: "pkg1"},
			{ID: "CVE-2024-0002", Severity: "HIGH", PackageName: "pkg2"},
		},
	}

	expiredTime1 := time.Now().Add(-48 * time.Hour).Unix()
	expiredTime2 := time.Now().Add(-1 * time.Hour).Unix()

	vexStatements := []types.VEXStatement{
		{
			ID:        "CVE-2024-0001",
			State:     types.VEXStateNotAffected,
			Detail:    "expired 2 days ago",
			ExpiresAt: &expiredTime1,
		},
		{
			ID:        "CVE-2024-0002",
			State:     types.VEXStateNotAffected,
			Detail:    "expired 1 hour ago",
			ExpiresAt: &expiredTime2,
		},
	}

	decision, err := engine.Evaluate(ctx, "test/image:v1", result, vexStatements)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Should fail because all VEX statements are expired
	if decision.Passed {
		t.Errorf("expected policy to fail (all VEX statements expired), got passed")
	}

	// Should have 1 critical and 1 high (no active VEX statements)
	if decision.CriticalVulnCount != 1 {
		t.Errorf("expected 1 critical vulnerability, got %d", decision.CriticalVulnCount)
	}

	// Should have 0 exempted (all expired)
	if decision.ExemptedVulnCount != 0 {
		t.Errorf("expected 0 exempted vulnerabilities, got %d", decision.ExemptedVulnCount)
	}

	if len(decision.ExemptedCVEs) != 0 {
		t.Errorf("expected 0 exempted CVE IDs, got %d", len(decision.ExemptedCVEs))
	}
}

func TestEngine_Evaluate_ExpiredVEXStatementWithCELFilter(t *testing.T) {
	// Test that expired VEX statements work correctly with CEL expressions that reference exempted field.
	engine, err := NewEngine(slog.Default(), PolicyConfig{
		Expression: `vulnerabilities.filter(v, v.severity == "CRITICAL" && !v.exempted).size() == 0`,
	})
	if err != nil {
		t.Fatalf("failed to create engine: %v", err)
	}
	ctx := context.Background()

	result := &scanner.ScanResult{
		ImageRef: "test/image:v1",
		Vulnerabilities: []types.Vulnerability{
			{ID: "CVE-2024-0001", Severity: "CRITICAL", PackageName: "pkg1"},
			{ID: "CVE-2024-0002", Severity: "CRITICAL", PackageName: "pkg2"},
		},
	}

	expiredTime := time.Now().Add(-24 * time.Hour).Unix()
	futureTime := time.Now().Add(30 * 24 * time.Hour).Unix()

	vexStatements := []types.VEXStatement{
		{
			ID:        "CVE-2024-0001",
			State:     types.VEXStateNotAffected,
			Detail:    "expired VEX statement",
			ExpiresAt: &expiredTime,
		},
		{
			ID:        "CVE-2024-0002",
			State:     types.VEXStateNotAffected,
			Detail:    "active VEX statement",
			ExpiresAt: &futureTime,
		},
	}

	decision, err := engine.Evaluate(ctx, "test/image:v1", result, vexStatements)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Should fail because CVE-2024-0001 has expired VEX statement and is not marked as exempted
	if decision.Passed {
		t.Errorf("expected policy to fail (1 critical not exempted due to expiry), got passed")
	}

	// Only CVE-2024-0002 should be exempted
	if decision.ExemptedVulnCount != 1 {
		t.Errorf("expected 1 exempted vulnerability, got %d", decision.ExemptedVulnCount)
	}
}

func evaluateCooldown(t *testing.T, cooldown time.Duration, vulns []types.Vulnerability, firstSeen, created *time.Time, now time.Time) *PolicyDecision {
	t.Helper()
	engine, err := NewEngine(slog.Default(), PolicyConfig{Expression: "criticalCount == 0", Cooldown: cooldown})
	if err != nil {
		t.Fatalf("failed to create engine: %v", err)
	}
	decision, err := engine.Evaluate(context.Background(), "test/image:v1", &scanner.ScanResult{
		ImageRef:        "test/image:v1",
		Vulnerabilities: vulns,
		ScannedAt:       now,
		FirstSeenAt:     firstSeen,
		ImageCreatedAt:  created,
	}, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	return decision
}

// A passing image stays pending while its cooldown runs. The image's own
// created date never counts: a publisher sets it, and reproducible builds set
// it to 1970.
func TestEngine_Evaluate_CooldownPendingCountsFromFirstSeenOnly(t *testing.T) {
	now := time.Now().UTC()
	firstSeen := now.Add(-48 * time.Hour)
	created := time.Unix(0, 0).UTC()

	decision := evaluateCooldown(t, 7*24*time.Hour, nil, &firstSeen, &created, now)

	if decision.Status != PolicyStatusPending || decision.Passed || decision.ShouldAttest {
		t.Fatalf("decision = %+v, want pending without attestation", decision)
	}
	if decision.ReleaseAgeSource != "first_seen" {
		t.Errorf("age source = %q, want first_seen", decision.ReleaseAgeSource)
	}
	if decision.ReleaseAgeSeconds != int64((48 * time.Hour).Seconds()) {
		t.Errorf("age seconds = %d, want 48h", decision.ReleaseAgeSeconds)
	}
	if decision.MinimumReleaseAgeSeconds != int64((7 * 24 * time.Hour).Seconds()) {
		t.Errorf("cooldown seconds = %d, want 7d", decision.MinimumReleaseAgeSeconds)
	}
}

func TestEngine_Evaluate_CooldownOverPasses(t *testing.T) {
	now := time.Now().UTC()
	firstSeen := now.Add(-48 * time.Hour)

	decision := evaluateCooldown(t, 24*time.Hour, nil, &firstSeen, nil, now)

	if decision.Status != PolicyStatusPassed || !decision.Passed || !decision.ShouldAttest {
		t.Fatalf("decision = %+v, want passed and attested", decision)
	}
}

// No clock runs for a grandfathered or released image.
func TestEngine_Evaluate_CooldownWithoutClockPasses(t *testing.T) {
	decision := evaluateCooldown(t, 24*time.Hour, nil, nil, nil, time.Now().UTC())

	if decision.Status != PolicyStatusPassed {
		t.Fatalf("status = %s, want passed", decision.Status)
	}
}

// A failing image fails during its cooldown, so it can be triaged at once.
func TestEngine_Evaluate_CooldownFailureIsNotPending(t *testing.T) {
	now := time.Now().UTC()
	firstSeen := now.Add(-time.Hour)
	vulns := []types.Vulnerability{{ID: "CVE-2026-0001", Severity: "CRITICAL", PackageName: "openssl"}}

	decision := evaluateCooldown(t, 7*24*time.Hour, vulns, &firstSeen, nil, now)

	if decision.Status != PolicyStatusFailed {
		t.Fatalf("status = %s, want failed", decision.Status)
	}
}

func TestEngine_Evaluate_ExemptingVEXStates(t *testing.T) {
	engine, err := NewEngine(slog.Default(), PolicyConfig{Expression: "criticalCount == 0"})
	if err != nil {
		t.Fatalf("failed to create engine: %v", err)
	}
	tests := []struct {
		state  types.VEXAnalysisState
		exempt bool
	}{
		{types.VEXStateNotAffected, true},
		{types.VEXStateFalsePositive, true},
		{types.VEXStateResolved, false},
		{types.VEXStateResolvedWithPedigree, false},
		{types.VEXStateAffected, false},
		{types.VEXStateInTriage, false},
	}
	for _, tt := range tests {
		t.Run(string(tt.state), func(t *testing.T) {
			result := &scanner.ScanResult{
				ImageRef:        "test/image:v1",
				Vulnerabilities: []types.Vulnerability{{ID: "CVE-2024-0001", Severity: "CRITICAL", PackageName: "nginx"}},
			}
			statements := []types.VEXStatement{{ID: "CVE-2024-0001", State: tt.state, Detail: "reason"}}
			decision, err := engine.Evaluate(context.Background(), "test/image:v1", result, statements)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if decision.Passed != tt.exempt {
				t.Errorf("state %s: passed = %v, want %v", tt.state, decision.Passed, tt.exempt)
			}
		})
	}
}

func TestEngine_Evaluate_ImageVEXCountsAsExempted(t *testing.T) {
	engine, err := NewEngine(slog.Default(), PolicyConfig{Expression: "criticalCount == 0 && exemptedCount == 2"})
	if err != nil {
		t.Fatalf("failed to create engine: %v", err)
	}
	result := &scanner.ScanResult{
		ImageRef: "test/image:v1",
		// Trivy already dropped CVE-2026-2 and CVE-2026-3 (vex-oci); only the config-exempted one is left.
		Vulnerabilities: []types.Vulnerability{{ID: "CVE-2026-1", Severity: "CRITICAL", PackageName: "pkg1"}},
		ImageVEX: []types.VEXStatement{
			{ID: "CVE-2026-1", State: types.VEXStateNotAffected, Source: types.VEXSourceImage},
			{ID: "CVE-2026-2", State: types.VEXStateNotAffected, Source: types.VEXSourceImage},
		},
	}
	config := []types.VEXStatement{{ID: "CVE-2026-1", State: types.VEXStateNotAffected}}

	decision, err := engine.Evaluate(context.Background(), "test/image:v1", result, config)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !decision.Passed {
		t.Errorf("expected pass, got %q", decision.Reason)
	}
	if decision.ExemptedVulnCount != 2 || len(decision.ExemptedCVEs) != 2 {
		t.Errorf("exempted = %d %v, want 2 without duplicates", decision.ExemptedVulnCount, decision.ExemptedCVEs)
	}
}
