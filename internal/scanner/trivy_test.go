package scanner

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/daimoniac/suppline/internal/config"
)

func TestNewTrivyScanner(t *testing.T) {
	// Test creating a new Trivy scanner with valid configuration
	cfg := config.ScannerConfig{
		ServerAddr:    "localhost:4954",
		Token:         "",
		CustomHeaders: make(map[string]string),
		Timeout:       300000000000, // 5 minutes in nanoseconds
		Insecure:      false,
	}

	// Note: This test will fail if Trivy server is not running
	// In a real environment, you would either:
	// 1. Mock the Trivy client
	// 2. Skip this test if Trivy is not available
	// 3. Use integration test tags
	scanner, err := NewTrivyScanner(cfg)
	if err != nil {
		// Expected to fail if Trivy server is not running
		t.Logf("Expected failure when Trivy server is not available: %v", err)
		return
	}

	if scanner == nil {
		t.Fatal("Expected scanner to be non-nil")
	}

	if scanner.serverAddr != cfg.ServerAddr {
		t.Errorf("Expected serverAddr %s, got %s", cfg.ServerAddr, scanner.serverAddr)
	}

	if scanner.timeout != cfg.Timeout {
		t.Errorf("Expected timeout %v, got %v", cfg.Timeout, scanner.timeout)
	}
}

func TestScannerInterface(t *testing.T) {
	// Verify that TrivyScanner implements Scanner interface
	var _ Scanner = (*TrivyScanner)(nil)
}

// makeFakeTrivy creates a fake "trivy" shell script in a temp directory.
// The script writes all its arguments to argsLog (space-joined per invocation),
// emits valid JSON when called for --format json, and creates the output file for
// --format cosign-vuln. Returns (tempDir, argsLogPath).
func makeFakeTrivy(t *testing.T) (string, string) {
	t.Helper()
	tmpDir := t.TempDir()
	argsLog := filepath.Join(tmpDir, "args.log")

	script := `#!/bin/sh
echo "$*" >> ` + argsLog + `
found_output=0
for arg in "$@"; do
  case "$arg" in
    json) printf '{"Results":[]}\n'; exit 0 ;;
  esac
  if [ $found_output -eq 1 ]; then
    echo '{}' > "$arg"
    found_output=0
  fi
  [ "$arg" = "--output" ] && found_output=1
done
exit 0
`
	scriptPath := filepath.Join(tmpDir, "trivy")
	if err := os.WriteFile(scriptPath, []byte(script), 0750); err != nil {
		t.Fatalf("failed to write fake trivy script: %v", err)
	}
	return tmpDir, argsLog
}

func TestScanVulnerabilities_VEXRepoFlag(t *testing.T) {
	tests := []struct {
		name          string
		useVEXRepo    bool
		wantVEXInArgs bool
	}{
		{
			name:          "useVEXRepo true injects --vex repo",
			useVEXRepo:    true,
			wantVEXInArgs: true,
		},
		{
			name:          "useVEXRepo false omits --vex flag",
			useVEXRepo:    false,
			wantVEXInArgs: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fakeDir, argsLog := makeFakeTrivy(t)
			t.Setenv("PATH", fakeDir+":"+os.Getenv("PATH"))

			cfg := config.ScannerConfig{
				ServerAddr: "localhost:4954",
				Timeout:    5 * time.Second,
			}
			scanner, err := NewTrivyScanner(cfg)
			if err != nil {
				t.Fatalf("NewTrivyScanner: %v", err)
			}

			ctx := context.Background()
			if _, err := scanner.ScanVulnerabilities(ctx, "myregistry/nginx@sha256:abc123", VEXSources{Repo: tc.useVEXRepo}); err != nil {
				t.Fatalf("ScanVulnerabilities failed: %v", err)
			}

			rawBytes, readErr := os.ReadFile(argsLog)
			if readErr != nil {
				t.Fatalf("args log not found: %v", readErr)
			}
			content := string(rawBytes)

			if !strings.Contains(content, "--skip-version-check") {
				t.Errorf("expected '--skip-version-check' in trivy args but not found; args log:\n%s", content)
			}
			hasVEX := strings.Contains(content, "--vex repo --skip-vex-repo-update")
			if tc.wantVEXInArgs && !hasVEX {
				t.Errorf("expected '--vex repo --skip-vex-repo-update' in trivy args but not found; args log:\n%s", content)
			}
			if !tc.wantVEXInArgs && hasVEX {
				t.Errorf("expected '--vex repo' NOT in trivy args but found; args log:\n%s", content)
			}
			// The scanner, not the scan, updates the repository: once, before the scans.
			wantUpdates := 0
			if tc.wantVEXInArgs {
				wantUpdates = 1
				if !strings.HasPrefix(content, "vex repo download\n") {
					t.Errorf("expected trivy vex repo download before the scans; args log:\n%s", content)
				}
			}
			if got := strings.Count(content, "vex repo download"); got != wantUpdates {
				t.Errorf("trivy vex repo download ran %d times, want %d; args log:\n%s", got, wantUpdates, content)
			}
		})
	}
}

func TestScanVulnerabilities_VEXOCIFlag(t *testing.T) {
	fakeDir, argsLog := makeFakeTrivy(t)
	t.Setenv("PATH", fakeDir+":"+os.Getenv("PATH"))

	scanner, err := NewTrivyScanner(config.ScannerConfig{ServerAddr: "localhost:4954", Timeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("NewTrivyScanner: %v", err)
	}
	if _, err := scanner.ScanVulnerabilities(context.Background(), "myregistry/app@sha256:abc123", VEXSources{Repo: true, OCI: true}); err != nil {
		t.Fatalf("ScanVulnerabilities failed: %v", err)
	}

	raw, err := os.ReadFile(argsLog)
	if err != nil {
		t.Fatalf("args log not found: %v", err)
	}
	var jsonRun, cosignRun string
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		switch {
		case strings.Contains(line, "--format json"):
			jsonRun = line
		case strings.Contains(line, "--format cosign-vuln"):
			cosignRun = line
		}
	}
	if !strings.Contains(jsonRun, "--vex oci --vex repo --skip-vex-repo-update --show-suppressed") {
		t.Errorf("json run should apply image VEX first and report suppressed findings; got:\n%s", jsonRun)
	}
	if !strings.Contains(cosignRun, "--vex oci --vex repo --skip-vex-repo-update") || strings.Contains(cosignRun, "--show-suppressed") {
		t.Errorf("cosign-vuln run should apply both VEX sources without --show-suppressed; got:\n%s", cosignRun)
	}
}

// TestScanVulnerabilities_VEXRepoUpdate checks that concurrent scans never run
// while Trivy updates the VEX repository, and that the update runs once per
// vexRepoCheckInterval. Trivy moves the repository aside during an update, and
// overlapping updates from separate trivy processes have left it empty.
func TestScanVulnerabilities_VEXRepoUpdate(t *testing.T) {
	tmpDir := t.TempDir()
	eventLog := filepath.Join(tmpDir, "events.log")
	// Scans block until the gate file exists.
	gate := filepath.Join(tmpDir, "gate")
	script := `#!/bin/sh
case "$*" in
  "vex repo download")
    echo update-start >> ` + eventLog + `
    sleep 0.2
    echo update-end >> ` + eventLog + `
    exit 0 ;;
esac
echo scan-start >> ` + eventLog + `
while [ ! -f ` + gate + ` ]; do sleep 0.01; done
echo scan-end >> ` + eventLog + `
for arg in "$@"; do
  [ "$arg" = json ] && printf '{"Results":[]}\n'
done
exit 0
`
	if err := os.WriteFile(filepath.Join(tmpDir, "trivy"), []byte(script), 0750); err != nil {
		t.Fatalf("failed to write fake trivy script: %v", err)
	}
	t.Setenv("PATH", tmpDir+":"+os.Getenv("PATH"))

	scanner, err := NewTrivyScanner(config.ScannerConfig{ServerAddr: "localhost:4954", Timeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("NewTrivyScanner: %v", err)
	}

	var wg sync.WaitGroup
	errs := make(chan error, 16)
	startScan := func() {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := scanner.ScanVulnerabilities(context.Background(), "myregistry/app@sha256:abc123", VEXSources{Repo: true}); err != nil {
				errs <- err
			}
		}()
	}
	waitScans := func() {
		t.Helper()
		wg.Wait()
		select {
		case err := <-errs:
			raw, _ := os.ReadFile(eventLog)
			t.Fatalf("ScanVulnerabilities failed: %v; events:\n%s", err, raw)
		default:
		}
	}
	scanConcurrently := func() {
		t.Helper()
		for range 4 {
			startScan()
		}
		waitScans()
	}

	// events checks that no scan overlaps an update and returns how many updates ran.
	events := func() int {
		t.Helper()
		raw, err := os.ReadFile(eventLog)
		if err != nil {
			t.Fatalf("event log not found: %v", err)
		}
		lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
		updates, scans := 0, 0
		for i, line := range lines {
			switch line {
			case "update-start":
				if scans != 0 {
					t.Fatalf("update started while %d scans ran; events:\n%s", scans, raw)
				}
				if i+1 >= len(lines) || lines[i+1] != "update-end" {
					t.Fatalf("a scan ran during the update; events:\n%s", raw)
				}
				updates++
			case "scan-start":
				scans++
			case "scan-end":
				scans--
			}
		}
		return updates
	}

	if err := os.WriteFile(gate, nil, 0o600); err != nil {
		t.Fatalf("open gate: %v", err)
	}
	scanConcurrently()
	if got := events(); got != 1 {
		t.Fatalf("updates after the first scans = %d, want 1", got)
	}

	scanConcurrently()
	if got := events(); got != 1 {
		t.Fatalf("updates within vexRepoCheckInterval = %d, want still 1", got)
	}

	// A scan is running when the interval passes: the next scan's update has
	// to wait for it. The running scan holds vexRepoMu, so the interval is set
	// to run out shortly after the scan starts.
	if err := os.Remove(gate); err != nil {
		t.Fatalf("close gate: %v", err)
	}
	dueAt := time.Now().Add(time.Second)
	scanner.vexRepoMu.Lock()
	scanner.vexRepoCheckedAt = dueAt.Add(-vexRepoCheckInterval)
	scanner.vexRepoMu.Unlock()
	startScan()
	for !strings.HasSuffix(readFile(t, eventLog), "scan-start\n") {
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(time.Until(dueAt))
	startScan()
	time.Sleep(300 * time.Millisecond) // room for a wrong update to start
	if err := os.WriteFile(gate, nil, 0o600); err != nil {
		t.Fatalf("open gate: %v", err)
	}
	waitScans()
	if got := events(); got != 2 {
		t.Fatalf("updates once vexRepoCheckInterval passed = %d, want 2", got)
	}
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(raw)
}
