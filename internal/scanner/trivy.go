package scanner

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"sync"
	"time"

	"github.com/daimoniac/suppline/internal/config"
	"github.com/daimoniac/suppline/internal/errors"
)

// TrivyScanner implements Scanner using Trivy CLI in client-server mode
type TrivyScanner struct {
	serverAddr       string
	token            string
	customHeaders    map[string]string
	timeout          time.Duration
	insecure         bool
	localFallback    bool // retry without --server when server-mode scan fails
	dockerConfigPath string
	logger           *slog.Logger

	// vexRepoMu keeps --vex repo scans and VEX repository updates apart.
	// Scans hold it for reading. An update holds it for writing: Trivy moves
	// the repository aside while it checks for a new version, and its own lock
	// covers one trivy process only. Concurrent scans that each updated the
	// repository have left it empty, which silently turns VEX Hub off.
	vexRepoMu sync.RWMutex
	// vexRepoCheckedAt is when UpdateVEXRepo last ran. vexRepoMu guards it.
	vexRepoCheckedAt time.Time
}

// vexRepoCheckInterval is how often a scan that reads the VEX repository first
// asks Trivy to update it. Trivy downloads only once its own update interval
// (24h for VEX Hub) has passed; until then the update is a local no-op.
const vexRepoCheckInterval = time.Hour

// NewTrivyScanner creates a new Trivy scanner client
func NewTrivyScanner(cfg config.ScannerConfig) (*TrivyScanner, error) {
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}

	scanner := &TrivyScanner{
		serverAddr:    cfg.ServerAddr,
		token:         cfg.Token,
		customHeaders: cfg.CustomHeaders,
		timeout:       cfg.Timeout,
		insecure:      cfg.Insecure,
		localFallback: cfg.LocalFallback,
		logger:        logger,
	}

	// Generate Docker config from suppline.yml if registry credentials are needed
	if cfg.RegsyncPath != "" {
		dockerConfigPath, err := GenerateDockerConfigFromRegsync(cfg.RegsyncPath)
		if err != nil {
			scanner.logger.Warn("failed to generate docker config from regsync", "error", err)
		} else {
			scanner.dockerConfigPath = dockerConfigPath
			scanner.logger.Info("generated docker config for registry authentication", "path", dockerConfigPath)
		}
	}

	return scanner, nil
}

func (s *TrivyScanner) trivyCmd(ctx context.Context, imageRef string, args []string) (*exec.Cmd, *bytes.Buffer, *bytes.Buffer, func()) {
	// --skip-version-check is an image-scan flag. server, version, and vex reject it.
	cmdArgs := args
	if len(args) > 0 {
		cmdArgs = append([]string{args[0], "--skip-version-check"}, args[1:]...)
	}
	cmd := exec.CommandContext(ctx, "trivy", cmdArgs...)
	var stdout, stderr bytes.Buffer
	relay := newTrivyLogRelay(s.logger, imageRef)
	cmd.Stdout = &stdout
	cmd.Stderr = io.MultiWriter(&stderr, relay)
	if s.dockerConfigPath != "" {
		cmd.Env = append(os.Environ(), fmt.Sprintf("DOCKER_CONFIG=%s", s.dockerConfigPath))
	}
	return cmd, &stdout, &stderr, relay.Flush
}

// UpdateVEXRepo runs `trivy vex repo download` while no scan reads the VEX
// repository. A failure keeps the copy already on disk, and scans go on with it.
func (s *TrivyScanner) UpdateVEXRepo(ctx context.Context) {
	s.vexRepoMu.Lock()
	defer s.vexRepoMu.Unlock()
	s.updateVEXRepoLocked(ctx)
}

func (s *TrivyScanner) updateVEXRepoLocked(ctx context.Context) {
	s.vexRepoCheckedAt = time.Now()

	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "trivy", "vex", "repo", "download")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		s.logger.Warn("failed to update the Trivy VEX repository; scans use the copy on disk, if any",
			"error", err,
			"stderr", stderr.String())
		return
	}
	s.logger.Debug("Trivy VEX repository up to date")
}

// readVEXRepo returns with vexRepoMu held for reading when vex.Repo is set,
// after updating the repository if vexRepoCheckInterval has passed. Call the
// returned function when the scan is done.
func (s *TrivyScanner) readVEXRepo(ctx context.Context, vex VEXSources) (release func()) {
	if !vex.Repo {
		return func() {}
	}

	s.vexRepoMu.RLock()
	if time.Since(s.vexRepoCheckedAt) < vexRepoCheckInterval {
		return s.vexRepoMu.RUnlock
	}
	s.vexRepoMu.RUnlock()

	s.vexRepoMu.Lock()
	// Another scan may have updated the repository while this one waited.
	if time.Since(s.vexRepoCheckedAt) >= vexRepoCheckInterval {
		s.updateVEXRepoLocked(ctx)
	}
	s.vexRepoMu.Unlock()

	s.vexRepoMu.RLock()
	return s.vexRepoMu.RUnlock
}

// HealthCheck reports Trivy connectivity status
func (s *TrivyScanner) HealthCheck(ctx context.Context) error {
	// Check if trivy command is available
	cmd := exec.CommandContext(ctx, "trivy", "version")
	if err := cmd.Run(); err != nil {
		return errors.NewPermanentf("trivy command not available: %w", err)
	}
	return nil
}

// GenerateSBOM creates CycloneDX SBOM via Trivy
func (s *TrivyScanner) GenerateSBOM(ctx context.Context, imageRef string) (*SBOM, error) {
	startTime := time.Now()
	s.logger.Debug("invoking Trivy for SBOM generation", "image_ref", imageRef, "start_time", startTime)

	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()

	// Build trivy command for SBOM generation
	args := []string{
		"image",
		"--format", "cyclonedx",
		"--server", fmt.Sprintf("http://%s", s.serverAddr), // Trivy server is mandatory
	}

	// Add token if configured
	if s.token != "" {
		args = append(args, "--token", s.token)
	}

	args = append(args, imageRef)

	cmd, stdout, stderr, flushLogs := s.trivyCmd(ctx, imageRef, args)
	defer flushLogs()

	if err := cmd.Run(); err != nil {
		duration := time.Since(startTime)
		s.logger.Error("Trivy SBOM generation failed",
			"image_ref", imageRef,
			"duration", duration,
			"error", err)
		serverStderr := stderr.String()

		// If local fallback is enabled, retry without --server using local Trivy DB
		if s.localFallback {
			s.logger.Warn("retrying SBOM generation without server (local fallback)",
				"image_ref", imageRef,
				"server_stderr", serverStderr)
			result, fallbackErr := s.generateSBOMLocal(ctx, imageRef)
			if fallbackErr != nil {
				s.logger.Error("local fallback SBOM generation also failed",
					"image_ref", imageRef,
					"error", fallbackErr)
				// Return original server error so the error message reflects the root cause
				return nil, errors.NewTransientf("failed to generate SBOM for %s: %w, stderr: %s", imageRef, err, serverStderr)
			}
			s.logger.Info("SBOM generation succeeded via local fallback", "image_ref", imageRef)
			return result, nil
		}

		// SBOM generation failures are typically transient (network, timeout, registry issues)
		return nil, errors.NewTransientf("failed to generate SBOM for %s: %w, stderr: %s", imageRef, err, serverStderr)
	}

	duration := time.Since(startTime)
	s.logger.Debug("Trivy SBOM generation completed",
		"image_ref", imageRef,
		"duration", duration,
		"sbom_size_bytes", stdout.Len())

	return &SBOM{
		Format:  "cyclonedx",
		Version: "1.5",
		Data:    stdout.Bytes(),
		Created: time.Now(),
	}, nil
}

// trivyScanResponse represents the JSON output from trivy
type trivyScanResponse struct {
	Results  []trivyResult `json:"Results"`
	Metadata struct {
		OS struct {
			Family string `json:"Family"`
			Name   string `json:"Name"`
			EOSL   bool   `json:"EOSL"`
		} `json:"OS"`
	} `json:"Metadata"`
}

type trivyResult struct {
	Target          string               `json:"Target"`
	Vulnerabilities []trivyVulnerability `json:"Vulnerabilities"`
	// ModifiedFindings are the findings a VEX source or ignore file suppressed
	// (--show-suppressed). Trivy marks the field experimental.
	ModifiedFindings []trivyModifiedFinding `json:"ExperimentalModifiedFindings"`
}

type trivyModifiedFinding struct {
	Type      string `json:"Type"`
	Status    string `json:"Status"`
	Statement string `json:"Statement"`
	Source    string `json:"Source"`
	Finding   struct {
		VulnerabilityID string `json:"VulnerabilityID"`
	} `json:"Finding"`
}

type trivyVulnerability struct {
	VulnerabilityID  string                   `json:"VulnerabilityID"`
	PkgName          string                   `json:"PkgName"`
	InstalledVersion string                   `json:"InstalledVersion"`
	FixedVersion     string                   `json:"FixedVersion"`
	Severity         string                   `json:"Severity"`
	Title            string                   `json:"Title"`
	Description      string                   `json:"Description"`
	References       []string                 `json:"References"`
	PrimaryURL       string                   `json:"PrimaryURL"`
	Status           string                   `json:"Status"`
	VendorSeverity   trivyVendorSeverity      `json:"VendorSeverity"`
	CVSS             map[string]trivyCVSSInfo `json:"CVSS"`
}

// ScanVulnerabilities performs vulnerability analysis via Trivy
// This method now generates BOTH JSON and cosign-vuln formats in a single scan to avoid redundant calls.
// vex selects the VEX sources Trivy applies (VEX Hub, the image's own attestation).
func (s *TrivyScanner) ScanVulnerabilities(ctx context.Context, imageRef string, vex VEXSources) (*ScanResult, error) {
	startTime := time.Now()
	s.logger.Debug("invoking Trivy for vulnerability scan (JSON + cosign-vuln)", "image_ref", imageRef, "start_time", startTime)

	defer s.readVEXRepo(ctx, vex)()

	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()

	// Create temp file for cosign-vuln format output
	tmpFile, err := os.CreateTemp("", "trivy-cosign-vuln-*.json")
	if err != nil {
		// Temp file creation failure is typically transient (disk space, permissions)
		return nil, errors.NewTransientf("failed to create temp file for cosign-vuln: %w", err)
	}
	defer os.Remove(tmpFile.Name())
	tmpFile.Close()

	// Build trivy command for vulnerability scanning (JSON format for parsing)
	args := []string{
		"image",
		"--format", "json",
		"--scanners", "vuln",
		"--server", fmt.Sprintf("http://%s", s.serverAddr), // Trivy server is mandatory
	}

	// Add token if configured
	if s.token != "" {
		args = append(args, "--token", s.token)
	}

	args = append(args, vex.args(true)...)
	args = append(args, imageRef)

	cmd, stdout, stderr, flushLogs := s.trivyCmd(ctx, imageRef, args)
	defer flushLogs()

	if err := cmd.Run(); err != nil {
		duration := time.Since(startTime)
		s.logger.Error("Trivy vulnerability scan failed",
			"image_ref", imageRef,
			"duration", duration,
			"error", err)
		serverStderr := stderr.String()

		// If local fallback is enabled, retry without --server using local Trivy DB
		if s.localFallback {
			s.logger.Warn("retrying vulnerability scan without server (local fallback)",
				"image_ref", imageRef,
				"server_stderr", serverStderr)
			result, fallbackErr := s.scanVulnerabilitiesLocal(ctx, imageRef, tmpFile.Name(), vex)
			if fallbackErr != nil {
				s.logger.Error("local fallback vulnerability scan also failed",
					"image_ref", imageRef,
					"error", fallbackErr)
				// Return original server error so the error message reflects the root cause
				return nil, errors.NewTransientf("failed to scan vulnerabilities for %s: %w, stderr: %s", imageRef, err, serverStderr)
			}
			s.logger.Info("vulnerability scan succeeded via local fallback", "image_ref", imageRef)
			return result, nil
		}

		// Vulnerability scan failures are typically transient (network, timeout, registry issues)
		return nil, errors.NewTransientf("failed to scan vulnerabilities for %s: %w, stderr: %s", imageRef, err, serverStderr)
	}

	// Parse JSON response
	var response trivyScanResponse
	if err := json.Unmarshal(stdout.Bytes(), &response); err != nil {
		// JSON parsing failure is permanent (bad trivy output format)
		return nil, errors.NewPermanentf("failed to parse trivy output: %w", err)
	}

	vulnerabilities, osEndOfLife := findingsFromTrivy(response)

	// Now generate cosign-vuln format (reuses cached scan data from Trivy)
	trivyArgs := []string{
		"image",
		"--format", "cosign-vuln",
		"--output", tmpFile.Name(),
		"--scanners", "vuln",
		"--server", fmt.Sprintf("http://%s", s.serverAddr), // Trivy server is mandatory
	}

	if s.token != "" {
		trivyArgs = append(trivyArgs, "--token", s.token)
	}

	trivyArgs = append(trivyArgs, vex.args(false)...)

	trivyArgs = append(trivyArgs, imageRef)

	cosignCmd, _, cosignStderr, flushCosignLogs := s.trivyCmd(ctx, imageRef, trivyArgs)
	defer flushCosignLogs()

	if err := cosignCmd.Run(); err != nil {
		s.logger.Warn("failed to generate cosign-vuln format (continuing without it)",
			"image_ref", imageRef,
			"error", err,
			"stderr", cosignStderr.String())
		// Don't fail the entire scan if cosign-vuln generation fails
	}

	// Read cosign-vuln data
	var cosignVulnData []byte
	if data, err := os.ReadFile(tmpFile.Name()); err == nil {
		cosignVulnData = data
		s.logger.Debug("cosign-vuln format generated",
			"image_ref", imageRef,
			"size_bytes", len(cosignVulnData))
	}

	duration := time.Since(startTime)
	s.logger.Debug("Trivy vulnerability scan completed",
		"image_ref", imageRef,
		"duration", duration,
		"vulnerability_count", len(vulnerabilities),
		"cosign_vuln_generated", len(cosignVulnData) > 0)

	return &ScanResult{
		ImageRef:        imageRef,
		Vulnerabilities: vulnerabilities,
		ScannedAt:       time.Now(),
		CosignVulnData:  cosignVulnData,
		ImageVEX:        imageVEXFromTrivy(response),
		OSEndOfLife:     osEndOfLife,
	}, nil
}

// generateSBOMLocal retries SBOM generation without --server, using the local Trivy DB.
func (s *TrivyScanner) generateSBOMLocal(ctx context.Context, imageRef string) (*SBOM, error) {
	args := []string{
		"image",
		"--format", "cyclonedx",
	}
	if s.insecure {
		args = append(args, "--insecure")
	}
	args = append(args, imageRef)

	cmd, stdout, stderr, flushLogs := s.trivyCmd(ctx, imageRef, args)
	defer flushLogs()

	if err := cmd.Run(); err != nil {
		return nil, errors.NewTransientf("local fallback SBOM failed for %s: %w, stderr: %s", imageRef, err, stderr.String())
	}

	return &SBOM{
		Format:  "cyclonedx",
		Version: "1.5",
		Data:    stdout.Bytes(),
		Created: time.Now(),
	}, nil
}

// scanVulnerabilitiesLocal retries vulnerability scanning without --server, using the local Trivy DB.
// cosignOutPath is the temp file path to write cosign-vuln output to.
func (s *TrivyScanner) scanVulnerabilitiesLocal(ctx context.Context, imageRef string, cosignOutPath string, vex VEXSources) (*ScanResult, error) {
	// JSON scan (no --quiet so Trivy can print DB download progress if needed)
	args := []string{
		"image",
		"--format", "json",
		"--scanners", "vuln",
	}
	if s.insecure {
		args = append(args, "--insecure")
	}
	args = append(args, vex.args(true)...)
	args = append(args, imageRef)

	cmd, stdout, stderr, flushLogs := s.trivyCmd(ctx, imageRef, args)
	defer flushLogs()

	if err := cmd.Run(); err != nil {
		return nil, errors.NewTransientf("local fallback vuln scan failed for %s: %w, stderr: %s", imageRef, err, stderr.String())
	}

	var response trivyScanResponse
	if err := json.Unmarshal(stdout.Bytes(), &response); err != nil {
		return nil, errors.NewPermanentf("failed to parse local fallback trivy output: %w", err)
	}

	vulnerabilities, osEndOfLife := findingsFromTrivy(response)

	// cosign-vuln format (best-effort)
	cosignArgs := []string{
		"image",
		"--format", "cosign-vuln",
		"--output", cosignOutPath,
		"--scanners", "vuln",
	}
	if s.insecure {
		cosignArgs = append(cosignArgs, "--insecure")
	}
	cosignArgs = append(cosignArgs, vex.args(false)...)
	cosignArgs = append(cosignArgs, imageRef)

	cosignCmd, _, cosignStderr, flushCosignLogs := s.trivyCmd(ctx, imageRef, cosignArgs)
	defer flushCosignLogs()
	if err := cosignCmd.Run(); err != nil {
		s.logger.Warn("local fallback cosign-vuln generation failed (continuing without it)",
			"image_ref", imageRef,
			"error", err,
			"stderr", cosignStderr.String())
	}

	var cosignVulnData []byte
	if data, err := os.ReadFile(cosignOutPath); err == nil {
		cosignVulnData = data
	}

	return &ScanResult{
		ImageRef:        imageRef,
		Vulnerabilities: vulnerabilities,
		ScannedAt:       time.Now(),
		CosignVulnData:  cosignVulnData,
		ImageVEX:        imageVEXFromTrivy(response),
		OSEndOfLife:     osEndOfLife,
	}, nil
}
