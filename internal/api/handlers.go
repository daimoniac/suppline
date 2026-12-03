package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/daimoniac/suppline/internal/integration"
	"github.com/daimoniac/suppline/internal/scanenqueue"
	"github.com/daimoniac/suppline/internal/statestore"
	"github.com/daimoniac/suppline/internal/types"
	"github.com/daimoniac/suppline/internal/version"
)

// handleGetScan retrieves a scan record with vulnerabilities for a specific digest
// @Summary Get scan by digest
// @Description Retrieve detailed scan information for a specific image digest
// @Tags Scans
// @Accept json
// @Produce json
// @Param digest path string true "Image digest (e.g., sha256:abc123...)"
// @Success 200 {object} statestore.ScanRecord
// @Failure 400 {object} map[string]string "Invalid digest format"
// @Failure 401 {object} map[string]string "Unauthorized"
// @Failure 404 {object} map[string]string "Scan not found"
// @Failure 500 {object} map[string]string "Internal server error"
// @Security BearerAuth
// @Router /scans/{digest} [get]
func (s *APIServer) handleGetScan(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	// Extract digest from URL path
	// Path format: /api/v1/scans/{digest}
	path := r.URL.Path
	prefix := "/api/v1/scans/"
	if !strings.HasPrefix(path, prefix) {
		s.respondError(w, http.StatusBadRequest, "Invalid path")
		return
	}

	digest := strings.TrimPrefix(path, prefix)
	if digest == "" {
		s.respondError(w, http.StatusBadRequest, "Digest is required")
		return
	}

	// Get scan record from state store
	record, err := s.stateStore.GetLastScan(r.Context(), digest)
	if err != nil {
		if errors.Is(err, statestore.ErrScanNotFound) {
			s.respondError(w, http.StatusNotFound, "Scan not found")
			return
		}
		s.respondStoreError(w, err, fmt.Sprintf("Failed to get scan: %v", err))
		return
	}

	// Load all tags for this digest (with composite unique constraint, multiple tags can point to same digest)
	tags, err := s.stateStore.GetTagsForDigest(r.Context(), digest)
	if err != nil {
		// Log error but don't fail the request
		s.logger.Error("failed to get tags for digest", "digest", digest, "error", err)
	} else {
		record.Tags = tags
	}

	// Enrich with current VEX metadata when needed.
	s.enrichScanRecord(record)
	kevCatalog := s.kevSnapshot().Catalog
	for i := range record.Vulnerabilities {
		record.Vulnerabilities[i].KEV = kevInfo(kevCatalog, record.Vulnerabilities[i].CVEID)
	}

	runtimeUsage, err := s.stateStore.GetRuntimeUsageForScan(r.Context(), record.Digest, record.Repository, record.Tag)
	if err != nil {
		s.logger.Error("failed to get runtime usage for scan", "digest", digest, "error", err)
	} else if runtimeUsage != nil {
		record.RuntimeUsed = runtimeUsage.RuntimeUsed
		record.Runtime = runtimeUsage.Runtime
	}

	s.respondJSON(w, http.StatusOK, record)
}

// handleListScans lists scan records with optional filters
// @Summary List scans
// @Description List all scans with optional filtering and pagination
// @Tags Scans
// @Accept json
// @Produce json
// @Param repository query string false "Filter by repository name"
// @Param in_use_mode query string false "Image usage: all (default), in_use, not_in_use, in_use_newer" Enums(all,in_use,not_in_use,in_use_newer)
// @Param policy_passed query boolean false "Filter by policy status"
// @Param max_age query int false "Maximum age of scans in seconds (e.g., 86400 for last 24 hours)"
// @Param sort_by query string false "Sort order: scanned_at_desc (default), scanned_at_asc, repository_asc, repository_desc, tag_asc, tag_desc, digest_asc, digest_desc, policy_passed_asc, policy_passed_desc" Enums(scanned_at_desc,scanned_at_asc,repository_asc,repository_desc,tag_asc,tag_desc,digest_asc,digest_desc,policy_passed_asc,policy_passed_desc)
// @Param limit query int false "Maximum number of results" default(100)
// @Param offset query int false "Pagination offset" default(0)
// @Success 200 {array} statestore.ScanRecord
// @Failure 401 {object} map[string]string "Unauthorized"
// @Failure 500 {object} map[string]string "Internal server error"
// @Security BearerAuth
// @Router /scans [get]
func (s *APIServer) handleListScans(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	// Parse query parameters
	imageUsage := parseImageUsageQuery(r)

	// policy_status ("passed","failed","pending") takes precedence over legacy policy_passed boolean
	policyStatus := parseQueryParam(r, "policy_status")
	filter := statestore.ScanFilter{
		Repository:   parseQueryParam(r, "repository"),
		PolicyStatus: policyStatus,
		ImageUsage:   imageUsage,
		MaxAge:       parseQueryParamInt(r, "max_age", 0),
		SortBy:       parseQueryParam(r, "sort_by"),
		Limit:        parseQueryParamInt(r, "limit", 100),
		Offset:       parseQueryParamInt(r, "offset", 0),
	}
	if policyStatus == "" {
		filter.PolicyPassed = parseQueryParamBool(r, "policy_passed")
	}

	// Get scans from state store (one pass for image-usage filters that need post-filtering).
	records, total, err := s.stateStore.ListScansWithTotal(r.Context(), filter)
	if err != nil {
		s.respondStoreError(w, err, fmt.Sprintf("Failed to list scans: %v", err))
		return
	}
	if records == nil {
		records = make([]*statestore.ScanRecord, 0)
	}

	// Enrich each record with current VEX metadata when needed.
	for _, record := range records {
		s.enrichScanRecord(record)
	}

	// Stream JSON response to avoid buffering large payloads
	w.Header().Set("X-Total-Count", fmt.Sprintf("%d", total))
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	encoder := json.NewEncoder(w)
	if err := encoder.Encode(records); err != nil {
		s.logger.Error("error encoding JSON response",
			"error", err.Error())
	}
}

// handleQueryVulnerabilities searches vulnerabilities across all scans
// @Summary Query vulnerabilities
// @Description Search for vulnerabilities across all scans with filtering
// @Tags Vulnerabilities
// @Accept json
// @Produce json
// @Param cve_id query string false "Filter by CVE ID"
// @Param severity query string false "Filter by severity (CRITICAL, HIGH, MEDIUM, LOW)"
// @Param package_name query string false "Filter by package name"
// @Param repository query string false "Filter by repository"
// @Param kev query boolean false "Only CVEs in the CISA Known Exploited Vulnerabilities catalog"
// @Param limit query int false "Maximum number of results" default(100)
// @Success 200 {array} types.VulnerabilityGroup
// @Failure 401 {object} map[string]string "Unauthorized"
// @Failure 500 {object} map[string]string "Internal server error"
// @Security BearerAuth
// @Router /vulnerabilities [get]
func (s *APIServer) handleQueryVulnerabilities(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	// Parse query parameters
	filter := statestore.VulnFilter{
		CVEID:       parseQueryParam(r, "cve_id"),
		Severity:    parseQueryParam(r, "severity"),
		PackageName: parseQueryParam(r, "package_name"),
		Repository:  parseQueryParam(r, "repository"),
	}
	kevSnapshot := s.kevSnapshot()
	if onlyKEV := parseQueryParamBool(r, "kev"); onlyKEV != nil && *onlyKEV {
		filter.OnlyCVEIDs = kevSnapshot.Catalog.IDs()
		if filter.OnlyCVEIDs == nil {
			filter.OnlyCVEIDs = []string{} // no catalog: nothing is known exploited
		}
	}

	// Sort parameters
	sortBy := parseQueryParam(r, "sort_by")   // "images" (default), "cve_id", "severity"
	sortDir := parseQueryParam(r, "sort_dir") // "desc" (default), "asc"
	if sortBy == "" {
		sortBy = "images"
	}
	if sortDir == "" {
		sortDir = "desc"
	}

	// Pagination parameters apply to grouped CVE results.
	limit := parseQueryParamInt(r, "limit", 10)
	offset := parseQueryParamInt(r, "offset", 0)
	includeDigestsParam := parseQueryParamBool(r, "include_digests")
	includeDigests := includeDigestsParam != nil && *includeDigestsParam

	cveIDs, totalGroups, err := s.stateStore.ListVulnerabilityCVEPage(r.Context(), filter, sortBy, sortDir, limit, offset)
	if err != nil {
		s.respondStoreError(w, err, fmt.Sprintf("Failed to list vulnerability groups: %v", err))
		return
	}

	pagedGroups := []*types.VulnerabilityGroup{}
	if len(cveIDs) > 0 {
		var grouped []*types.VulnerabilityGroup
		if includeDigests {
			vulnerabilities, err := s.stateStore.QueryVulnerabilitiesByCVEIDs(r.Context(), filter, cveIDs)
			if err != nil {
				s.respondStoreError(w, err, fmt.Sprintf("Failed to query vulnerabilities: %v", err))
				return
			}

			maxDigests := parseQueryParamInt(r, "max_digests", 200)
			grouped = s.groupVulnerabilitiesByCVE(vulnerabilities, sortBy, sortDir, maxDigests, true)
		} else {
			grouped, err = s.stateStore.ListVulnerabilityGroupSummariesByCVEIDs(r.Context(), filter, cveIDs)
			if err != nil {
				s.respondStoreError(w, err, fmt.Sprintf("Failed to list vulnerability group summaries: %v", err))
				return
			}
		}

		groupMap := make(map[string]*types.VulnerabilityGroup, len(grouped))
		for _, group := range grouped {
			groupMap[group.CVEID] = group
		}

		// Preserve SQL page order exactly.
		for _, cveID := range cveIDs {
			if group, ok := groupMap[cveID]; ok {
				group.KEV = kevInfo(kevSnapshot.Catalog, group.CVEID)
				pagedGroups = append(pagedGroups, group)
			}
		}
	}

	// Add total count header for UI pagination
	w.Header().Set("X-Total-Count", fmt.Sprintf("%d", totalGroups))
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)

	encoder := json.NewEncoder(w)
	if err := encoder.Encode(pagedGroups); err != nil {
		s.logger.Error("error encoding JSON response",
			"error", err,
			"path", r.URL.Path)
	}
}

// handleGetVulnerabilityDetails returns detailed affected digests for a single CVE.
// @Summary Get vulnerability details
// @Description Retrieve repository and digest details for a specific CVE ID
// @Tags Vulnerabilities
// @Accept json
// @Produce json
// @Param cve_id path string true "CVE ID"
// @Success 200 {object} types.VulnerabilityGroup
// @Failure 400 {object} map[string]string "Invalid request"
// @Failure 401 {object} map[string]string "Unauthorized"
// @Failure 404 {object} map[string]string "Vulnerability not found"
// @Failure 500 {object} map[string]string "Internal server error"
// @Security BearerAuth
// @Router /vulnerabilities/{cve_id} [get]
func (s *APIServer) handleGetVulnerabilityDetails(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	prefix := "/api/v1/vulnerabilities/"
	if !strings.HasPrefix(r.URL.Path, prefix) {
		s.respondError(w, http.StatusBadRequest, "Invalid path")
		return
	}

	cveID := strings.TrimPrefix(r.URL.Path, prefix)
	if cveID == "" || cveID == "stats" {
		s.respondError(w, http.StatusBadRequest, "CVE ID is required")
		return
	}

	maxDigests := parseQueryParamInt(r, "max_digests", 500)

	filter := statestore.VulnFilter{
		Repository:  parseQueryParam(r, "repository"),
		Severity:    parseQueryParam(r, "severity"),
		PackageName: parseQueryParam(r, "package_name"),
	}

	vulnerabilities, err := s.stateStore.QueryVulnerabilitiesByCVEIDs(r.Context(), filter, []string{cveID})
	if err != nil {
		s.respondStoreError(w, err, fmt.Sprintf("Failed to query vulnerabilities: %v", err))
		return
	}

	if len(vulnerabilities) == 0 {
		s.respondError(w, http.StatusNotFound, "Vulnerability not found")
		return
	}

	groups := s.groupVulnerabilitiesByCVE(vulnerabilities, "cve_id", "asc", maxDigests, true)
	if len(groups) == 0 {
		s.respondError(w, http.StatusNotFound, "Vulnerability not found")
		return
	}

	groups[0].KEV = kevInfo(s.kevSnapshot().Catalog, groups[0].CVEID)
	s.respondJSON(w, http.StatusOK, groups[0])
}

// handleListInactiveVEX lists VEX statements defined in config but not applied to any digests
// @Summary List inactive VEX statements
// @Description List all VEX statements defined in configuration that have never been applied to any digest. Returns CVE IDs grouped by repository.
// @Tags VEX
// @Accept json
// @Produce json
// @Success 200 {array} types.VEXSummary
// @Failure 401 {object} map[string]string "Unauthorized"
// @Failure 500 {object} map[string]string "Internal server error"
// @Security BearerAuth
// @Router /vex/inactive [get]
func (s *APIServer) handleListInactiveVEX(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	result, err := s.inactiveVEXSummaries(r.Context())
	if err != nil {
		s.respondStoreError(w, err, fmt.Sprintf("Failed to get applied CVE IDs: %v", err))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	if err := json.NewEncoder(w).Encode(result); err != nil {
		s.logger.Error("error encoding JSON response", "error", err.Error())
	}
}

func (s *APIServer) inactiveVEXSummaries(ctx context.Context) ([]*types.VEXSummary, error) {
	if s.policyCatalog == nil {
		return []*types.VEXSummary{}, nil
	}

	// Collect all defined CVE IDs from configuration per repository
	repoVEX := make(map[string]map[string]*types.VEXSummary)

	// Get all target repositories from config
	repositories := s.policyCatalog.Repositories()

	for _, repo := range repositories {
		// Get VEX statements for this repository
		configStatements := s.policyCatalog.ResolveEvidence(repo).VEXStatements

		for _, stmt := range configStatements {
			if _, exists := repoVEX[repo]; !exists {
				repoVEX[repo] = make(map[string]*types.VEXSummary)
			}
			if _, exists := repoVEX[repo][stmt.ID]; !exists {
				repoVEX[repo][stmt.ID] = &types.VEXSummary{
					CVEID:         stmt.ID,
					State:         stmt.State,
					Justification: stmt.Justification,
					Detail:        stmt.Detail,
					ExpiresAt:     stmt.ExpiresAt,
					Repositories: []types.RepositoryVEXInfo{{
						Repository: repo, Source: stmt.Source,
						State: stmt.State, Justification: stmt.Justification, ExpiresAt: stmt.ExpiresAt,
					}},
				}
			}
		}
	}

	// Flatten to get all unique CVE IDs
	definedCVEIDs := make(map[string]bool)
	for _, cveMap := range repoVEX {
		for cveID := range cveMap {
			definedCVEIDs[cveID] = true
		}
	}

	// Convert to slice for query
	cveIDSlice := make([]string, 0, len(definedCVEIDs))
	for cveID := range definedCVEIDs {
		cveIDSlice = append(cveIDSlice, cveID)
	}

	// Query state store to find which CVE IDs have been applied
	appliedCVEs, err := s.stateStore.GetAppliedVEXCVEIDs(ctx, cveIDSlice)
	if err != nil {
		return nil, err
	}

	// Build set of applied CVE IDs for quick lookup
	appliedSet := make(map[string]bool)
	for _, cveID := range appliedCVEs {
		appliedSet[cveID] = true
	}

	// Filter to only include inactive VEX statements and group by CVE ID.
	// Each repository entry keeps its own statement.
	grouped := make(map[string]*types.VEXSummary)
	for _, cveMap := range repoVEX {
		for cveID, summary := range cveMap {
			if appliedSet[cveID] || len(summary.Repositories) == 0 {
				continue
			}
			existing, exists := grouped[cveID]
			if !exists {
				existing = &types.VEXSummary{CVEID: summary.CVEID}
				grouped[cveID] = existing
			}
			existing.Repositories = append(existing.Repositories, summary.Repositories[0])
		}
	}

	result := make([]*types.VEXSummary, 0, len(grouped))
	for _, summary := range grouped {
		result = append(result, finishVEXSummary(summary, repoVEX))
	}
	return result, nil
}

// finishVEXSummary sorts the repositories by name and sets the summary's
// top-level statement fields from the first one, so the choice is stable.
func finishVEXSummary(summary *types.VEXSummary, byRepo map[string]map[string]*types.VEXSummary) *types.VEXSummary {
	sort.Slice(summary.Repositories, func(i, j int) bool {
		return summary.Repositories[i].Repository < summary.Repositories[j].Repository
	})
	if len(summary.Repositories) == 0 {
		return summary
	}
	first := summary.Repositories[0]
	summary.State = first.State
	summary.Justification = first.Justification
	summary.ExpiresAt = first.ExpiresAt
	if statements, ok := byRepo[first.Repository]; ok {
		if own, ok := statements[summary.CVEID]; ok {
			summary.Detail = own.Detail
		}
	}
	return summary
}

// handleListVEX lists VEX statements with optional filters
// @Summary List VEX statements
// @Description List all VEX statements as defined in the configuration file. Groups by CVE ID with repositories array.
// @Tags VEX
// @Accept json
// @Produce json
// @Param cve_id query string false "Filter by CVE ID"
// @Param repository query string false "Filter by repository name"
// @Param expiring_soon query boolean false "Filter expiring within 7 days"
// @Param expired query boolean false "Filter already expired"
// @Success 200 {array} types.VEXSummary
// @Failure 401 {object} map[string]string "Unauthorized"
// @Failure 500 {object} map[string]string "Internal server error"
// @Security BearerAuth
// @Router /vex [get]
func (s *APIServer) handleListVEX(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	// Parse query parameters
	cveIDFilter := parseQueryParam(r, "cve_id")
	repositoryFilter := parseQueryParam(r, "repository")
	expiringSoonFilter := parseQueryParamBool(r, "expiring_soon")
	expiredFilter := parseQueryParamBool(r, "expired")

	// Get all configured VEX statements from config
	vexInfos := s.getConfiguredVEXStatements(cveIDFilter, repositoryFilter, expiringSoonFilter, expiredFilter)

	// Get historical application timestamps from state store
	s.enrichWithHistoricalVEXTimestamps(r.Context(), vexInfos)

	// Group VEX statements by CVE ID
	grouped := s.groupVEXByCVE(vexInfos)

	// Enrich with affected image counts
	s.enrichVEXWithImageCounts(r.Context(), grouped)

	// Stream JSON response to avoid buffering large payloads
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	encoder := json.NewEncoder(w)
	if err := encoder.Encode(grouped); err != nil {
		s.logger.Error("error encoding JSON response",
			"error", err.Error())
	}
}

// handleListFailedImages lists all images that failed policy evaluation
// @Summary List failed images
// @Description List all images that failed policy evaluation
// @Tags Scans
// @Accept json
// @Produce json
// @Param limit query int false "Maximum number of results" default(100)
// @Success 200 {array} statestore.ScanRecord
// @Failure 401 {object} map[string]string "Unauthorized"
// @Failure 500 {object} map[string]string "Internal server error"
// @Security BearerAuth
// @Router /images/failed [get]
func (s *APIServer) handleListFailedImages(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	// Parse optional limit parameter
	limit := parseQueryParamInt(r, "limit", 100)

	// List failed images using scan filter
	policyPassed := false
	filter := statestore.ScanFilter{
		PolicyPassed: &policyPassed,
		Limit:        limit,
	}

	records, err := s.stateStore.ListScans(r.Context(), filter)
	if err != nil {
		s.respondStoreError(w, err, fmt.Sprintf("Failed to list failed images: %v", err))
		return
	}
	if records == nil {
		records = make([]*statestore.ScanRecord, 0)
	}

	// Stream JSON response to avoid buffering large payloads
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	encoder := json.NewEncoder(w)
	if err := encoder.Encode(records); err != nil {
		s.logger.Error("error encoding JSON response",
			"error", err.Error())
	}
}

// handleListRunningPolicyFailures lists failed or pending images a cluster runs
// @Summary List running policy failures
// @Description List images whose latest scan failed or is pending policy and whose digest a cluster reports as running. Digests the tag has moved off are included with Superseded=true and the tag's CurrentDigest; those need their pods rolled. This is the set counted by suppline_policy_failed_current{source="runtime"} and suppline_policy_pending_current{source="runtime"}.
// @Tags Scans
// @Accept json
// @Produce json
// @Success 200 {array} statestore.ScanRecord
// @Failure 401 {object} map[string]string "Unauthorized"
// @Failure 500 {object} map[string]string "Internal server error"
// @Security BearerAuth
// @Router /images/running-failures [get]
func (s *APIServer) handleListRunningPolicyFailures(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	records, err := s.stateStore.ListRunningPolicyFailures(r.Context())
	if err != nil {
		s.respondStoreError(w, err, fmt.Sprintf("Failed to list running policy failures: %v", err))
		return
	}
	if records == nil {
		records = make([]*statestore.ScanRecord, 0)
	}

	s.respondJSON(w, http.StatusOK, records)
}

// TriggerScanRequest represents the request body for triggering a scan
type TriggerScanRequest struct {
	Digest     string `json:"digest,omitempty"`
	Repository string `json:"repository,omitempty"`
}

// TriggerScanResponse represents the response for a triggered scan
type TriggerScanResponse struct {
	Queued int    `json:"queued"`
	TaskID string `json:"task_id,omitempty"`
}

// handleTriggerScan triggers a rescan of specific digest or repository
// @Summary Trigger rescan
// @Description Trigger a rescan of a specific image digest or all images in a repository
// @Tags Scans
// @Accept json
// @Produce json
// @Param request body TriggerScanRequest true "Trigger scan request (specify either digest or repository)"
// @Success 200 {object} TriggerScanResponse
// @Failure 400 {object} map[string]string "Invalid request"
// @Failure 401 {object} map[string]string "Unauthorized"
// @Failure 403 {object} map[string]string "API is in read-only mode"
// @Failure 404 {object} map[string]string "Digest or repository not found"
// @Failure 500 {object} map[string]string "Internal server error"
// @Security BearerAuth
// @Router /scans/trigger [post]
func (s *APIServer) handleTriggerScan(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	// Parse request body
	var req TriggerScanRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		s.respondError(w, http.StatusBadRequest, fmt.Sprintf("Invalid request body: %v", err))
		return
	}

	// Validate request - must have either digest or repository
	if req.Digest == "" && req.Repository == "" {
		s.respondError(w, http.StatusBadRequest, "Either digest or repository must be specified")
		return
	}

	// If both are specified, digest takes precedence
	if req.Digest != "" && req.Repository != "" {
		s.respondError(w, http.StatusBadRequest, "Cannot specify both digest and repository")
		return
	}

	ctx := r.Context()
	queuedCount := 0
	var taskID string

	if req.Digest != "" {
		// Trigger rescan for specific digest
		// Get the last scan record to retrieve repository and tag info
		lastScan, err := s.stateStore.GetLastScan(ctx, req.Digest)
		if err != nil {
			if errors.Is(err, statestore.ErrScanNotFound) {
				s.respondError(w, http.StatusNotFound, "Digest not found")
				return
			}
			s.respondStoreError(w, err, fmt.Sprintf("Failed to get scan: %v", err))
			return
		}

		// A single explicit digest is an operator request for an image a
		// cluster may be waiting on, so it jumps ahead of the discovery backlog.
		task, err := s.scanEnqueuer.EnqueueUrgentRescan(ctx, scanenqueue.Image{
			Repository: lastScan.Repository,
			Digest:     req.Digest,
			Tag:        lastScan.Tag,
		})
		if err != nil {
			s.respondStoreError(w, err, fmt.Sprintf("Failed to enqueue task: %v", err))
			return
		}

		queuedCount = 1
		taskID = task.ID
		s.logger.Info("triggered rescan for digest",
			"digest", req.Digest,
			"task_id", taskID)

	} else if req.Repository != "" {
		// Trigger rescan for all images in repository
		queued, ok := s.requeueRepository(ctx, w, req.Repository, "No scans found for repository")
		if !ok {
			return
		}
		queuedCount = queued

		s.logger.Info("triggered rescan for repository",
			"repository", req.Repository,
			"image_count", queuedCount)
	}

	// Return response
	response := TriggerScanResponse{
		Queued: queuedCount,
		TaskID: taskID,
	}

	s.respondJSON(w, http.StatusOK, response)
}

// ReevaluatePolicyRequest represents the request body for policy re-evaluation
type ReevaluatePolicyRequest struct {
	Repository string `json:"repository,omitempty"`
}

// ReevaluatePolicyResponse represents the response for policy re-evaluation
type ReevaluatePolicyResponse struct {
	Queued     int    `json:"queued"`
	Repository string `json:"repository,omitempty"`
}

// handleReevaluatePolicy reloads suppline.yml and re-evaluates policy for all images
// @Summary Re-evaluate policy
// @Description Queue scans again using the policy and VEX catalog already in memory. The config file is reloaded on its own when it changes.
// @Tags Policy
// @Accept json
// @Produce json
// @Param request body ReevaluatePolicyRequest false "Optional repository filter"
// @Success 200 {object} ReevaluatePolicyResponse
// @Failure 400 {object} map[string]string "Invalid request"
// @Failure 401 {object} map[string]string "Unauthorized"
// @Failure 403 {object} map[string]string "API is in read-only mode"
// @Failure 404 {object} map[string]string "No scans found to re-evaluate"
// @Failure 500 {object} map[string]string "Internal server error"
// @Security BearerAuth
// @Router /policy/reevaluate [post]
func (s *APIServer) handleReevaluatePolicy(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	// Parse request body (optional)
	var req ReevaluatePolicyRequest
	if r.Body != nil && r.Body != http.NoBody {
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			// Empty body is acceptable, so only error on malformed JSON
			if err.Error() != "EOF" {
				s.respondError(w, http.StatusBadRequest, fmt.Sprintf("Invalid request body: %v", err))
				return
			}
		}
	}

	ctx := r.Context()

	s.logger.Info("reprocessing scans with current regsync configuration")

	// Requeue every current image, or only the named repository's.
	var queuedCount int
	if req.Repository != "" {
		queued, ok := s.requeueRepository(ctx, w, req.Repository, "No scans found to re-evaluate")
		if !ok {
			return
		}
		queuedCount = queued
	} else {
		queued, err := s.scanEnqueuer.RequeueAll(ctx)
		if queued == 0 && err != nil {
			s.respondStoreError(w, err, fmt.Sprintf("Failed to requeue scans: %v", err))
			return
		}
		if err != nil {
			s.logger.Error("policy re-evaluation requeue incomplete", "queued", queued, "error", err)
		}
		if queued == 0 {
			s.respondError(w, http.StatusNotFound, "No scans found to re-evaluate")
			return
		}
		queuedCount = queued
	}

	s.logger.Info("queued images for policy re-evaluation",
		"image_count", queuedCount,
		"repository_filter", req.Repository)

	// Return response
	response := ReevaluatePolicyResponse{
		Queued:     queuedCount,
		Repository: req.Repository,
	}

	s.respondJSON(w, http.StatusOK, response)
}

// handleHealth provides health check endpoint
// @Summary Health check
// @Description Check the health status of the API server
// @Tags Health
// @Produce json
// @Success 200 {object} healthResponse
// @Router /health [get]
func (s *APIServer) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	// TODO: Implement in task 10 (observability)
	// For now, return basic health status
	s.respondJSON(w, http.StatusOK, healthResponse{
		Status:           "healthy",
		Version:          version.Version,
		MirrorEnabled:    s.mirrorEnabled,
		MaliciousEnabled: s.malicious != nil,
		KEVEnabled:       s.kev != nil,
		KEVStatus:        string(s.kevSnapshot().Status),
	})
}

type healthResponse struct {
	Status           string `json:"status"`
	Version          string `json:"version"`
	MirrorEnabled    bool   `json:"mirrorEnabled"`
	MaliciousEnabled bool   `json:"maliciousEnabled"`
	KEVEnabled       bool   `json:"kevEnabled"`
	KEVStatus        string `json:"kevStatus"` // ok, stale, unavailable or disabled
}

// handleListKubernetesClusters lists cluster inventory summaries.
// @Summary List Kubernetes clusters
// @Description List known Kubernetes clusters with latest inventory sync time and image count
// @Tags Integration
// @Produce json
// @Success 200 {array} statestore.ClusterSummary
// @Failure 501 {object} map[string]string "Cluster inventory not configured"
// @Failure 500 {object} map[string]string "Internal server error"
// @Router /integration/kubernetes/clusters [get]
func (s *APIServer) handleListKubernetesClusters(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	if s.clusterInventory == nil {
		s.respondError(w, http.StatusNotImplemented, "cluster inventory storage is not configured")
		return
	}

	summaries, err := s.clusterInventory.ListClusterSummaries(r.Context())
	if err != nil {
		s.respondStoreError(w, err, fmt.Sprintf("Failed to list cluster summaries: %v", err))
		return
	}

	s.respondJSON(w, http.StatusOK, summaries)
}

// handleKubernetesClustersRouter routes Kubernetes integration requests by method and path.
func (s *APIServer) handleKubernetesClustersRouter(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		if strings.HasSuffix(strings.TrimSuffix(r.URL.Path, "/"), "/migration") {
			s.handleGetClusterMigration(w, r)
			return
		}
		s.handleGetKubernetesClusterImages(w, r)
		return
	}

	if r.Method == http.MethodDelete {
		if s.config.ReadOnly {
			s.respondError(w, http.StatusForbidden, "API is in read-only mode")
			return
		}
		s.handleDeleteKubernetesCluster(w, r)
		return
	}

	s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
}

// handleGetKubernetesClusterImages lists runtime inventory rows for one cluster.
// @Summary List Kubernetes cluster images
// @Description List image references currently reported for a specific Kubernetes cluster
// @Tags Integration
// @Produce json
// @Param name path string true "Cluster name"
// @Success 200 {array} statestore.ClusterImageSummary
// @Failure 400 {object} map[string]string "Invalid cluster name"
// @Failure 501 {object} map[string]string "Cluster inventory not configured"
// @Failure 500 {object} map[string]string "Internal server error"
// @Security BearerAuth
// @Router /integration/kubernetes/clusters/{name}/images [get]
func (s *APIServer) handleGetKubernetesClusterImages(w http.ResponseWriter, r *http.Request) {
	if s.clusterInventory == nil {
		s.respondError(w, http.StatusNotImplemented, "cluster inventory storage is not configured")
		return
	}

	prefix := "/api/v1/integration/kubernetes/clusters/"
	if !strings.HasPrefix(r.URL.Path, prefix) || !strings.HasSuffix(r.URL.Path, "/images") {
		s.respondError(w, http.StatusBadRequest, "Invalid path")
		return
	}

	encodedName := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, prefix), "/images")
	encodedName = strings.TrimSuffix(encodedName, "/")
	if encodedName == "" {
		s.respondError(w, http.StatusBadRequest, "Cluster name is required")
		return
	}

	name, err := url.PathUnescape(encodedName)
	if err != nil {
		s.respondError(w, http.StatusBadRequest, "Invalid cluster name")
		return
	}

	name = strings.TrimSpace(name)
	if name == "" {
		s.respondError(w, http.StatusBadRequest, "Cluster name is required")
		return
	}

	images, err := s.clusterInventory.ListClusterImages(r.Context(), name)
	if err != nil {
		s.respondStoreError(w, err, fmt.Sprintf("Failed to list cluster images: %v", err))
		return
	}

	s.respondJSON(w, http.StatusOK, images)
}

// handleDeleteKubernetesCluster removes a Kubernetes cluster integration entry.
// @Summary Delete Kubernetes cluster
// @Description Delete a known Kubernetes cluster inventory snapshot
// @Tags Integration
// @Produce json
// @Param name path string true "Cluster name"
// @Success 204 "Cluster deleted"
// @Failure 400 {object} map[string]string "Invalid cluster name"
// @Failure 501 {object} map[string]string "Cluster inventory not configured"
// @Failure 500 {object} map[string]string "Internal server error"
// @Security BearerAuth
// @Router /integration/kubernetes/clusters/{name} [delete]
func (s *APIServer) handleDeleteKubernetesCluster(w http.ResponseWriter, r *http.Request) {
	if s.clusterInventory == nil {
		s.respondError(w, http.StatusNotImplemented, "cluster inventory storage is not configured")
		return
	}

	prefix := "/api/v1/integration/kubernetes/clusters/"
	if !strings.HasPrefix(r.URL.Path, prefix) {
		s.respondError(w, http.StatusBadRequest, "Invalid path")
		return
	}

	encodedName := strings.TrimPrefix(r.URL.Path, prefix)
	if encodedName == "" {
		s.respondError(w, http.StatusBadRequest, "Cluster name is required")
		return
	}

	name, err := url.PathUnescape(encodedName)
	if err != nil {
		s.respondError(w, http.StatusBadRequest, "Invalid cluster name")
		return
	}

	name = strings.TrimSpace(name)
	if name == "" {
		s.respondError(w, http.StatusBadRequest, "Cluster name is required")
		return
	}

	if err := s.clusterInventory.DeleteClusterInventory(r.Context(), name); err != nil {
		s.respondStoreError(w, err, fmt.Sprintf("Failed to delete cluster: %v", err))
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

// handleGetPublicKey returns the cosign public key
// @Summary Get cosign public key
// @Description Retrieve the public key used for image signing and attestation verification
// @Tags Integration
// @Produce plain
// @Success 200 {string} string "PEM-encoded public key"
// @Failure 500 {object} map[string]string "Internal server error"
// @Router /integration/publickey [get]
func (s *APIServer) handleGetPublicKey(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	// Get public key from integration package
	publicKey, err := integration.GetPublicKeyFromConfig(*s.attestationConfig)
	if err != nil {
		s.logger.Error("failed to extract public key",
			"error", err.Error())
		s.respondError(w, http.StatusInternalServerError, fmt.Sprintf("Failed to extract public key: %v", err))
		return
	}

	// Return the public key as plain text (PEM format)
	w.Header().Set("Content-Type", "text/plain")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(publicKey))
}

// handleGenerateKyvernoPolicy generates a Kyverno ImageValidatingPolicy YAML for SCAI attestation verification
// @Summary Generate Kyverno ImageValidatingPolicy
// @Description Generate a Kyverno ImageValidatingPolicy YAML for verifying SCAI attestations with the configured public key
// @Tags Integration
// @Produce plain
// @Param pods_only query bool false "Validate pods only (no Deployment/StatefulSet autogen). Set this when you also apply the mirror rewrite policy, which changes pods only." default(false)
// @Success 200 {string} string "Kyverno ImageValidatingPolicy YAML"
// @Failure 400 {object} map[string]string "Invalid pods_only value"
// @Failure 500 {object} map[string]string "Internal server error"
// @Router /integration/kyverno/policy [get]
func (s *APIServer) handleGenerateKyvernoPolicy(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	podsOnly := false
	if raw := r.URL.Query().Get("pods_only"); raw != "" {
		parsed, err := strconv.ParseBool(raw)
		if err != nil {
			s.respondError(w, http.StatusBadRequest, "pods_only must be true or false")
			return
		}
		podsOnly = parsed
	}

	// Get public key
	publicKey, err := integration.GetPublicKeyFromConfig(*s.attestationConfig)
	if err != nil {
		s.respondStoreError(w, err, "Failed to get public key")
		return
	}

	// Generate policy
	policy, err := integration.GenerateKyvernoPolicyWithOptions(publicKey, integration.KyvernoPolicyOptions{PodsOnly: podsOnly})
	if err != nil {
		s.respondStoreError(w, err, "Failed to generate policy")
		return
	}

	// Return YAML
	w.Header().Set("Content-Type", "text/plain")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(policy))
}

// handleListRepositories lists all repositories with aggregated metadata
// @Summary List repositories
// @Description List all repositories with aggregated vulnerability and policy status
// @Tags Repositories
// @Accept json
// @Produce json
// @Param search query string false "Filter by repository name"
// @Param in_use_mode query string false "Image usage: all (default), in_use, not_in_use, in_use_newer" Enums(all,in_use,not_in_use,in_use_newer)
// @Param max_age query int false "Maximum age of last scan in seconds (e.g., 86400 for last 24 hours)"
// @Param sort_by query string false "Sort order: age_desc (default), age_asc, name_asc, name_desc, status_asc, status_desc" Enums(age_desc,age_asc,name_asc,name_desc,status_asc,status_desc)
// @Param limit query int false "Maximum number of results" default(100)
// @Param offset query int false "Pagination offset" default(0)
// @Success 200 {object} map[string]interface{} "List of repositories with aggregated data"
// @Failure 401 {object} map[string]string "Unauthorized"
// @Failure 500 {object} map[string]string "Internal server error"
// @Security BearerAuth
// @Router /repositories [get]
func (s *APIServer) handleListRepositories(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	// Parse query parameters
	imageUsage := parseImageUsageQuery(r)
	filter := statestore.RepositoryFilter{
		Search:       parseQueryParam(r, "search"),
		PolicyStatus: parseQueryParam(r, "policy_status"),
		MaxAge:       parseQueryParamInt(r, "max_age", 0),
		ImageUsage:   imageUsage,
		AllowUnused:  s.allowUnusedRepositories(),
		SortBy:       parseQueryParam(r, "sort_by"),
		Limit:        parseQueryParamInt(r, "limit", 100),
		Offset:       parseQueryParamInt(r, "offset", 0),
	}

	// Get repositories from state store
	response, err := s.stateStore.ListRepositories(r.Context(), filter)
	if err != nil {
		s.respondStoreError(w, err, fmt.Sprintf("Failed to list repositories: %v", err))
		return
	}

	for i := range response.Repositories {
		expr, desc := s.enrichRepositoryPolicy(response.Repositories[i].Name)
		response.Repositories[i].PolicyExpression = expr
		response.Repositories[i].PolicyDescription = desc
	}

	s.respondJSON(w, http.StatusOK, response)
}

// handleGetRepository retrieves a repository with all its tags
// @Summary Get repository details
// @Description Get a repository with all its tags and their scan results
// @Tags Repositories
// @Accept json
// @Produce json
// @Param name path string true "Repository name"
// @Param search query string false "Filter by tag name"
// @Param in_use_mode query string false "Tag list: all / not_in_use (show all tags), in_use, in_use_newer" Enums(all,not_in_use,in_use,in_use_newer)
// @Param limit query int false "Maximum number of results" default(100)
// @Param offset query int false "Pagination offset" default(0)
// @Success 200 {object} statestore.RepositoryDetail
// @Failure 401 {object} map[string]string "Unauthorized"
// @Failure 404 {object} map[string]string "Repository not found"
// @Failure 500 {object} map[string]string "Internal server error"
// @Security BearerAuth
// @Router /repositories/{name} [get]
func (s *APIServer) handleGetRepository(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	// Extract repository name from URL path
	// Path format: /api/v1/repositories/{name}
	path := r.URL.Path
	prefix := "/api/v1/repositories/"
	if !strings.HasPrefix(path, prefix) {
		s.respondError(w, http.StatusBadRequest, "Invalid path")
		return
	}

	name := strings.TrimPrefix(path, prefix)
	if name == "" {
		s.respondError(w, http.StatusBadRequest, "Repository name is required")
		return
	}

	// Parse query parameters
	imageUsage := parseImageUsageQuery(r)

	_, allowUnused := s.allowUnusedRepositories()[name]
	filter := statestore.RepositoryTagFilter{
		Search:      parseQueryParam(r, "search"),
		ImageUsage:  imageUsage,
		AllowUnused: allowUnused,
		Limit:       parseQueryParamInt(r, "limit", 100),
		Offset:      parseQueryParamInt(r, "offset", 0),
	}

	// Get repository from state store
	detail, err := s.stateStore.GetRepository(r.Context(), name, filter)
	if err != nil {
		s.respondStoreError(w, err, fmt.Sprintf("Failed to get repository: %v", err))
		return
	}

	// Only 404 when the repository genuinely doesn't exist.
	// If a search filter is active and returned zero results that is still a
	// valid (empty) response — the repository exists, just no tags matched.
	if detail.Total == 0 && filter.Search == "" && (filter.ImageUsage == statestore.ImageUsageAll || filter.ImageUsage == statestore.ImageUsageNotInUse) {
		s.respondError(w, http.StatusNotFound, "Repository not found")
		return
	}

	expr, desc := s.enrichRepositoryPolicy(name)
	detail.PolicyExpression = expr
	detail.PolicyDescription = desc
	s.markHeldTags(r.Context(), name, detail)

	s.respondJSON(w, http.StatusOK, detail)
}

// handleRescanRepository triggers a rescan for all tags in a repository
// @Summary Rescan repository
// @Description Trigger a rescan for all tags in a repository
// @Tags Repositories
// @Accept json
// @Produce json
// @Param name path string true "Repository name"
// @Success 200 {object} TriggerScanResponse
// @Failure 401 {object} map[string]string "Unauthorized"
// @Failure 403 {object} map[string]string "API is in read-only mode"
// @Failure 404 {object} map[string]string "Repository not found"
// @Failure 500 {object} map[string]string "Internal server error"
// @Security BearerAuth
// @Router /repositories/{name}/rescan [post]
func (s *APIServer) handleRescanRepository(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	// Extract repository name from URL path
	// Path format: /api/v1/repositories/{name}/rescan
	path := r.URL.Path
	prefix := "/api/v1/repositories/"
	suffix := "/rescan"
	if !strings.HasPrefix(path, prefix) || !strings.HasSuffix(path, suffix) {
		s.respondError(w, http.StatusBadRequest, "Invalid path")
		return
	}

	name := strings.TrimPrefix(path, prefix)
	name = strings.TrimSuffix(name, suffix)
	if name == "" {
		s.respondError(w, http.StatusBadRequest, "Repository name is required")
		return
	}

	ctx := r.Context()

	queuedCount, ok := s.requeueRepository(ctx, w, name, "Repository not found")
	if !ok {
		return
	}

	s.logger.Info("triggered rescan for repository",
		"repository", name,
		"image_count", queuedCount)

	// Return response
	response := TriggerScanResponse{
		Queued: queuedCount,
	}

	s.respondJSON(w, http.StatusOK, response)
}

// handleRepositoriesRouter routes requests to the appropriate handler based on method and path
func (s *APIServer) handleRepositoriesRouter(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path

	// Check if this is a rescan request
	if strings.Contains(path, "/rescan") {
		if r.Method == http.MethodPost {
			if s.config.ReadOnly {
				s.respondError(w, http.StatusForbidden, "API is in read-only mode")
				return
			}
			// Check if it's a tag rescan or repository rescan
			if strings.Contains(path, "/tags/") {
				s.handleRescanTag(w, r)
			} else {
				s.handleRescanRepository(w, r)
			}
			return
		}
		s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	// Otherwise, it's a GET request for repository detail
	if r.Method == http.MethodGet {
		s.handleGetRepository(w, r)
		return
	}

	s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
}

// handleRescanTag triggers a rescan for a specific tag
// @Summary Rescan tag
// @Description Trigger a rescan for a specific tag in a repository
// @Tags Repositories
// @Accept json
// @Produce json
// @Param name path string true "Repository name"
// @Param tag path string true "Tag name"
// @Success 200 {object} TriggerScanResponse
// @Failure 401 {object} map[string]string "Unauthorized"
// @Failure 403 {object} map[string]string "API is in read-only mode"
// @Failure 404 {object} map[string]string "Tag not found"
// @Failure 500 {object} map[string]string "Internal server error"
// @Security BearerAuth
// @Router /repositories/{name}/tags/{tag}/rescan [post]
func (s *APIServer) handleRescanTag(w http.ResponseWriter, r *http.Request) {
	// Extract repository name and tag from URL path
	// Path format: /api/v1/repositories/{name}/tags/{tag}/rescan
	path := r.URL.Path
	prefix := "/api/v1/repositories/"
	suffix := "/rescan"
	if !strings.HasPrefix(path, prefix) || !strings.HasSuffix(path, suffix) {
		s.respondError(w, http.StatusBadRequest, "Invalid path")
		return
	}

	// Remove prefix and suffix
	middle := strings.TrimPrefix(path, prefix)
	middle = strings.TrimSuffix(middle, suffix)

	// Split by /tags/
	parts := strings.Split(middle, "/tags/")
	if len(parts) != 2 {
		s.respondError(w, http.StatusBadRequest, "Invalid path format")
		return
	}

	name := parts[0]
	tag := parts[1]

	if name == "" || tag == "" {
		s.respondError(w, http.StatusBadRequest, "Repository name and tag are required")
		return
	}

	ctx := r.Context()

	// Get repository detail to find the digest for this tag
	detail, err := s.stateStore.GetRepository(ctx, name, statestore.RepositoryTagFilter{
		Search:     tag,
		ExactMatch: true,
		Limit:      1,
	})
	if err != nil {
		s.respondStoreError(w, err, fmt.Sprintf("Failed to get repository: %v", err))
		return
	}

	if len(detail.Tags) == 0 {
		s.respondError(w, http.StatusNotFound, "Tag not found")
		return
	}

	digest := detail.Tags[0].Digest

	// Get the last scan record to retrieve repository and tag info
	lastScan, err := s.stateStore.GetLastScan(ctx, digest)
	if err != nil {
		if errors.Is(err, statestore.ErrScanNotFound) {
			s.respondError(w, http.StatusNotFound, "Tag not found")
			return
		}
		s.respondStoreError(w, err, fmt.Sprintf("Failed to get scan: %v", err))
		return
	}

	// Single-tag rescans are operator requests and jump the discovery backlog.
	task, err := s.scanEnqueuer.EnqueueUrgentRescan(ctx, scanenqueue.Image{
		Repository: lastScan.Repository,
		Digest:     digest,
		Tag:        lastScan.Tag,
	})
	if err != nil {
		s.respondStoreError(w, err, fmt.Sprintf("Failed to enqueue task: %v", err))
		return
	}

	s.logger.Info("triggered rescan for tag",
		"repository", name,
		"tag", tag,
		"digest", digest)

	// Return response
	response := TriggerScanResponse{
		Queued: 1,
		TaskID: task.ID,
	}

	s.respondJSON(w, http.StatusOK, response)
}

// enrichScanRecord updates a scan record with current config values.
// If AppliedVEXStatements is populated, leave it as is.
func (s *APIServer) enrichScanRecord(record *statestore.ScanRecord) {
	if record == nil || s.runningConfig() == nil {
		return
	}

	// VEX data is already persisted; nothing to enrich for VEX-only deployments.
	if len(record.AppliedVEXStatements) > 0 {
		return
	}
}

// getConfiguredVEXStatements returns all VEX statements from config file
// Returns all configured VEX statements for each target repository, optionally filtered by CVE ID and/or repository
func (s *APIServer) getConfiguredVEXStatements(cveIDFilter, repositoryFilter string, expiringSoon *bool, expired *bool) []*types.VEXInfo {
	if s.policyCatalog == nil {
		return []*types.VEXInfo{}
	}

	vexMap := make(map[string]*types.VEXInfo)

	// Get all target repositories from config
	repositories := s.policyCatalog.Repositories()

	now := time.Now()
	sevenDaysFromNow := now.Add(7 * 24 * time.Hour)

	for _, repo := range repositories {
		// Apply repository filter if specified (partial match)
		if repositoryFilter != "" && !strings.Contains(strings.ToLower(repo), strings.ToLower(repositoryFilter)) {
			continue
		}

		// Get VEX statements for this repository
		// Get VEX statements for this repository
		configStatements := s.policyCatalog.ResolveEvidence(repo).VEXStatements

		for i := range configStatements {
			// Apply CVE ID filter if specified (partial match)
			if cveIDFilter != "" && !strings.Contains(strings.ToLower(configStatements[i].ID), strings.ToLower(cveIDFilter)) {
				continue
			}

			// Apply expiration filters
			if (expiringSoon != nil && *expiringSoon) || (expired != nil && *expired) {
				if configStatements[i].ExpiresAt == nil || *configStatements[i].ExpiresAt == 0 {
					continue
				}

				expiresTime := time.Unix(*configStatements[i].ExpiresAt, 0)
				isExpired := expiresTime.Before(now)
				isExpiringSoon := !isExpired && expiresTime.Before(sevenDaysFromNow)

				match := false
				if expiringSoon != nil && *expiringSoon && isExpiringSoon {
					match = true
				}
				if expired != nil && *expired && isExpired {
					match = true
				}

				if !match {
					continue
				}
			}

			key := repo + ":" + configStatements[i].ID

			// Only add if not already present (avoid duplicates from overlapping defaults and sync-specific)
			if _, exists := vexMap[key]; !exists {
				vexMap[key] = &types.VEXInfo{
					CVEID:         configStatements[i].ID,
					State:         configStatements[i].State,
					Justification: configStatements[i].Justification,
					Detail:        configStatements[i].Detail,
					AppliedAt:     0, // Will be enriched with historical data if available
					ExpiresAt:     configStatements[i].ExpiresAt,
					Repository:    repo,
					Source:        configStatements[i].Source,
				}
			}
		}
	}

	// Convert map to slice
	result := make([]*types.VEXInfo, 0, len(vexMap))
	for _, info := range vexMap {
		result = append(result, info)
	}

	return result
}

// enrichWithHistoricalVEXTimestamps updates VEX infos with earliest AppliedAt timestamps from scan history
// Only updates AppliedAt if the VEX statement was actually applied in a past scan
func (s *APIServer) enrichWithHistoricalVEXTimestamps(ctx context.Context, vexInfos []*types.VEXInfo) {
	if s.stateStore == nil || len(vexInfos) == 0 {
		return
	}

	// Query historical VEX statements from state store to get AppliedAt timestamps
	filter := statestore.VEXFilter{
		Limit: 0, // No limit, get all historical records
	}

	historicalVEX, err := s.stateStore.ListVEXStatements(ctx, filter)
	if err != nil {
		s.logger.Error("failed to get historical VEX statements",
			"error", err.Error())
		return
	}

	// Build a map of historical timestamps: "repo:cveid" -> earliest AppliedAt
	historicalMap := make(map[string]int64)
	for _, hist := range historicalVEX {
		key := hist.Repository + ":" + hist.CVEID
		if existing, found := historicalMap[key]; !found || hist.AppliedAt < existing {
			historicalMap[key] = hist.AppliedAt
		}
	}

	// Update VEX infos with historical timestamps
	for _, info := range vexInfos {
		key := info.Repository + ":" + info.CVEID
		if appliedAt, found := historicalMap[key]; found {
			info.AppliedAt = appliedAt
		}
	}
}

// enrichVEXWithImageCounts populates AffectedImageCount on each VEXSummary
func (s *APIServer) enrichVEXWithImageCounts(ctx context.Context, summaries []*types.VEXSummary) {
	if s.stateStore == nil || len(summaries) == 0 {
		return
	}

	counts, err := s.stateStore.GetExemptedCVEImageCounts(ctx)
	if err != nil {
		s.logger.Error("failed to get exempted CVE image counts", "error", err.Error())
		return
	}

	for _, summary := range summaries {
		if count, found := counts[summary.CVEID]; found {
			summary.AffectedImageCount = count
		}
	}
}

// groupVEXByCVE groups VEX infos by CVE ID, collecting repositories into an array
func (s *APIServer) groupVEXByCVE(vexInfos []*types.VEXInfo) []*types.VEXSummary {
	grouped := make(map[string]*types.VEXSummary)
	byRepo := make(map[string]map[string]*types.VEXSummary)
	for _, info := range vexInfos {
		summary, exists := grouped[info.CVEID]
		if !exists {
			summary = &types.VEXSummary{CVEID: info.CVEID, Repositories: make([]types.RepositoryVEXInfo, 0)}
			grouped[info.CVEID] = summary
		}
		summary.Repositories = append(summary.Repositories, types.RepositoryVEXInfo{
			Repository:    info.Repository,
			AppliedAt:     info.AppliedAt,
			Source:        info.Source,
			State:         info.State,
			Justification: info.Justification,
			ExpiresAt:     info.ExpiresAt,
		})
		if byRepo[info.Repository] == nil {
			byRepo[info.Repository] = make(map[string]*types.VEXSummary)
		}
		byRepo[info.Repository][info.CVEID] = &types.VEXSummary{Detail: info.Detail}
	}

	result := make([]*types.VEXSummary, 0, len(grouped))
	for _, summary := range grouped {
		result = append(result, finishVEXSummary(summary, byRepo))
	}
	return result
}

// groupVulnerabilitiesByCVE groups vulnerabilities by CVE ID, with nested affected repositories and digests
func (s *APIServer) groupVulnerabilitiesByCVE(vulnerabilities []*types.VulnerabilityRecord, sortBy, sortDir string, maxDigests int, includeDigests bool) []*types.VulnerabilityGroup {
	// Group by CVE ID
	groups := make(map[string]*types.VulnerabilityGroup)

	// To keep track of affected repositories/digests within each CVE
	// map[CVEID] -> map[Repository] -> map[Digest] -> details
	type digestDetail struct {
		tags             map[string]bool
		packageName      string
		installedVersion string
		fixedVersion     string
		scannedAt        int64
		firstSeenAt      int64
	}
	type affectedTracking struct {
		repos map[string]map[string]*digestDetail
	}
	tracking := make(map[string]*affectedTracking)

	for _, v := range vulnerabilities {
		if _, exists := groups[v.CVEID]; !exists {
			groups[v.CVEID] = &types.VulnerabilityGroup{
				CVEID:              v.CVEID,
				Severity:           v.Severity,
				PackageName:        v.PackageName,
				InstalledVersion:   v.InstalledVersion,
				FixedVersion:       v.FixedVersion,
				Title:              v.Title,
				Description:        v.Description,
				PrimaryURL:         v.PrimaryURL,
				AffectedImageCount: 0,
				Affected:           []types.AffectedRepository{},
			}
			tracking[v.CVEID] = &affectedTracking{
				repos: make(map[string]map[string]*digestDetail),
			}
		}

		cveTracking := tracking[v.CVEID]
		if _, exists := cveTracking.repos[v.Repository]; !exists {
			cveTracking.repos[v.Repository] = make(map[string]*digestDetail)
		}
		if _, exists := cveTracking.repos[v.Repository][v.Digest]; !exists {
			cveTracking.repos[v.Repository][v.Digest] = &digestDetail{
				tags:             make(map[string]bool),
				packageName:      v.PackageName,
				installedVersion: v.InstalledVersion,
				fixedVersion:     v.FixedVersion,
				scannedAt:        v.ScannedAt,
				firstSeenAt:      v.FirstSeenAt,
			}
		}
		cveTracking.repos[v.Repository][v.Digest].tags[v.Tag] = true
	}

	// Build the final structure from the map
	result := make([]*types.VulnerabilityGroup, 0, len(groups))
	for cveID, group := range groups {
		cveTracking := tracking[cveID]
		count := 0
		for _, digestMap := range cveTracking.repos {
			count += len(digestMap)
		}
		group.AffectedImageCount = count

		if includeDigests {
			for repoName, digestMap := range cveTracking.repos {
				affectedRepo := types.AffectedRepository{
					Repository: repoName,
					Digests:    []types.AffectedDigest{},
				}
				for digest, detail := range digestMap {
					affectedDigest := types.AffectedDigest{
						Digest:           digest,
						Tags:             make([]string, 0, len(detail.tags)),
						PackageName:      detail.packageName,
						InstalledVersion: detail.installedVersion,
						FixedVersion:     detail.fixedVersion,
						ScannedAt:        detail.scannedAt,
						FirstSeenAt:      detail.firstSeenAt,
					}
					for tag := range detail.tags {
						affectedDigest.Tags = append(affectedDigest.Tags, tag)
					}
					sort.Strings(affectedDigest.Tags)
					affectedRepo.Digests = append(affectedRepo.Digests, affectedDigest)
				}
				// Sort digests
				sort.Slice(affectedRepo.Digests, func(i, j int) bool {
					return affectedRepo.Digests[i].Digest < affectedRepo.Digests[j].Digest
				})
				group.Affected = append(group.Affected, affectedRepo)
			}
			// Sort repositories
			sort.Slice(group.Affected, func(i, j int) bool {
				return group.Affected[i].Repository < group.Affected[j].Repository
			})

			// Cap total returned digests per CVE to keep payloads bounded for heavily affected CVEs.
			if maxDigests > 0 {
				remaining := maxDigests
				for idx := range group.Affected {
					if remaining <= 0 {
						group.Affected[idx].Digests = []types.AffectedDigest{}
						continue
					}
					digests := group.Affected[idx].Digests
					if len(digests) > remaining {
						group.Affected[idx].Digests = digests[:remaining]
						remaining = 0
					} else {
						remaining -= len(digests)
					}
				}

				trimmedRepos := make([]types.AffectedRepository, 0, len(group.Affected))
				for _, repo := range group.Affected {
					if len(repo.Digests) > 0 {
						trimmedRepos = append(trimmedRepos, repo)
					}
				}
				group.Affected = trimmedRepos
			}
		}

		result = append(result, group)
	}

	// Sort final result according to sortBy / sortDir
	sevOrder := map[string]int{"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
	sort.Slice(result, func(i, j int) bool {
		switch sortBy {
		case "cve_id":
			if sortDir == "asc" {
				return result[i].CVEID < result[j].CVEID
			}
			return result[i].CVEID > result[j].CVEID
		case "severity":
			si := sevOrder[result[i].Severity]
			sj := sevOrder[result[j].Severity]
			if si != sj {
				if sortDir == "asc" {
					return si > sj // asc = LOW first
				}
				return si < sj // desc = CRITICAL first
			}
			return result[i].CVEID < result[j].CVEID
		default: // "images"
			countI := result[i].AffectedImageCount
			countJ := result[j].AffectedImageCount
			if countI != countJ {
				if sortDir == "asc" {
					return countI < countJ
				}
				return countI > countJ
			}
			return result[i].CVEID < result[j].CVEID
		}
	})

	return result
}

// CoverageResponse is returned by GET /api/v1/coverage.
type CoverageResponse struct {
	Clusters              []statestore.ClusterSummary `json:"Clusters"`
	DueForRescanCount     int                         `json:"DueForRescanCount"`
	RescanIntervalSeconds int64                       `json:"RescanIntervalSeconds"`
	DigestCount           int                         `json:"DigestCount"`
	InUseDigestCount      int                         `json:"InUseDigestCount"`
	StaleAfterSeconds     int64                       `json:"StaleAfterSeconds"`
	StaleClusterCount     int                         `json:"StaleClusterCount"`
	// UnscannedInUseCount counts images clusters run in configured repositories
	// that suppline has not scanned yet. A policy view without them would call
	// the running set compliant while it was never checked.
	UnscannedInUseCount int `json:"UnscannedInUseCount"`
	// UnscannedInUse lists the first of them (at most unscannedInUseLimit).
	UnscannedInUse []statestore.RunningImage `json:"UnscannedInUse"`
}

const unscannedInUseLimit = 50

// runningUnscannedLister finds running images that have no scan.
type runningUnscannedLister interface {
	ListRunningUnscanned(ctx context.Context, repositories []string) ([]statestore.RunningImage, error)
}

const defaultClusterStaleAfter = 24 * time.Hour
const defaultRescanInterval = 7 * 24 * time.Hour

// handleGetCoverage returns runtime inventory and scan freshness signals for the dashboard.
// @Summary Get coverage and freshness
// @Description Cluster inventory sync status, digest coverage, and digests due for rescan
// @Tags Dashboard
// @Produce json
// @Success 200 {object} CoverageResponse
// @Failure 401 {object} map[string]string "Unauthorized"
// @Failure 500 {object} map[string]string "Internal server error"
// @Security BearerAuth
// @Router /coverage [get]
func (s *APIServer) handleGetCoverage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	staleAfter := defaultClusterStaleAfter
	rescanInterval := defaultRescanInterval
	if cfg := s.runningConfig(); cfg != nil {
		if interval, err := cfg.GetRescanInterval(""); err == nil && interval > 0 {
			rescanInterval = interval
		}
	}

	dueCount, err := s.stateStore.CountDueForRescan(r.Context(), rescanInterval)
	if err != nil {
		s.respondStoreError(w, err, fmt.Sprintf("Failed to count due rescans: %v", err))
		return
	}

	digestCount, inUseDigestCount, err := s.stateStore.CountCurrentDigests(r.Context())
	if err != nil {
		s.respondStoreError(w, err, fmt.Sprintf("Failed to count digests: %v", err))
		return
	}

	clusters := []statestore.ClusterSummary{}
	if s.clusterInventory != nil {
		summaries, err := s.clusterInventory.ListClusterSummaries(r.Context())
		if err != nil {
			s.respondStoreError(w, err, fmt.Sprintf("Failed to list clusters: %v", err))
			return
		}
		if summaries != nil {
			clusters = summaries
		}
	}

	cutoff := time.Now().UTC().Add(-staleAfter).Unix()
	staleCount := 0
	for _, cluster := range clusters {
		if cluster.LastReported == nil || *cluster.LastReported < cutoff {
			staleCount++
		}
	}

	unscanned := []statestore.RunningImage{}
	if lister, ok := s.stateStore.(runningUnscannedLister); ok {
		if cfg := s.runningConfig(); cfg != nil {
			found, err := lister.ListRunningUnscanned(r.Context(), cfg.GetTargetRepositories())
			if err != nil {
				s.respondStoreError(w, err, fmt.Sprintf("Failed to list unscanned running images: %v", err))
				return
			}
			if found != nil {
				unscanned = found
			}
		}
	}
	unscannedCount := len(unscanned)
	if len(unscanned) > unscannedInUseLimit {
		unscanned = unscanned[:unscannedInUseLimit]
	}

	s.respondJSON(w, http.StatusOK, CoverageResponse{
		UnscannedInUseCount:   unscannedCount,
		UnscannedInUse:        unscanned,
		Clusters:              clusters,
		DueForRescanCount:     dueCount,
		RescanIntervalSeconds: int64(rescanInterval.Seconds()),
		DigestCount:           digestCount,
		InUseDigestCount:      inUseDigestCount,
		StaleAfterSeconds:     int64(staleAfter.Seconds()),
		StaleClusterCount:     staleCount,
	})
}

// requeueRepository rescans every current image of one repository and writes
// the error response itself when nothing could be queued.
func (s *APIServer) requeueRepository(ctx context.Context, w http.ResponseWriter, repository, notFound string) (int, bool) {
	queued, err := s.scanEnqueuer.RequeueRepositories(ctx, []string{repository})
	if queued == 0 && err != nil {
		s.respondStoreError(w, err, fmt.Sprintf("Failed to requeue repository: %v", err))
		return 0, false
	}
	if err != nil {
		s.logger.Error("repository requeue incomplete", "repository", repository, "queued", queued, "error", err)
	}
	if queued == 0 {
		s.respondError(w, http.StatusNotFound, notFound)
		return 0, false
	}
	return queued, true
}
