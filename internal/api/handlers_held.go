package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/daimoniac/suppline/internal/config"
	"github.com/daimoniac/suppline/internal/policy/catalog"
	"github.com/daimoniac/suppline/internal/scanenqueue"
	"github.com/daimoniac/suppline/internal/statestore"
	"github.com/daimoniac/suppline/internal/triage/yamledit"
)

// HeldDigestResponse is one Held digest on the Mirror page.
type HeldDigestResponse struct {
	Repository string
	Digest     string
	Source     string
	Tags       []string
	// FirstSeen is when suppline first saw the digest upstream (Unix seconds).
	FirstSeen int64
	// CooldownSeconds is the repository's cooldown. Zero means the digest
	// only waits for a passing attestation.
	CooldownSeconds int64
	// RemainingSeconds is the cooldown left, zero once it is over or released.
	RemainingSeconds int64
	Released         bool
	// PolicyStatus is the latest scan's policy status, empty before the first scan.
	PolicyStatus string
	PolicyReason string
	ScannedAt    int64
}

type cooldownReleaseRequest struct {
	Repository string `json:"repository"`
	Digest     string `json:"digest"`
	Reason     string `json:"reason"`
	Author     string `json:"author,omitempty"`
}

// handleListHeldDigests lists the digests the tag runway holds.
// @Summary List held digests
// @Description Digests the tag runway holds off a tag: in their cooldown, waiting for a passing attestation, or failing policy
// @Tags Mirror
// @Produce json
// @Success 200 {array} HeldDigestResponse
// @Failure 401 {object} map[string]string "Unauthorized"
// @Security BearerAuth
// @Router /mirror/held [get]
func (s *APIServer) handleListHeldDigests(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	out := []HeldDigestResponse{}
	if s.heldDigests == nil {
		s.respondJSON(w, http.StatusOK, out)
		return
	}
	now := time.Now()
	for _, held := range s.heldDigests.Held() {
		item := HeldDigestResponse{
			Repository:      held.Repository,
			Digest:          held.Digest,
			Source:          held.Source,
			Tags:            held.Tags,
			FirstSeen:       held.FirstSeen.Unix(),
			CooldownSeconds: int64(held.Cooldown.Seconds()),
			Released:        held.Released,
		}
		if !held.Released && held.Cooldown > 0 {
			item.RemainingSeconds = int64(max(held.FirstSeen.Add(held.Cooldown).Sub(now), 0).Seconds())
		}
		rec, err := s.stateStore.GetLastRepositoryScanSummary(r.Context(), held.Repository, held.Digest)
		switch {
		case err == nil && rec != nil:
			item.PolicyStatus = rec.PolicyStatus
			item.PolicyReason = rec.PolicyReason
			item.ScannedAt = rec.CreatedAt
		case err != nil && !errors.Is(err, statestore.ErrScanNotFound):
			s.logger.Warn("read scan of held digest", "repository", held.Repository, "digest", held.Digest, "error", err.Error())
		}
		out = append(out, item)
	}
	s.respondJSON(w, http.StatusOK, out)
}

// handleReleaseCooldown records a Cooldown release for one Held digest.
// @Summary Release a held digest from its cooldown
// @Description Writes cooldown-release on the repository's sync entries. The release skips the rest of the cooldown only; the digest still needs a passing scan and attestation before its tag moves.
// @Tags Mirror
// @Accept json
// @Produce json
// @Param request body cooldownReleaseRequest true "Digest to release"
// @Success 200 {object} ConfigEditResult
// @Failure 400 {object} map[string]string
// @Failure 409 {object} map[string]string
// @Security BearerAuth
// @Router /mirror/held/release [post]
func (s *APIServer) handleReleaseCooldown(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	var req cooldownReleaseRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		s.respondError(w, http.StatusBadRequest, "Invalid request body")
		return
	}
	repository := strings.TrimSpace(req.Repository)
	release := config.CooldownRelease{
		Digest: strings.TrimSpace(req.Digest),
		Reason: strings.TrimSpace(req.Reason),
		Author: strings.TrimSpace(req.Author),
		At:     time.Now().UTC().Format(time.RFC3339),
	}
	if repository == "" || !strings.HasPrefix(release.Digest, "sha256:") {
		s.respondError(w, http.StatusBadRequest, "repository and a sha256 digest are required")
		return
	}
	if release.Reason == "" {
		s.respondError(w, http.StatusBadRequest, "a reason is required")
		return
	}
	s.applyConfigEdit(w, r, "chore(config): release "+release.Digest+" from cooldown [skip ci]", func(current []byte) ([]byte, int, error) {
		next, err := yamledit.AddCooldownRelease(current, repository, release)
		return next, 1, err
	}, func(cat *catalog.ConfigCatalog) (int, error) {
		return cat.AddCooldownRelease(repository, release)
	}, func() int {
		s.rescanReleased(r.Context(), repository, release.Digest)
		return 0
	})
}

// rescanReleased queues the rescan of a released digest at urgent priority.
// The config edit does not requeue the repository for a release, so this is
// the only rescan it gets until the next mirror pass. A digest the runway
// holds is rescanned by the runway, under its held tag. Any other digest,
// such as a pending scan without the in-process mirror, is rescanned under
// the tag of its last scan. A failure is logged: the next mirror pass or
// rescan picks the digest up as well.
func (s *APIServer) rescanReleased(ctx context.Context, repository, digest string) {
	if s.heldDigests != nil {
		held, err := s.heldDigests.Release(ctx, repository, digest)
		if err != nil {
			s.logger.Warn("cannot queue rescan of released digest; next mirror pass rescans it",
				"repository", repository, "digest", digest, "error", err.Error())
			return
		}
		if held {
			return
		}
	}
	if s.scanEnqueuer == nil {
		return
	}
	last, err := s.stateStore.GetLastRepositoryScanSummary(ctx, repository, digest)
	if err != nil {
		if errors.Is(err, statestore.ErrScanNotFound) {
			s.logger.Info("released digest is neither held nor scanned", "repository", repository, "digest", digest)
			return
		}
		s.logger.Warn("cannot queue rescan of released digest", "repository", repository, "digest", digest, "error", err.Error())
		return
	}
	if _, err := s.scanEnqueuer.EnqueueRelease(ctx, scanenqueue.Image{Repository: repository, Digest: digest, Tag: last.Tag}); err != nil {
		s.logger.Warn("cannot queue rescan of released digest", "repository", repository, "digest", digest, "error", err.Error())
		return
	}
	s.logger.Info("queued rescan of released digest", "repository", repository, "digest", digest, "tag", last.Tag)
}

type releaseAllHeldRequest struct {
	Repository string `json:"repository"`
	Reason     string `json:"reason"`
	Author     string `json:"author,omitempty"`
}

// handleReleaseAllHeld releases every held digest of one repository.
// @Summary Release all held digests of a repository from their cooldown
// @Description Writes one cooldown-release per held digest of the repository in a single config edit: digests whose latest scan is pending in its cooldown, and digests the tag runway holds whose cooldown is not over. Each still needs a passing scan and attestation before its tag moves.
// @Tags Mirror
// @Accept json
// @Produce json
// @Param request body releaseAllHeldRequest true "Repository to release"
// @Success 200 {object} ConfigEditResult
// @Failure 400 {object} map[string]string
// @Failure 404 {object} map[string]string "Nothing held"
// @Failure 409 {object} map[string]string
// @Security BearerAuth
// @Router /mirror/held/release-all [post]
func (s *APIServer) handleReleaseAllHeld(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	var req releaseAllHeldRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		s.respondError(w, http.StatusBadRequest, "Invalid request body")
		return
	}
	repository := strings.TrimSpace(req.Repository)
	reason := strings.TrimSpace(req.Reason)
	if repository == "" {
		s.respondError(w, http.StatusBadRequest, "repository is required")
		return
	}
	if reason == "" {
		s.respondError(w, http.StatusBadRequest, "a reason is required")
		return
	}
	digests, err := s.heldDigestsOf(r.Context(), repository)
	if err != nil {
		s.respondError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if len(digests) == 0 {
		s.respondError(w, http.StatusNotFound, "nothing is held in "+repository)
		return
	}
	at := time.Now().UTC().Format(time.RFC3339)
	releases := make([]config.CooldownRelease, 0, len(digests))
	for _, digest := range digests {
		releases = append(releases, config.CooldownRelease{Digest: digest, Reason: reason, Author: strings.TrimSpace(req.Author), At: at})
	}
	message := "chore(config): release " + strconv.Itoa(len(releases)) + " held digests of " + repository + " from cooldown [skip ci]"
	s.applyConfigEdit(w, r, message, func(current []byte) ([]byte, int, error) {
		next := current
		for _, release := range releases {
			var err error
			if next, err = yamledit.AddCooldownRelease(next, repository, release); err != nil {
				return nil, 0, err
			}
		}
		return next, len(releases), nil
	}, func(cat *catalog.ConfigCatalog) (int, error) {
		for _, release := range releases {
			if _, err := cat.AddCooldownRelease(repository, release); err != nil {
				return 0, err
			}
		}
		return len(releases), nil
	}, func() int {
		for _, release := range releases {
			s.rescanReleased(r.Context(), repository, release.Digest)
		}
		return 0
	})
}

// heldDigestsOf lists the digests of repository a release can still speed up:
// current scans that are pending in their cooldown, and digests the tag runway
// holds whose cooldown is not over and not yet released. A digest held because
// it fails policy is left out: a release cannot move it.
func (s *APIServer) heldDigestsOf(ctx context.Context, repository string) ([]string, error) {
	seen := map[string]struct{}{}
	var digests []string
	add := func(digest string) {
		if _, ok := seen[digest]; ok || !strings.HasPrefix(digest, "sha256:") {
			return
		}
		seen[digest] = struct{}{}
		digests = append(digests, digest)
	}
	scans, err := s.stateStore.ListScans(ctx, statestore.ScanFilter{Repository: repository, PolicyStatus: "pending"})
	if err != nil {
		return nil, fmt.Errorf("list pending scans: %w", err)
	}
	for _, scan := range scans {
		// The store filter is a substring match.
		if strings.EqualFold(scan.Repository, repository) {
			add(scan.Digest)
		}
	}
	if s.heldDigests != nil {
		now := time.Now()
		for _, held := range s.heldDigests.Held() {
			if held.Repository != repository || held.Released || held.Cooldown <= 0 || !now.Before(held.FirstSeen.Add(held.Cooldown)) {
				continue
			}
			add(held.Digest)
		}
	}
	return digests, nil
}
