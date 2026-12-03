package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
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
// @Description Writes one cooldown-release per held digest of the repository in a single config edit: the digests HeldCount and the tags' Held field of GET /repositories/{name} report. Each still needs a passing scan and attestation before its tag moves.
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
	held, err := s.heldInRepository(r.Context(), repository)
	if err != nil {
		s.respondError(w, http.StatusInternalServerError, err.Error())
		return
	}
	digests := make([]string, 0, len(held))
	for _, entry := range held {
		digests = append(digests, entry.Digest)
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

// heldDigest is a digest a cooldown release can still speed up, with the tags
// it is held for.
type heldDigest struct {
	Digest           string
	Tags             []string
	RemainingSeconds *int64
}

// heldInRepository lists the digests of repository a release can still speed
// up. It makes no difference whether the tag is new or the digest is an update
// behind an existing tag:
//   - a current scan pending in its cooldown (the tag's own digest), and
//   - a digest the tag runway holds whose cooldown is not over and not released
//     (an update the runway keeps off its tags).
//
// A digest held because it fails policy is left out: a release cannot move it.
func (s *APIServer) heldInRepository(ctx context.Context, repository string) ([]heldDigest, error) {
	now := time.Now()
	byDigest := map[string]*heldDigest{}
	var order []string
	add := func(digest string, tags []string, remaining *int64) {
		if !strings.HasPrefix(digest, "sha256:") {
			return
		}
		entry, ok := byDigest[digest]
		if !ok {
			entry = &heldDigest{Digest: digest, RemainingSeconds: remaining}
			byDigest[digest] = entry
			order = append(order, digest)
		}
		for _, tag := range tags {
			if tag != "" && !slices.Contains(entry.Tags, tag) {
				entry.Tags = append(entry.Tags, tag)
			}
		}
		if entry.RemainingSeconds == nil {
			entry.RemainingSeconds = remaining
		}
	}
	scans, err := s.stateStore.ListScans(ctx, statestore.ScanFilter{Repository: repository, PolicyStatus: "pending"})
	if err != nil {
		return nil, fmt.Errorf("list pending scans: %w", err)
	}
	for _, scan := range scans {
		// The store filter is a substring match.
		if !strings.EqualFold(scan.Repository, repository) {
			continue
		}
		var remaining *int64
		if scan.MinimumReleaseAgeSeconds > 0 {
			left := scan.MinimumReleaseAgeSeconds - scan.ReleaseAgeSeconds - max(now.Unix()-scan.CreatedAt, 0)
			if left <= 0 {
				continue // the cooldown is over; the next scan attests it
			}
			remaining = &left
		}
		add(scan.Digest, []string{scan.Tag}, remaining)
	}
	if s.heldDigests != nil {
		for _, held := range s.heldDigests.Held() {
			if held.Repository != repository || held.Released || held.Cooldown <= 0 {
				continue
			}
			left := int64(held.FirstSeen.Add(held.Cooldown).Sub(now).Seconds())
			if left <= 0 {
				continue
			}
			add(held.Digest, held.Tags, &left)
		}
	}
	out := make([]heldDigest, 0, len(order))
	for _, digest := range order {
		out = append(out, *byDigest[digest])
	}
	return out, nil
}

// markHeldTags sets Held on the tags of detail that something is held for, and
// HeldCount for the whole repository. A tag matches by name, or by digest when
// its own digest is held under another tag name.
func (s *APIServer) markHeldTags(ctx context.Context, repository string, detail *statestore.RepositoryDetail) {
	held, err := s.heldInRepository(ctx, repository)
	if err != nil {
		s.logger.Warn("cannot list held digests", "repository", repository, "error", err.Error())
		return
	}
	detail.HeldCount = len(held)
	byTag := map[string]heldDigest{}
	byDigest := map[string]heldDigest{}
	for _, entry := range held {
		byDigest[entry.Digest] = entry
		for _, tag := range entry.Tags {
			byTag[tag] = entry
		}
	}
	for i := range detail.Tags {
		tag := &detail.Tags[i]
		entry, ok := byTag[tag.Name]
		if !ok {
			entry, ok = byDigest[tag.Digest]
		}
		if ok {
			tag.Held = &statestore.HeldTag{Digest: entry.Digest, RemainingSeconds: entry.RemainingSeconds}
		}
	}
}
