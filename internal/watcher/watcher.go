package watcher

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/daimoniac/suppline/internal/config"
	domainerrors "github.com/daimoniac/suppline/internal/errors"
	"github.com/daimoniac/suppline/internal/policy/catalog"
	"github.com/daimoniac/suppline/internal/queue"
	"github.com/daimoniac/suppline/internal/registry"
	"github.com/daimoniac/suppline/internal/scanenqueue"
	"github.com/daimoniac/suppline/internal/statestore"
	"github.com/daimoniac/suppline/internal/types"
)

// Watcher continuously monitors the container registry for new and updated images
type Watcher interface {
	// Start begins the continuous discovery loop
	Start(ctx context.Context) error

	// Discover performs a single discovery cycle
	Discover(ctx context.Context) error
}

// watcherImpl implements the Watcher interface
type watcherImpl struct {
	registryClient registry.Client
	currentConfig  config.Source
	policyCatalog  catalog.Catalog
	stateStore     statestore.StateStore
	taskQueue      queue.TaskQueue
	scanEnqueuer   *scanenqueue.Enqueuer
	pollInterval   time.Duration
	rescanInterval time.Duration
	heldDigests    func(repository string) []string
	configChanged  func() <-chan struct{}
	logger         *slog.Logger
	built          builtCache
}

// Config contains configuration for the watcher
type Config struct {
	PollInterval   time.Duration
	RescanInterval time.Duration
	// HeldDigests lists digests the tag runway holds off a tag. Their scans
	// are kept like current digests so the runway can publish them.
	HeldDigests func(repository string) []string
	// ConfigChanged returns a channel that is closed when the running
	// configuration is replaced. Repositories a reload adds are discovered at
	// once instead of on the next full pass. Nil turns this off.
	ConfigChanged func() <-chan struct{}
}

// NewWatcher creates a new registry watcher
func NewWatcher(
	registryClient registry.Client,
	regsyncConfig *config.RegsyncConfig,
	stateStore statestore.StateStore,
	taskQueue queue.TaskQueue,
	config Config,
	logger *slog.Logger,
) Watcher {
	return NewWatcherWithEnqueuer(
		registryClient,
		regsyncConfig,
		stateStore,
		taskQueue,
		scanenqueue.New(taskQueue, nil),
		config,
		logger,
	)
}

// NewWatcherWithEnqueuer creates a registry watcher with a shared scan enqueuer.
func NewWatcherWithEnqueuer(
	registryClient registry.Client,
	regsyncConfig *config.RegsyncConfig,
	stateStore statestore.StateStore,
	taskQueue queue.TaskQueue,
	scanEnqueuer *scanenqueue.Enqueuer,
	watcherConfig Config,
	logger *slog.Logger,
) Watcher {
	running := catalog.NewConfigCatalog(regsyncConfig)
	return NewWatcherWithCatalogAndEnqueuer(
		registryClient, running.Current, stateStore, taskQueue,
		scanEnqueuer, running, watcherConfig, logger,
	)
}

// NewWatcherWithCatalogAndEnqueuer creates a watcher using shared seams.
// currentConfig is read on every discovery decision, so reloads take effect.
func NewWatcherWithCatalogAndEnqueuer(
	registryClient registry.Client,
	currentConfig config.Source,
	stateStore statestore.StateStore,
	taskQueue queue.TaskQueue,
	scanEnqueuer *scanenqueue.Enqueuer,
	policyCatalog catalog.Catalog,
	config Config,
	logger *slog.Logger,
) Watcher {
	return &watcherImpl{
		registryClient: registryClient,
		currentConfig:  currentConfig,
		policyCatalog:  policyCatalog,
		stateStore:     stateStore,
		taskQueue:      taskQueue,
		scanEnqueuer:   scanEnqueuer,
		pollInterval:   config.PollInterval,
		rescanInterval: config.RescanInterval,
		heldDigests:    config.HeldDigests,
		configChanged:  config.ConfigChanged,
		logger:         logger,
	}
}

// Start begins the continuous discovery loop
func (w *watcherImpl) Start(ctx context.Context) error {
	w.logger.Info("starting registry watcher",
		"poll_interval", w.pollInterval.String(),
		"rescan_interval", w.rescanInterval.String())

	if w.configChanged != nil {
		// Take the signal and the repositories now, so a reload published
		// before the goroutine runs is still seen as a change.
		changed := w.configChanged()
		known := make(map[string]struct{})
		for _, repo := range w.currentConfig().GetTargetRepositories() {
			known[repo] = struct{}{}
		}
		go w.discoverAddedRepositories(ctx, changed, known)
	}

	// Perform initial discovery
	if err := w.Discover(ctx); err != nil {
		w.logger.Error("initial discovery failed",
			"error", err.Error())
	}

	// Start polling loop - wait for poll interval after each discovery completes
	for {
		select {
		case <-ctx.Done():
			w.logger.Info("registry watcher shutting down")
			return ctx.Err()
		case <-time.After(w.pollInterval):
			if err := w.Discover(ctx); err != nil {
				w.logger.Error("discovery cycle failed",
					"error", err.Error())
			}
		}
	}
}

// discoverAddedRepositories processes the repositories a configuration reload
// adds as soon as the reload is published. A full pass over every repository
// takes long enough that a new in-place repository would otherwise wait for
// the pass after the running one. Removed repositories are left to the next
// pass, which reconciles them.
func (w *watcherImpl) discoverAddedRepositories(ctx context.Context, changed <-chan struct{}, known map[string]struct{}) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-changed:
		}
		changed = w.configChanged()
		targets := w.currentConfig().GetTargetRepositories()
		var added []string
		next := make(map[string]struct{}, len(targets))
		for _, repo := range targets {
			next[repo] = struct{}{}
			if _, ok := known[repo]; !ok {
				added = append(added, repo)
			}
		}
		known = next
		for _, repo := range added {
			w.logger.Info("discovering repository added by a configuration reload", "repo", repo)
			if err := w.processRepository(ctx, repo); err != nil {
				// A new mirror target may not be copied yet; the next pass retries.
				w.logger.Warn("failed to discover added repository; the next pass retries",
					"repo", repo, "error", err.Error())
			}
		}
	}
}

// Discover performs a single discovery cycle
func (w *watcherImpl) Discover(ctx context.Context) error {
	w.logger.Info("starting discovery cycle")

	// Get target repositories from regsync config (already filtered)
	repositories, err := w.registryClient.ListRepositories(ctx)
	if err != nil {
		// Error already classified in registry package
		return fmt.Errorf("failed to list repositories: %w", err)
	}

	w.logger.Info("discovered target repositories",
		"count", len(repositories))

	configured := make(map[string]struct{}, len(repositories))
	for _, repo := range repositories {
		configured[repo] = struct{}{}
	}

	// Process each repository
	// Note: Rescan interval checking is handled within processTag's shouldScanImage logic
	for _, repo := range repositories {
		if err := w.processRepository(ctx, repo); err != nil {
			w.logger.Error("failed to process repository",
				"repo", repo,
				"error", err.Error())
			continue
		}
	}

	w.reconcileOrphanedRepositories(ctx, configured)

	w.logger.Info("discovery cycle completed")
	return nil
}

// processRepository discovers and enqueues images from a single repository
func (w *watcherImpl) processRepository(ctx context.Context, repo string) error {
	// Get exemption evidence for this target repository
	evidence := w.policyCatalog.ResolveEvidence(repo)

	// Check for expiring VEX statements and log warnings
	w.checkExpiringVEXStatements(repo, evidence.VEXStatements)

	// Check if this repository has specific tags defined (type=image entries)
	specificTags := w.currentConfig().GetTagsForRepository(repo)

	var tags []string
	var err error

	if entry, inPlace := w.currentConfig().InPlaceEntryFor(repo); inPlace {
		// Nothing filtered an in-place repository before it reached the
		// registry, so the watcher applies the entry's tag sets itself.
		tags, err = w.inPlaceTags(ctx, repo, entry)
		if err != nil {
			return err
		}
		w.logger.Debug("in-place tags selected", "repo", repo, "tag_count", len(tags))
	} else if len(specificTags) > 0 {
		// For type=image entries, use the specific tags
		tags = specificTags
		w.logger.Debug("using specific tags for repository",
			"repo", repo,
			"tags", tags)
	} else {
		// For type=repository entries, list all tags
		tags, err = w.registryClient.ListTags(ctx, repo)
		if err != nil {
			// Error already classified in registry package
			return fmt.Errorf("failed to list tags: %w", err)
		}

		w.logger.Debug("repository tags discovered",
			"repo", repo,
			"tag_count", len(tags))
	}

	// Process each tag. Digests resolved here are the tag's current point of
	// truth; a cluster can still be pinned to an older digest of the same tag.
	currentDigests := make([]string, 0, len(tags))
	for _, tag := range tags {
		if tag == "" {
			continue
		}
		digest, err := w.processTag(ctx, repo, tag)
		if digest != "" {
			currentDigests = append(currentDigests, digest)
		}
		if err != nil {
			w.logger.Error("failed to process tag",
				"repo", repo,
				"tag", tag,
				"error", err.Error())
			continue
		}
	}

	w.renewSupersededDigests(ctx, repo, tags, currentDigests)
	w.reconcileStoredTags(ctx, repo, tags)

	return nil
}

// reconcileStoredTags removes stored tag bindings that are no longer present in the
// live (or configured) tag set for a managed repository.
func (w *watcherImpl) reconcileStoredTags(ctx context.Context, repo string, liveTags []string) {
	cleanupStore, ok := w.stateStore.(statestore.StateStoreCleanup)
	if !ok {
		return
	}

	stored, err := cleanupStore.ListArtifactTags(ctx, repo)
	if err != nil {
		w.logger.Warn("failed to list stored tags for reconciliation",
			"repo", repo,
			"error", err.Error())
		return
	}

	liveSet := make(map[string]struct{}, len(liveTags))
	for _, tag := range liveTags {
		liveSet[tag] = struct{}{}
	}
	// A Held digest of a new tag is scanned under a tag the registry does not
	// have yet. Its scan must stay, or the runway could never publish it.
	held := map[string]struct{}{}
	if w.heldDigests != nil {
		for _, digest := range w.heldDigests(repo) {
			held[digest] = struct{}{}
		}
	}

	var removed int
	for _, binding := range stored {
		if _, exists := liveSet[binding.Tag]; exists {
			continue
		}
		if _, isHeld := held[binding.Digest]; isHeld {
			continue
		}
		if w.digestInUse(ctx, repo, binding.Digest) {
			// A cluster still runs it under this tag, for example a digest a
			// Helm chart pins. Renewals keep its attestation valid.
			continue
		}
		w.logger.Info("removing stale tag binding during discovery",
			"repo", repo,
			"tag", binding.Tag,
			"digest", binding.Digest)
		if cleanupErr := cleanupStore.CleanupArtifactTag(ctx, repo, binding.Digest, binding.Tag); cleanupErr != nil {
			w.logger.Error("failed to cleanup stale tag during discovery",
				"repo", repo,
				"tag", binding.Tag,
				"digest", binding.Digest,
				"error", cleanupErr.Error())
			continue
		}
		removed++
	}

	if removed > 0 {
		w.logger.Info("reconciled stale tags for repository",
			"repo", repo,
			"removed", removed)
	}
}

// inUseChecker reports whether cluster inventory runs repository@digest.
type inUseChecker interface {
	DigestInUse(ctx context.Context, repository, digest string) (bool, error)
}

// digestInUse reports whether a cluster runs repo@digest. An inventory error
// counts as in use, so a binding is not dropped on a failed read.
func (w *watcherImpl) digestInUse(ctx context.Context, repo, digest string) bool {
	checker, ok := w.stateStore.(inUseChecker)
	if !ok {
		return false
	}
	used, err := checker.DigestInUse(ctx, repo, digest)
	if err != nil {
		w.logger.Warn("cannot read cluster inventory; keeping tag binding",
			"repo", repo,
			"digest", digest,
			"error", err.Error())
		return true
	}
	return used
}

// reconcileOrphanedRepositories removes state for repositories that are no longer
// configured as sync targets.
func (w *watcherImpl) reconcileOrphanedRepositories(ctx context.Context, configured map[string]struct{}) {
	cleanupStore, ok := w.stateStore.(statestore.StateStoreCleanup)
	if !ok {
		return
	}

	storedRepos, err := cleanupStore.ListStoredRepositoryNames(ctx)
	if err != nil {
		w.logger.Warn("failed to list stored repositories for reconciliation",
			"error", err.Error())
		return
	}

	var removed int
	for _, repo := range storedRepos {
		if _, ok := configured[repo]; ok {
			continue
		}
		w.logger.Info("removing orphaned repository no longer in sync config",
			"repo", repo)
		if cleanupErr := cleanupStore.CleanupRepository(ctx, repo); cleanupErr != nil {
			w.logger.Error("failed to cleanup orphaned repository",
				"repo", repo,
				"error", cleanupErr.Error())
			continue
		}
		removed++
	}

	if removed > 0 {
		w.logger.Info("reconciled orphaned repositories",
			"removed", removed)
	}
}

// shouldScanImage determines if an image should be scanned based on digest comparison and scan history
func (w *watcherImpl) shouldScanImage(
	ctx context.Context,
	repo string,
	tag string,
	currentDigest string,
	rescanInterval time.Duration,
) (shouldScan bool, reason string, isRescan bool, err error) {
	// Step 1: Check scan history for this repository. The same digest in another
	// repository still needs its own scan: cosign attestations are attached to
	// the repository, so a signature on the other mirror does not admit this one.
	lastScan, err := w.stateStore.GetLastRepositoryScanSummary(ctx, repo, currentDigest)
	if err != nil {
		if errors.Is(err, statestore.ErrScanNotFound) {
			// isRescan=false but this will be marked as IsFirstScan=true in caller
			return true, "never scanned before", false, nil
		}
		// Error already classified in statestore package
		return false, "", false, fmt.Errorf("failed to check scan history: %w", err)
	}

	// Step 2: Check if digest in scan record matches current digest
	if lastScan.Digest != currentDigest {
		return true, "digest changed since last scan", false, nil
	}

	// Step 3: Check rescan interval
	lastScanTime := time.Unix(lastScan.CreatedAt, 0).UTC()
	timeSinceLastScan := time.Since(lastScanTime)
	if timeSinceLastScan >= rescanInterval {
		return true, fmt.Sprintf("rescan interval elapsed (%v since last scan)", timeSinceLastScan), true, nil
	}

	// Step 4: Check for pending manual rescan tasks before skipping
	// Only check this when we would otherwise skip due to rescan interval
	hasPendingRescan, err := w.taskQueue.HasPendingTask(ctx, repo, currentDigest)
	if err != nil {
		w.logger.Warn("failed to check for pending rescan tasks, proceeding with skip decision",
			"digest", currentDigest,
			"error", err.Error())
	} else if hasPendingRescan {
		return false, "manual rescan already queued", false, nil
	}

	// Step 5: Skip - already scanned and up to date
	return false, fmt.Sprintf("already scanned %v ago, no changes", timeSinceLastScan), false, nil
}

// processTag processes a single image tag. The returned digest is the one the
// tag currently resolves to, including when a later step fails.
func (w *watcherImpl) processTag(ctx context.Context, repo, tag string) (string, error) {
	// Get current digest from registry
	currentDigest, err := w.registryClient.GetDigest(ctx, repo, tag)
	if err != nil {
		// Error already classified in registry package
		return "", fmt.Errorf("failed to get current digest: %w", err)
	}

	// When this digest was already scanned under a sibling tag, bind the alias so
	// GetRepository lists it without waiting for a redundant rescan.
	if err := w.ensureAliasTagBinding(ctx, repo, tag, currentDigest); err != nil {
		w.logger.Warn("failed to ensure alias tag binding",
			"repo", repo,
			"tag", tag,
			"digest", currentDigest,
			"error", err.Error())
	}

	// Get rescan interval from regsync config (with fallback)
	rescanInterval, err := w.currentConfig().GetRescanInterval(repo)
	if err != nil {
		w.logger.Warn("failed to parse rescan interval, using default 7d",
			"repo", repo,
			"error", err.Error())
		rescanInterval = 7 * 24 * time.Hour
	}

	// Determine if scanning is needed
	shouldScan, reason, isRescan, err := w.shouldScanImage(ctx, repo, tag, currentDigest, rescanInterval)
	if err != nil {
		w.logger.Error("failed to determine scan necessity, enqueuing to be safe",
			"repo", repo,
			"tag", tag,
			"error", err.Error())
		shouldScan = true
		reason = "error checking scan state"
		isRescan = false
	}

	// Log decision with structured fields and record metrics
	if shouldScan {
		// Get last scan info for additional context in logs
		lastScan, scanErr := w.stateStore.GetLastRepositoryScanSummary(ctx, repo, currentDigest)

		// Build log attributes
		attrs := []any{
			"repo", repo,
			"tag", tag,
			"digest", currentDigest,
			"reason", reason,
			"is_rescan", isRescan,
		}

		// Add additional context based on reason
		if scanErr == nil && lastScan != nil {
			if lastScan.Digest != currentDigest {
				attrs = append(attrs, "old_digest", lastScan.Digest, "new_digest", currentDigest)
			}
			if isRescan {
				lastScanTime := time.Unix(lastScan.CreatedAt, 0).UTC()
				timeSinceLastScan := time.Since(lastScanTime)
				attrs = append(attrs,
					"last_scan_time", lastScanTime.Format(time.RFC3339),
					"time_since_scan", timeSinceLastScan.String(),
					"rescan_interval", rescanInterval.String())
			}
		}

		w.logger.Debug("enqueuing scan task", attrs...)
	} else {
		// For skip decisions, get last scan info to include in logs
		lastScan, scanErr := w.stateStore.GetLastRepositoryScanSummary(ctx, repo, currentDigest)

		// Build log attributes
		attrs := []any{
			"repo", repo,
			"tag", tag,
			"digest", currentDigest,
			"reason", reason,
		}

		var timeSinceLastScan time.Duration
		if scanErr == nil && lastScan != nil {
			lastScanTime := time.Unix(lastScan.CreatedAt, 0).UTC()
			timeSinceLastScan = time.Since(lastScanTime)
			attrs = append(attrs,
				"last_scan_time", lastScanTime.Format(time.RFC3339),
				"time_since_scan", timeSinceLastScan.String(),
				"rescan_interval", rescanInterval.String())
		}

		w.logger.Debug("skipping scan", attrs...)

		return currentDigest, nil
	}

	discoveryKind := scanenqueue.DiscoveryScan
	if isRescan {
		discoveryKind = scanenqueue.DiscoveryRescan
	} else if reason == "never scanned before" {
		discoveryKind = scanenqueue.DiscoveryFirstScan
	}

	if _, err := w.scanEnqueuer.EnqueueDiscovery(ctx, scanenqueue.Image{
		Repository: repo,
		Digest:     currentDigest,
		Tag:        tag,
	}, discoveryKind); err != nil {
		// Error already classified in queue package
		return currentDigest, fmt.Errorf("failed to enqueue task: %w", err)
	}

	return currentDigest, nil
}

// supersededDigestRenewer keeps attestations for digests a tag has moved off
// while a cluster still references them.
type supersededDigestRenewer interface {
	ReconcileSupersededDigests(ctx context.Context, repository string, currentDigests []string, rescanInterval time.Duration) ([]statestore.DigestRenewal, error)
}

// renewSupersededDigests enqueues a scan for each in-use digest that is not the
// tag's current resolution and whose attestation window needs extending.
//
// A digest suppline has no stored binding for, under a tag the registry does
// not have, is scanned only while its manifest is still in the repository. A
// Helm chart can pin such a digest, and the cluster needs its attestation.
// Once the manifest is gone the scan cannot record the digest, and would drop
// it again every cycle.
func (w *watcherImpl) renewSupersededDigests(ctx context.Context, repo string, tags, currentDigests []string) {
	renewer, ok := w.stateStore.(supersededDigestRenewer)
	if !ok {
		return
	}

	rescanInterval, err := w.currentConfig().GetRescanInterval(repo)
	if err != nil {
		w.logger.Warn("failed to parse rescan interval, using default 7d",
			"repo", repo,
			"error", err.Error())
		rescanInterval = 7 * 24 * time.Hour
	}

	if w.heldDigests != nil {
		currentDigests = append(currentDigests, w.heldDigests(repo)...)
	}
	renewals, err := renewer.ReconcileSupersededDigests(ctx, repo, currentDigests, rescanInterval)
	if err != nil {
		w.logger.Warn("failed to reconcile superseded digests",
			"repo", repo,
			"error", err.Error())
		return
	}

	liveTags := make(map[string]struct{}, len(tags))
	for _, tag := range tags {
		liveTags[tag] = struct{}{}
	}

	for _, renewal := range renewals {
		if _, live := liveTags[renewal.Tag]; !renewal.StoredTag && !live && !w.digestStored(ctx, renewal) {
			continue
		}
		if _, err := w.scanEnqueuer.EnqueueRescan(ctx, scanenqueue.Image{
			Repository: renewal.Repository,
			Digest:     renewal.Digest,
			Tag:        renewal.Tag,
		}); err != nil {
			w.logger.Error("failed to enqueue superseded digest renewal",
				"repo", renewal.Repository,
				"tag", renewal.Tag,
				"digest", renewal.Digest,
				"error", err.Error())
			continue
		}
		w.logger.Info("enqueued attestation renewal for superseded digest",
			"repo", renewal.Repository,
			"tag", renewal.Tag,
			"digest", renewal.Digest)
	}
}

// digestStored reports whether the renewal's digest is still in the
// repository. A registry error skips the renewal until the next cycle.
func (w *watcherImpl) digestStored(ctx context.Context, renewal statestore.DigestRenewal) bool {
	_, err := w.registryClient.GetManifest(ctx, renewal.Repository, renewal.Digest)
	if err == nil {
		return true
	}
	attrs := []any{
		"repo", renewal.Repository,
		"tag", renewal.Tag,
		"digest", renewal.Digest,
	}
	if domainerrors.IsManifestNotFound(domainerrors.ClassifyRegistryError(err)) {
		w.logger.Debug("skipping renewal of in-use digest that is gone from the registry", attrs...)
		return false
	}
	w.logger.Warn("cannot check in-use digest in the registry; next discovery retries",
		append(attrs, "error", err.Error())...)
	return false
}

// ensureAliasTagBinding creates a stored tag binding when the digest was already
// scanned under a different tag (queue dedup / shouldScan skip path).
func (w *watcherImpl) ensureAliasTagBinding(ctx context.Context, repo, tag, digest string) error {
	created, err := w.stateStore.EnsureArtifactTagBinding(ctx, repo, digest, tag)
	if err != nil {
		return err
	}
	if created {
		w.logger.Info("bound alias tag to previously scanned digest",
			"repo", repo,
			"tag", tag,
			"digest", digest)
	}
	return nil
}

// checkExpiringVEXStatements logs warnings for VEX statements expiring soon
func (w *watcherImpl) checkExpiringVEXStatements(repo string, statements []types.VEXStatement) {
	nowUnix := time.Now().Unix()
	warningThreshold := int64(7 * 24 * 3600) // 7 days in seconds

	for _, stmt := range statements {
		if stmt.ExpiresAt == nil {
			continue // No expiry, skip
		}

		secondsUntilExpiry := *stmt.ExpiresAt - nowUnix
		timeUntilExpiry := time.Duration(secondsUntilExpiry) * time.Second
		if secondsUntilExpiry > 0 && secondsUntilExpiry <= warningThreshold {
			w.logger.Warn("VEX statement expiring soon",
				"repo", repo,
				"cve_id", stmt.ID,
				"state", string(stmt.State),
				"time_until_expiry", timeUntilExpiry.String(),
				"detail", stmt.Detail)
		}
	}
}
