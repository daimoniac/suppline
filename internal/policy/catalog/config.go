package catalog

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/daimoniac/suppline/internal/config"
	"github.com/daimoniac/suppline/internal/policy"
	"github.com/daimoniac/suppline/internal/types"
)

// ConfigCatalog owns the running suppline configuration and adapts it to
// Catalog. Every edit and reload publishes a new snapshot; a snapshot returned
// by Current is never modified afterwards, so readers need no lock.
type ConfigCatalog struct {
	mu      sync.RWMutex
	config  *config.RegsyncConfig
	changed chan struct{}
}

// NewConfigCatalog creates a production catalog over parsed configuration.
func NewConfigCatalog(cfg *config.RegsyncConfig) *ConfigCatalog {
	return &ConfigCatalog{config: cfg, changed: make(chan struct{})}
}

// Current returns the running configuration snapshot. Callers must treat it as
// read-only and call Current again for each decision rather than holding it.
func (c *ConfigCatalog) Current() *config.RegsyncConfig {
	if c == nil {
		return nil
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.config
}

// Changed returns a channel that is closed when the next snapshot is published.
func (c *ConfigCatalog) Changed() <-chan struct{} {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.changed
}

func (c *ConfigCatalog) publishLocked(next *config.RegsyncConfig) {
	c.config = next
	if c.changed != nil {
		close(c.changed)
	}
	c.changed = make(chan struct{})
}

// editLocked applies fn to a private copy of the running configuration and
// publishes the copy only when fn succeeds.
func (c *ConfigCatalog) editLocked(fn func(next *config.RegsyncConfig) error) error {
	next := cloneForEdit(c.config)
	if err := fn(next); err != nil {
		return err
	}
	c.publishLocked(next)
	return nil
}

// cloneForEdit copies everything a catalog edit may change: the sync list,
// each entry's VEX lists and tag filter, and the default VEX list.
func cloneForEdit(cfg *config.RegsyncConfig) *config.RegsyncConfig {
	next := *cfg
	next.Defaults.VEX = append([]types.VEXStatement(nil), cfg.Defaults.VEX...)
	next.Sync = make([]config.SyncEntry, len(cfg.Sync))
	for i, entry := range cfg.Sync {
		entry.VEX = append([]types.VEXStatement(nil), entry.VEX...)
		entry.VEXAuto = append([]types.VEXStatement(nil), entry.VEXAuto...)
		if entry.Tags != nil {
			tags := *entry.Tags
			tags.SemverRange = append([]string(nil), tags.SemverRange...)
			entry.Tags = &tags
		}
		next.Sync[i] = entry
	}
	return &next
}

// Replace swaps in a newly parsed configuration. It returns the repositories
// whose policy or VEX decision changed, so the caller can rescan those images.
// An added repository is included. A removed one is not: it has nothing left
// to rescan. Identical decisions are not.
func (c *ConfigCatalog) Replace(next *config.RegsyncConfig) []string {
	if c == nil || next == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	before := c.decisionFingerprintsLocked()
	c.publishLocked(next)
	return changedRepositories(before, c.decisionFingerprintsLocked())
}

func (c *ConfigCatalog) decisionFingerprintsLocked() map[string]string {
	if c == nil {
		return map[string]string{}
	}
	return decisionFingerprints(c.config, true)
}

// decisionFingerprints fingerprints each repository's decision. withReleases
// adds its Cooldown releases.
func decisionFingerprints(cfg *config.RegsyncConfig, withReleases bool) map[string]string {
	out := map[string]string{}
	if cfg == nil {
		return out
	}
	for _, repository := range cfg.GetTargetRepositories() {
		policy, evidence := effectiveIn(cfg, repository)
		out[repository] = fingerprintDecision(policy, evidence) + fingerprintCooldown(cfg, repository, withReleases)
	}
	return out
}

// DecisionChanges returns the repositories of next whose policy or VEX decision
// differs from prev, including added ones. Removed repositories are left out:
// callers rescan the result, and rescanning a removed repository only fills
// the queue and recreates state its removal just cleaned up.
//
// A Cooldown release alone is not a change here: the Config edit that adds
// one queues the released digest itself, ahead of everything else. Requeuing
// the repository's current images would only put them in front of it.
func DecisionChanges(prev, next *config.RegsyncConfig) []string {
	return changedRepositories(decisionFingerprints(prev, false), decisionFingerprints(next, false))
}

func fingerprintDecision(policy *config.PolicyConfig, evidence Evidence) string {
	var b strings.Builder
	if policy != nil {
		fmt.Fprintf(&b, "%s\n%s\n", policy.Expression, policy.FailureMessage)
	}
	fmt.Fprintf(&b, "vexrepo=%t\n", evidence.UseVEXRepo)
	fmt.Fprintf(&b, "vexoci=%t\n", evidence.UseVEXOCI)
	for _, statement := range evidence.VEXStatements {
		expires := ""
		if statement.ExpiresAt != nil {
			expires = strconv.FormatInt(*statement.ExpiresAt, 10)
		}
		fmt.Fprintf(&b, "%s\t%s\t%s\t%s\t%s\n", statement.ID, statement.State, statement.Justification, expires, statement.Detail)
	}
	return b.String()
}

// fingerprintCooldown covers what decides whether a scan stays pending: the
// repository's cooldown and, withReleases, its Cooldown releases. A release
// edited into the file directly is picked up by a reload, which cannot tell
// which digest it names, so the reload rescans the repository.
func fingerprintCooldown(cfg *config.RegsyncConfig, repository string, withReleases bool) string {
	var b strings.Builder
	cooldown, err := cfg.GetCooldown(repository)
	fmt.Fprintf(&b, "cooldown=%s err=%v\n", cooldown, err)
	if !withReleases {
		return b.String()
	}
	_ = cfg.ForEachActive(func(i int) error {
		sync := cfg.Sync[i]
		if targetRepository(sync) != repository {
			return nil
		}
		for _, release := range sync.CooldownReleases {
			fmt.Fprintf(&b, "release=%s\n", release.Digest)
		}
		return nil
	})
	return b.String()
}

func changedRepositories(before, after map[string]string) []string {
	changed := make([]string, 0)
	for repository, fingerprint := range after {
		if previous, ok := before[repository]; !ok || previous != fingerprint {
			changed = append(changed, repository)
		}
	}
	sort.Strings(changed)
	return changed
}

func (c *ConfigCatalog) ResolvePolicy(repository string) (policy.PolicyConfig, error) {
	var resolved policy.PolicyConfig
	if configured, _ := c.effective(repository); configured != nil {
		resolved.Expression = configured.Expression
		resolved.FailureMessage = configured.FailureMessage
	}
	cfg := c.Current()
	if cfg == nil {
		return resolved, nil
	}
	cooldown, err := cfg.GetCooldown(repository)
	if err != nil {
		return policy.PolicyConfig{}, fmt.Errorf("invalid cooldown for target %s: %w", repository, err)
	}
	resolved.Cooldown = cooldown
	return resolved, nil
}

func (c *ConfigCatalog) ResolveExpression(repository string) string {
	configured, _ := c.effective(repository)
	if configured == nil {
		return ""
	}
	return configured.Expression
}

func (c *ConfigCatalog) ResolveEvidence(repository string) Evidence {
	_, evidence := c.effective(repository)
	return evidence
}

// effective merges defaults with the repository's sync entries. The policy is
// returned unparsed so that evidence lookups stay independent of policy syntax.
func (c *ConfigCatalog) effective(repository string) (*config.PolicyConfig, Evidence) {
	if c == nil || c.config == nil {
		return nil, Evidence{}
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.effectiveLocked(repository)
}

func (c *ConfigCatalog) effectiveLocked(repository string) (*config.PolicyConfig, Evidence) {
	return effectiveIn(c.config, repository)
}

// effectiveIn merges defaults with the repository's sync entries in cfg.
func effectiveIn(cfg *config.RegsyncConfig, repository string) (*config.PolicyConfig, Evidence) {

	configured := cfg.Defaults.Policy
	var evidence Evidence
	if cfg.Defaults.VEXRepo != nil {
		evidence.UseVEXRepo = *cfg.Defaults.VEXRepo
	}
	if cfg.Defaults.VEXOCI != nil {
		evidence.UseVEXOCI = *cfg.Defaults.VEXOCI
	}

	seen := make(map[string]struct{})
	for _, statement := range cfg.Defaults.VEX {
		if _, exists := seen[statement.ID]; exists {
			continue
		}
		seen[statement.ID] = struct{}{}
		statement.Source = types.VEXSourceManual
		evidence.VEXStatements = append(evidence.VEXStatements, statement)
	}

	policyOverridden := false
	vexRepoOverridden := false
	vexOCIOverridden := false
	_ = cfg.ForEachActive(func(i int) error {
		sync := cfg.Sync[i]
		if targetRepository(sync) != repository {
			return nil
		}
		if sync.Policy != nil && !policyOverridden {
			configured = sync.Policy
			policyOverridden = true
		}
		if sync.VEXRepo != nil && !vexRepoOverridden {
			evidence.UseVEXRepo = *sync.VEXRepo
			vexRepoOverridden = true
		}
		if sync.VEXOCI != nil && !vexOCIOverridden {
			evidence.UseVEXOCI = *sync.VEXOCI
			vexOCIOverridden = true
		}
		for _, statement := range sync.VEX {
			if _, exists := seen[statement.ID]; exists {
				continue
			}
			seen[statement.ID] = struct{}{}
			statement.Source = types.VEXSourceManual
			evidence.VEXStatements = append(evidence.VEXStatements, statement)
		}
		for _, statement := range sync.VEXAuto {
			if _, exists := seen[statement.ID]; exists {
				continue
			}
			seen[statement.ID] = struct{}{}
			statement.Source = types.VEXSourceAuto
			evidence.VEXStatements = append(evidence.VEXStatements, statement)
		}
		return nil
	})

	return withImplicitPolicy(configured), evidence
}

// withImplicitPolicy fills in policy.DefaultExpression when the configured
// policy has no expression, so a repository never runs without a gate and
// every caller sees the same expression. A configured failure message is kept.
func withImplicitPolicy(configured *config.PolicyConfig) *config.PolicyConfig {
	if configured != nil && configured.Expression != "" {
		return configured
	}
	implicit := &config.PolicyConfig{
		Expression:     policy.DefaultExpression,
		FailureMessage: policy.DefaultFailureMessage,
	}
	if configured != nil && configured.FailureMessage != "" {
		implicit.FailureMessage = configured.FailureMessage
	}
	return implicit
}

// ReplaceAutoVEX replaces vex-auto on every sync entry for repository.
// Hand-written vex statements are left untouched. vex wins on the same id
// at read time, so an auto statement with a duplicate id stays stored but is
// not effective.
func (c *ConfigCatalog) ReplaceAutoVEX(repository string, statements []types.VEXStatement) error {
	if c == nil || c.config == nil {
		return fmt.Errorf("no configuration catalog")
	}
	copied := make([]types.VEXStatement, len(statements))
	for i, statement := range statements {
		statement.Source = types.VEXSourceAuto
		copied[i] = statement
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	return c.editLocked(func(next *config.RegsyncConfig) error {
		matched := false
		_ = next.ForEachActive(func(i int) error {
			if targetRepository(next.Sync[i]) != repository {
				return nil
			}
			matched = true
			next.Sync[i].VEXAuto = append([]types.VEXStatement(nil), copied...)
			return nil
		})
		if !matched {
			return fmt.Errorf("no sync entry for repository %s", repository)
		}
		return nil
	})
}

// UpsertManualVEX inserts or replaces one hand-written vex statement on every
// sync entry for repository. vex-auto is left untouched. The manual statement
// wins over an auto statement with the same id.
func (c *ConfigCatalog) UpsertManualVEX(repository string, statement types.VEXStatement) error {
	if c == nil || c.config == nil {
		return fmt.Errorf("no configuration catalog")
	}
	statement.Source = types.VEXSourceManual
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.editLocked(func(next *config.RegsyncConfig) error {
		matched := false
		_ = next.ForEachActive(func(i int) error {
			if targetRepository(next.Sync[i]) != repository {
				return nil
			}
			matched = true
			replaced := false
			for j := range next.Sync[i].VEX {
				if next.Sync[i].VEX[j].ID == statement.ID {
					next.Sync[i].VEX[j] = statement
					replaced = true
					break
				}
			}
			if !replaced {
				next.Sync[i].VEX = append(next.Sync[i].VEX, statement)
			}
			return nil
		})
		if !matched {
			return fmt.Errorf("no sync entry for repository %s", repository)
		}
		return nil
	})
}

// AutoVEX returns the triage-owned statements stored for a repository.
func (c *ConfigCatalog) AutoVEX(repository string) []types.VEXStatement {
	if c == nil || c.config == nil {
		return nil
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	var out []types.VEXStatement
	seen := make(map[string]struct{})
	_ = c.config.ForEachActive(func(i int) error {
		sync := c.config.Sync[i]
		if targetRepository(sync) != repository {
			return nil
		}
		for _, statement := range sync.VEXAuto {
			if _, exists := seen[statement.ID]; exists {
				continue
			}
			seen[statement.ID] = struct{}{}
			statement.Source = types.VEXSourceAuto
			out = append(out, statement)
		}
		return nil
	})
	return out
}

func (c *ConfigCatalog) Repositories() []string {
	if c == nil || c.config == nil {
		return nil
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	return append([]string(nil), c.config.GetTargetRepositories()...)
}

func (c *ConfigCatalog) ListPolicies() PolicyListing {
	listing := PolicyListing{}
	if c == nil || c.config == nil {
		return listing
	}
	c.mu.RLock()
	defer c.mu.RUnlock()

	// Without defaults.policy the implicit default applies, and is listed as
	// the default policy.
	cfg := withImplicitPolicy(c.config.Defaults.Policy)
	listing.Default = &policy.PolicyConfig{
		Expression:     cfg.Expression,
		FailureMessage: cfg.FailureMessage,
	}

	_ = c.config.ForEachActive(func(i int) error {
		sync := c.config.Sync[i]
		if sync.Policy == nil || sync.Policy.Expression == "" {
			return nil
		}
		repository := targetRepository(sync)
		if repository == "" {
			return nil
		}
		if listing.Overrides == nil {
			listing.Overrides = make(map[string]policy.PolicyConfig)
		}
		listing.Overrides[repository] = policy.PolicyConfig{
			Expression:     sync.Policy.Expression,
			FailureMessage: sync.Policy.FailureMessage,
		}
		return nil
	})
	return clonePolicyListing(listing)
}

func (c *ConfigCatalog) IsExempted(repository, statementID string, at time.Time) (bool, *types.VEXStatement) {
	return findExemption(c.ResolveEvidence(repository).VEXStatements, statementID, at)
}

func (c *ConfigCatalog) StatementIDs() []string {
	if c == nil || c.config == nil {
		return nil
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	ids := make(map[string]struct{})
	for _, statement := range c.config.Defaults.VEX {
		ids[statement.ID] = struct{}{}
	}
	_ = c.config.ForEachActive(func(i int) error {
		sync := c.config.Sync[i]
		for _, statement := range sync.VEX {
			ids[statement.ID] = struct{}{}
		}
		for _, statement := range sync.VEXAuto {
			ids[statement.ID] = struct{}{}
		}
		return nil
	})
	return sortedKeys(ids)
}

func (c *ConfigCatalog) UsesVEXRepo() bool {
	if c == nil || c.config == nil {
		return false
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.config.Defaults.VEXRepo != nil && *c.config.Defaults.VEXRepo {
		return true
	}
	uses := false
	_ = c.config.ForEachActive(func(i int) error {
		sync := c.config.Sync[i]
		if sync.VEXRepo != nil && *sync.VEXRepo {
			uses = true
		}
		return nil
	})
	return uses
}

// Upstream returns the catalog source image and platform for a mirrored repository.
func (c *ConfigCatalog) Upstream(repository string) (source, platform string, ok bool) {
	if c == nil || c.config == nil {
		return "", "", false
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	_ = c.config.ForEachActive(func(i int) error {
		sync := c.config.Sync[i]
		if ok || targetRepository(sync) != repository {
			return nil
		}
		// An in-place repository has no upstream: it is the image itself.
		if sync.InPlace || strings.TrimSpace(sync.Source) == "" {
			return nil
		}
		source = strings.TrimSpace(sync.Source)
		platform = strings.TrimSpace(sync.Platform)
		ok = true
		return nil
	})
	return source, platform, ok
}

// SetSemverRanges replaces tags.semverRange on sync entries that match target.
func (c *ConfigCatalog) SetSemverRanges(target string, ranges []string) (int, error) {
	if c == nil || c.config == nil {
		return 0, fmt.Errorf("no configuration catalog")
	}
	if strings.TrimSpace(target) == "" || len(ranges) == 0 {
		return 0, fmt.Errorf("semver update needs a target and at least one range")
	}
	copied := append([]string(nil), ranges...)
	c.mu.Lock()
	defer c.mu.Unlock()
	updated := 0
	err := c.editLocked(func(next *config.RegsyncConfig) error {
		return next.ForEachActive(func(i int) error {
			ok, err := config.SyncTargetMatches(next.Sync[i].Target, next.Sync[i].Type, target)
			if err != nil {
				return err
			}
			if !ok || next.Sync[i].Tags == nil {
				return nil
			}
			next.Sync[i].Tags.SemverRange = append([]string(nil), copied...)
			updated++
			return nil
		})
	})
	if err != nil {
		return 0, err
	}
	return updated, nil
}

// AddCooldownRelease records a Cooldown release on every sync entry of
// repository, replacing an earlier release of the same digest.
func (c *ConfigCatalog) AddCooldownRelease(repository string, release config.CooldownRelease) (int, error) {
	if c == nil || c.config == nil {
		return 0, fmt.Errorf("no configuration catalog")
	}
	if strings.TrimSpace(repository) == "" || strings.TrimSpace(release.Digest) == "" {
		return 0, fmt.Errorf("cooldown release needs a repository and a digest")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	updated := 0
	err := c.editLocked(func(next *config.RegsyncConfig) error {
		for i := range next.Sync {
			if targetRepository(next.Sync[i]) != repository {
				continue
			}
			releases := make([]config.CooldownRelease, 0, len(next.Sync[i].CooldownReleases)+1)
			for _, existing := range next.Sync[i].CooldownReleases {
				if existing.Digest != release.Digest {
					releases = append(releases, existing)
				}
			}
			next.Sync[i].CooldownReleases = append(releases, release)
			updated++
		}
		if updated == 0 {
			return fmt.Errorf("no sync entry for repository %s", repository)
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return updated, nil
}

// SetAllowUnused sets AllowUnused on every sync and in-place entry of
// repository. It returns the number of entries for repository.
func (c *ConfigCatalog) SetAllowUnused(repository string, allow bool) (int, error) {
	if c == nil || c.config == nil {
		return 0, fmt.Errorf("no configuration catalog")
	}
	repository = strings.TrimSpace(repository)
	if repository == "" {
		return 0, fmt.Errorf("repository must not be empty")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	matched := 0
	err := c.editLocked(func(next *config.RegsyncConfig) error {
		for i := range next.Sync {
			if targetRepository(next.Sync[i]) != repository {
				continue
			}
			next.Sync[i].AllowUnused = allow
			matched++
		}
		if matched == 0 {
			return fmt.Errorf("no sync entry for repository %s", repository)
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return matched, nil
}

// RemoveSyncTargets drops sync entries whose target matches one of targets.
func (c *ConfigCatalog) RemoveSyncTargets(targets []string) (int, error) {
	if c == nil || c.config == nil {
		return 0, fmt.Errorf("no configuration catalog")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	removed := 0
	err := c.editLocked(func(next *config.RegsyncConfig) error {
		n, err := next.KeepActive(func(entry config.SyncEntry) (bool, error) {
			for _, target := range targets {
				ok, err := config.SyncTargetMatches(entry.Target, entry.Type, target)
				if err != nil {
					return false, err
				}
				if ok {
					return false, nil
				}
			}
			return true, nil
		})
		removed = n
		return err
	})
	if err != nil {
		return 0, err
	}
	return removed, nil
}

// RemoveVEXIDs drops hand-written and auto statements with these ids.
func (c *ConfigCatalog) RemoveVEXIDs(ids []string) (int, error) {
	if c == nil || c.config == nil {
		return 0, fmt.Errorf("no configuration catalog")
	}
	wanted := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		wanted[id] = struct{}{}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	removed := 0
	_ = c.editLocked(func(next *config.RegsyncConfig) error {
		next.Defaults.VEX, removed = dropVEXIDs(next.Defaults.VEX, wanted, removed)
		return next.ForEachActive(func(i int) error {
			var n int
			next.Sync[i].VEX, n = dropVEXIDs(next.Sync[i].VEX, wanted, 0)
			removed += n
			next.Sync[i].VEXAuto, n = dropVEXIDs(next.Sync[i].VEXAuto, wanted, 0)
			removed += n
			return nil
		})
	})
	return removed, nil
}

// SyncVEX returns the statements written on the sync entries for repository,
// without defaults. Source is the key each statement is stored under. An id is
// left out when defaults also define it or when more than one entry stores it:
// the effective statement is then not one copy the entry alone decides, so it
// cannot be judged or removed one copy at a time.
func (c *ConfigCatalog) SyncVEX(repository string) []types.VEXStatement {
	if c == nil || c.config == nil {
		return nil
	}
	c.mu.RLock()
	defer c.mu.RUnlock()

	defaults := make(map[string]struct{}, len(c.config.Defaults.VEX))
	for _, statement := range c.config.Defaults.VEX {
		defaults[statement.ID] = struct{}{}
	}
	var all []types.VEXStatement
	_ = c.config.ForEachActive(func(i int) error {
		sync := c.config.Sync[i]
		if targetRepository(sync) != repository {
			return nil
		}
		for _, statement := range sync.VEX {
			statement.Source = types.VEXSourceManual
			all = append(all, statement)
		}
		for _, statement := range sync.VEXAuto {
			statement.Source = types.VEXSourceAuto
			all = append(all, statement)
		}
		return nil
	})

	counts := make(map[string]int, len(all))
	for _, statement := range all {
		counts[statement.ID]++
	}
	out := make([]types.VEXStatement, 0, len(all))
	for _, statement := range all {
		if counts[statement.ID] > 1 {
			continue
		}
		if _, shadowed := defaults[statement.ID]; shadowed {
			continue
		}
		out = append(out, statement)
	}
	return out
}

// ShadowedSyncVEX returns the statements written on the sync entries for
// repository whose id is also in defaults.vex. Defaults come first and the
// first statement for an id wins, so these copies never apply. Each id and
// source is returned once: removing that copy cannot change the effective
// statement, which stays in defaults.
func (c *ConfigCatalog) ShadowedSyncVEX(repository string) []types.VEXStatement {
	if c == nil || c.config == nil {
		return nil
	}
	c.mu.RLock()
	defer c.mu.RUnlock()

	defaults := make(map[string]struct{}, len(c.config.Defaults.VEX))
	for _, statement := range c.config.Defaults.VEX {
		defaults[statement.ID] = struct{}{}
	}
	if len(defaults) == 0 {
		return nil
	}
	seen := make(map[string]struct{})
	var out []types.VEXStatement
	add := func(statement types.VEXStatement, source string) {
		if _, shadowed := defaults[statement.ID]; !shadowed {
			return
		}
		key := source + "\x00" + statement.ID
		if _, dup := seen[key]; dup {
			return
		}
		seen[key] = struct{}{}
		statement.Source = source
		out = append(out, statement)
	}
	_ = c.config.ForEachActive(func(i int) error {
		sync := c.config.Sync[i]
		if targetRepository(sync) != repository {
			return nil
		}
		for _, statement := range sync.VEX {
			add(statement, types.VEXSourceManual)
		}
		for _, statement := range sync.VEXAuto {
			add(statement, types.VEXSourceAuto)
		}
		return nil
	})
	return out
}

// EntryVEXRef names one statement stored on the sync entries of a repository.
// Source is types.VEXSourceManual or types.VEXSourceAuto.
type EntryVEXRef struct {
	Repository string
	ID         string
	Source     string
}

// RemoveEntryVEX drops the referenced statements from the sync entries of their
// repositories. Each ref only removes the copy stored under its own source
// key. defaults and other repositories are not changed.
func (c *ConfigCatalog) RemoveEntryVEX(refs []EntryVEXRef) (int, error) {
	if c == nil || c.config == nil {
		return 0, fmt.Errorf("no configuration catalog")
	}
	wanted := make(map[string]map[string]map[string]struct{})
	for _, ref := range refs {
		id := strings.TrimSpace(ref.ID)
		if id == "" || strings.TrimSpace(ref.Repository) == "" {
			continue
		}
		if wanted[ref.Repository] == nil {
			wanted[ref.Repository] = make(map[string]map[string]struct{})
		}
		if wanted[ref.Repository][ref.Source] == nil {
			wanted[ref.Repository][ref.Source] = make(map[string]struct{})
		}
		wanted[ref.Repository][ref.Source][id] = struct{}{}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	removed := 0
	_ = c.editLocked(func(next *config.RegsyncConfig) error {
		return next.ForEachActive(func(i int) error {
			byRepo, ok := wanted[targetRepository(next.Sync[i])]
			if !ok {
				return nil
			}
			var n int
			next.Sync[i].VEX, n = dropVEXIDs(next.Sync[i].VEX, byRepo[types.VEXSourceManual], 0)
			removed += n
			next.Sync[i].VEXAuto, n = dropVEXIDs(next.Sync[i].VEXAuto, byRepo[types.VEXSourceAuto], 0)
			removed += n
			return nil
		})
	})
	return removed, nil
}

func dropVEXIDs(list []types.VEXStatement, wanted map[string]struct{}, removed int) ([]types.VEXStatement, int) {
	if len(list) == 0 || len(wanted) == 0 {
		return list, removed
	}
	next := make([]types.VEXStatement, 0, len(list))
	for _, statement := range list {
		if _, ok := wanted[statement.ID]; ok {
			removed++
			continue
		}
		next = append(next, statement)
	}
	return next, removed
}

func targetRepository(sync config.SyncEntry) string {
	target := sync.Target
	if sync.Type == "image" {
		if index := strings.LastIndex(target, ":"); index != -1 {
			target = target[:index]
		}
	}
	return target
}

func sortedKeys(values map[string]struct{}) []string {
	result := make([]string, 0, len(values))
	for value := range values {
		result = append(result, value)
	}
	sort.Strings(result)
	return result
}
