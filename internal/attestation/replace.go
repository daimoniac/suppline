package attestation

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/match"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/remote/transport"
	"github.com/google/go-containerregistry/pkg/v1/types"
)

const (
	annotationBundlePredicate = "dev.sigstore.bundle.predicateType"
	annotationPredicateType   = "predicateType"
	annotationCreated         = "org.opencontainers.image.created"

	PredicateVuln       = "https://cosign.sigstore.dev/attestation/vuln/v1"
	predicateVuln       = PredicateVuln
	PredicateBOM        = "https://cyclonedx.org/bom"
	predicateBOM        = PredicateBOM
	predicateCosignSign = "https://sigstore.dev/cosign/sign/v1"

	// maxSameKindPasses bounds the list/delete loop. One pass can leave the previous
	// newest in place when the attestation just written is not visible yet; the next
	// pass sees it and removes that survivor.
	maxSameKindPasses = 5

	// createdSkew absorbs the one-second resolution of the created annotation when
	// matching it against the moment the attest started.
	createdSkew = 2 * time.Second
)

// errNotListedYet means the registry does not list the attestation just written. Docker
// Hub can take over a minute to list it, which is too long to block a scan on.
var errNotListedYet = errors.New("new attestation is not listed yet")

// laterWaits spaces the background retries of a collapse that found the new attestation
// unlisted. Tests shorten it.
var laterWaits = []time.Duration{30 * time.Second, time.Minute, 2 * time.Minute, 4 * time.Minute}

// visibilityWaits is how long collapse waits, between listings, for the attestation it
// just wrote to appear in the referrers list. Docker Hub lists a new referrer a few
// seconds after the push. Without waiting, the list holds only older attestations, the
// newest of which is kept, and they stay until the next scan. Tests shorten it.
var visibilityWaits = []time.Duration{time.Second, 2 * time.Second, 3 * time.Second, 4 * time.Second, 5 * time.Second}

// sameKindCleaner removes attestations of one predicate from a registry.
// keepNewest retains the referrer with the latest created time. Tests substitute it.
// Production leaves it nil and talks to the registry.
//
// since is when the attestation being kept started. With keepNewest it makes collapse
// wait until that attestation is listed. The zero value skips the wait.
type sameKindCleaner interface {
	collapse(ctx context.Context, digest name.Digest, predicate string, keepNewest bool, since time.Time) error
}

// canonicalPredicate maps a cosign --type value to the predicate type stored on the attestation.
func canonicalPredicate(cosignType string) string {
	switch cosignType {
	case "vuln":
		return predicateVuln
	case "cyclonedx":
		return predicateBOM
	case "spdx", "spdxjson":
		return "https://spdx.dev/Document"
	default:
		return cosignType
	}
}

func predicateOf(desc v1.Descriptor) string {
	if desc.Annotations == nil {
		return ""
	}
	if predicate := desc.Annotations[annotationBundlePredicate]; predicate != "" {
		return predicate
	}
	return desc.Annotations[annotationPredicateType]
}

func sameKindDigests(descs []v1.Descriptor, predicate string) []string {
	var out []string
	seen := map[string]struct{}{}
	for _, desc := range descs {
		if predicateOf(desc) != predicate {
			continue
		}
		digest := desc.Digest.String()
		if digest == "" {
			continue
		}
		if _, ok := seen[digest]; ok {
			continue
		}
		seen[digest] = struct{}{}
		out = append(out, digest)
	}
	return out
}

func allButNewest(descs []v1.Descriptor, predicate string) []string {
	var matched []v1.Descriptor
	for _, desc := range descs {
		if predicateOf(desc) == predicate && desc.Digest.String() != "" {
			matched = append(matched, desc)
		}
	}
	if len(matched) <= 1 {
		return nil
	}
	newest := 0
	for i := 1; i < len(matched); i++ {
		if createdOf(matched[i]) >= createdOf(matched[newest]) {
			newest = i
		}
	}
	var out []string
	for i, desc := range matched {
		if i == newest {
			continue
		}
		out = append(out, desc.Digest.String())
	}
	return out
}

func createdOf(desc v1.Descriptor) string {
	if desc.Annotations == nil {
		return ""
	}
	return desc.Annotations[annotationCreated]
}

// attestReplacingSameKind writes one attestation, then deletes older attestations of that
// predicate for the image. Cosign signature referrers are collapsed the same way. Other
// predicates are left alone. Cleanup failure does not fail the attest: the new attestation
// is already published, and failing here would retry and publish another one.
//
// Cleanup runs in the background. It first waits for the registry to list the new
// attestation, which takes seconds; the scan, and a CI job waiting on it, need not.
// Until it finishes, admission reads the newest attestation: SCAI and VEX predicates sign
// their issue time in metadata.timestamp, which Kyverno orders candidates by.
func (a *SigstoreAttestor) attestReplacingSameKind(ctx context.Context, operation, cosignType, predicatePath, imageRef string) error {
	predicate := canonicalPredicate(cosignType)
	digest, digestErr := a.parseImageDigest(imageRef)

	// The pipeline attests SBOM, vulnerabilities and SCAI of one image side by side. Without
	// the lock, a registry that keeps referrers in a fallback tag drops all but one of them.
	unlock := a.writes.lock(writeKey(digest, digestErr, imageRef))
	started := time.Now()
	_, attestErr := a.runCosignAttest(ctx, operation, a.attestArgs(cosignType, predicatePath, imageRef)...)
	unlock()
	if attestErr != nil {
		return attestErr
	}
	if digestErr != nil {
		a.logger.Debug("skipping attestation cleanup; image ref has no digest", "image_ref", imageRef)
		return nil
	}
	sweepSignatures := predicate != predicateCosignSign && !a.isShared(imageRef)
	a.cleanupLater(ctx, digest.String()+"|"+predicate, func(ctx context.Context) {
		a.collapseSameKind(ctx, digest, predicate, true, started)
		// Referrers annotated as cosign signatures are historical attestations stored under
		// the wrong predicate. None of them is the attestation just written, so delete every
		// one. In a shared repository they may be the owner's own signatures, so they stay.
		if sweepSignatures {
			a.collapseSameKind(ctx, digest, predicateCosignSign, false, time.Time{})
		}
	})
	return nil
}

// cleanupLater runs fn in the background, once at a time per key; a cleanup that
// finds one in flight for its key leaves the work to it. A restart drops it,
// and the next scan of the image cleans up again.
func (a *SigstoreAttestor) cleanupLater(ctx context.Context, key string, fn func(context.Context)) {
	if a.inlineCleanup {
		fn(ctx)
		return
	}
	if _, running := a.cleanups.LoadOrStore(key, struct{}{}); running {
		return
	}
	go func() {
		defer a.cleanups.Delete(key)
		fn(context.WithoutCancel(ctx))
	}()
}

// DeleteReferrers removes every referrer of one predicate. A scan that no longer publishes
// that predicate uses this so old bundles do not stay for Kyverno to download.
func (a *SigstoreAttestor) DeleteReferrers(ctx context.Context, imageRef, predicate string) error {
	digest, err := a.parseImageDigest(imageRef)
	if err != nil {
		return nil
	}
	return collapseReferrers(ctx, a, digest, predicate, false, time.Time{})
}

func (a *SigstoreAttestor) collapseSameKind(ctx context.Context, digest name.Digest, predicate string, keepNewest bool, since time.Time) {
	var err error
	if a.cleaner != nil {
		err = a.cleaner.collapse(ctx, digest, predicate, keepNewest, since)
	} else {
		err = collapseReferrers(ctx, a, digest, predicate, keepNewest, since)
	}
	if errors.Is(err, errNotListedYet) {
		a.collapseLater(ctx, digest, predicate, since)
		return
	}
	if err != nil {
		a.logger.Warn("failed to delete previous attestations",
			"image_ref", digest.String(),
			"predicate", predicate,
			"error", err)
	}
}

// collapseLater retries a collapse in the background until the registry lists the new
// attestation. The scan does not wait for it. A restart drops the retry; the next scan
// of the image collapses again.
func (a *SigstoreAttestor) collapseLater(ctx context.Context, digest name.Digest, predicate string, since time.Time) {
	key := digest.String() + "|" + predicate
	if _, running := a.deferred.LoadOrStore(key, struct{}{}); running {
		return
	}
	a.logger.Debug("new attestation not listed yet; collapsing later",
		"image_ref", digest.String(), "predicate", predicate)
	go func() {
		defer a.deferred.Delete(key)
		ctx := context.WithoutCancel(ctx)
		var err error
		for _, wait := range laterWaits {
			time.Sleep(wait)
			err = collapseReferrers(ctx, a, digest, predicate, true, since)
			if !errors.Is(err, errNotListedYet) {
				break
			}
		}
		if err != nil {
			a.logger.Warn("failed to delete previous attestations",
				"image_ref", digest.String(),
				"predicate", predicate,
				"error", err)
		}
	}()
}

// writeKey names what writes are serialized on: the image digest, or the whole ref when it has none.
func writeKey(digest name.Digest, digestErr error, imageRef string) string {
	if digestErr != nil {
		return imageRef
	}
	return digest.String()
}

func (a *SigstoreAttestor) parseImageDigest(imageRef string) (name.Digest, error) {
	var opts []name.Option
	if a.allowHTTP {
		opts = append(opts, name.Insecure)
	}
	return name.NewDigest(imageRef, opts...)
}

func remoteOptions(ctx context.Context) []remote.Option {
	return []remote.Option{
		remote.WithContext(ctx),
		remote.WithAuthFromKeychain(authn.DefaultKeychain),
	}
}

// loadReferrers and removeReferrers are the registry calls behind a collapse pass.
// Tests replace them.
var (
	loadReferrers   = referrerDescriptors
	removeReferrers = deleteReferrers
	manifestExists  = registryManifestExists
)

func referrerDescriptors(ctx context.Context, digest name.Digest) ([]v1.Descriptor, error) {
	index, err := remote.Referrers(digest, remoteOptions(ctx)...)
	if err != nil {
		return nil, err
	}
	manifest, err := index.IndexManifest()
	if err != nil {
		return nil, err
	}
	return manifest.Manifests, nil
}

// registryManifestExists reports whether the registry still serves a manifest.
func registryManifestExists(ctx context.Context, ref name.Digest) (bool, error) {
	_, err := remote.Head(ref, remoteOptions(ctx)...)
	if err == nil {
		return true, nil
	}
	if isNotFound(err) {
		return false, nil
	}
	return false, err
}

// listedSince reports whether the list holds a referrer of this predicate created at or
// after since. A referrer without a readable created time counts, so a registry that does
// not annotate it is not waited on.
func listedSince(descs []v1.Descriptor, predicate string, since time.Time) bool {
	for _, desc := range descs {
		if predicateOf(desc) != predicate {
			continue
		}
		created, err := time.Parse(time.RFC3339, createdOf(desc))
		if err != nil || !created.Before(since.Add(-createdSkew)) {
			return true
		}
	}
	return false
}

// listAfterWrite lists referrers, waiting until the attestation written at since appears.
// It returns the last list even when that attestation never shows, with an error saying so.
func listAfterWrite(ctx context.Context, digest name.Digest, predicate string, since time.Time) ([]v1.Descriptor, error) {
	for _, wait := range visibilityWaits {
		current, err := loadReferrers(ctx, digest)
		if err != nil {
			return nil, err
		}
		if listedSince(current, predicate, since) {
			return current, nil
		}
		select {
		case <-ctx.Done():
			return current, ctx.Err()
		case <-time.After(wait):
		}
	}
	current, err := loadReferrers(ctx, digest)
	if err != nil {
		return nil, err
	}
	if !listedSince(current, predicate, since) {
		return current, fmt.Errorf("%w: %s", errNotListedYet, predicate)
	}
	return current, nil
}

// goneFromRegistry reports whether none of the manifests is served any more. A referrers
// list can keep naming a deleted manifest for a while; the manifest itself is the truth.
func goneFromRegistry(ctx context.Context, digest name.Digest, stale []string) bool {
	for _, old := range stale {
		exists, err := manifestExists(ctx, digest.Context().Digest(old))
		if err != nil || exists {
			return false
		}
	}
	return true
}

func collapseReferrers(ctx context.Context, a *SigstoreAttestor, digest name.Digest, predicate string, keepNewest bool, since time.Time) error {
	var errs []error
	seen := ""
	for pass := 0; pass < maxSameKindPasses; pass++ {
		var current []v1.Descriptor
		var err error
		if pass == 0 && keepNewest && !since.IsZero() {
			current, err = listAfterWrite(ctx, digest, predicate, since)
			if errors.Is(err, errNotListedYet) {
				// Collapsing now would keep an older attestation as the newest.
				return err
			}
		} else {
			current, err = loadReferrers(ctx, digest)
		}
		if err != nil {
			return errors.Join(append(errs, err)...)
		}
		stale := sameKindDigests(current, predicate)
		if keepNewest {
			stale = allButNewest(current, predicate)
		}
		if len(stale) == 0 {
			break
		}
		keyParts := append([]string(nil), stale...)
		sort.Strings(keyParts)
		key := strings.Join(keyParts, ",")
		if key == seen {
			if goneFromRegistry(ctx, digest, stale) {
				a.logger.Debug("referrers list still names deleted attestations",
					"image_ref", digest.String(),
					"predicate", predicate,
					"count", len(stale))
				break
			}
			errs = append(errs, fmt.Errorf("still %d %s referrers after delete", len(stale), predicate))
			break
		}
		seen = key
		unlock := a.writes.lock(digest.String())
		err = removeReferrers(ctx, a, digest, predicate, stale)
		unlock()
		if err != nil {
			errs = append(errs, err)
			break
		}
	}
	// Bundle mode publishes the new attestation as a referrer. The classic .att tag is then
	// only historical, so drop this predicate from it. Classic mode just rewrote that tag
	// with --replace, and stripping it would delete the attestation we just wrote.
	// Signature referrers are not stored in that tag.
	if a.newBundleFormat && predicate != predicateCosignSign {
		unlock := a.writes.lock(digest.String())
		err := stripClassicAttestation(ctx, digest, predicate)
		unlock()
		if err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func deleteReferrers(ctx context.Context, a *SigstoreAttestor, digest name.Digest, predicate string, stale []string) error {
	var errs []error
	// Rewrite a referrers fallback tag before deleting blobs. A failed rewrite leaves the
	// tag pointing at those blobs, so deleting them would strand the index.
	if err := dropFallbackDescriptors(ctx, digest, stale); err != nil {
		return err
	}
	for _, old := range stale {
		ref := digest.Context().Digest(old)
		delErr := remote.Delete(ref, remoteOptions(ctx)...)
		if delErr != nil && !isNotFound(delErr) {
			errs = append(errs, fmt.Errorf("delete %s: %w", old, delErr))
			continue
		}
		if delErr == nil {
			a.logger.Info("deleted previous attestation",
				"image", digest.String(),
				"predicate", predicate,
				"digest", old)
		}
	}
	return errors.Join(errs...)
}

func dropFallbackDescriptors(ctx context.Context, digest name.Digest, drop []string) error {
	if len(drop) == 0 {
		return nil
	}
	tag := fallbackTag(digest)
	index, err := remote.Index(tag, remoteOptions(ctx)...)
	if isNotFound(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read referrers tag %s: %w", tag.String(), err)
	}
	manifest, err := index.IndexManifest()
	if err != nil {
		return err
	}
	dropSet := map[string]struct{}{}
	var hashes []v1.Hash
	for _, old := range drop {
		dropSet[old] = struct{}{}
		hash, err := v1.NewHash(old)
		if err != nil {
			return err
		}
		hashes = append(hashes, hash)
	}
	remaining := 0
	for _, desc := range manifest.Manifests {
		if _, ok := dropSet[desc.Digest.String()]; !ok {
			remaining++
		}
	}
	if remaining == len(manifest.Manifests) {
		return nil
	}
	if remaining == 0 {
		return ignoreNotFound(remote.Delete(tag, remoteOptions(ctx)...))
	}
	return remote.WriteIndex(tag, mutate.RemoveManifests(index, match.Digests(hashes...)), remoteOptions(ctx)...)
}

func stripClassicAttestation(ctx context.Context, digest name.Digest, predicate string) error {
	tag := classicAttTag(digest)
	desc, err := remote.Get(tag, remoteOptions(ctx)...)
	if isNotFound(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read %s: %w", tag.String(), err)
	}
	switch desc.MediaType {
	case types.OCIImageIndex, types.DockerManifestList:
		return stripClassicIndex(ctx, tag, desc, predicate)
	default:
		return stripClassicImage(ctx, tag, desc, predicate)
	}
}

func stripClassicIndex(ctx context.Context, tag name.Tag, desc *remote.Descriptor, predicate string) error {
	index, err := desc.ImageIndex()
	if err != nil {
		return err
	}
	manifest, err := index.IndexManifest()
	if err != nil {
		return err
	}
	var drop []v1.Hash
	for _, item := range manifest.Manifests {
		if predicateOf(item) == predicate {
			drop = append(drop, item.Digest)
		}
	}
	if len(drop) == 0 {
		return nil
	}
	if len(drop) == len(manifest.Manifests) {
		return ignoreNotFound(remote.Delete(tag, remoteOptions(ctx)...))
	}
	return remote.WriteIndex(tag, mutate.RemoveManifests(index, match.Digests(drop...)), remoteOptions(ctx)...)
}

func stripClassicImage(ctx context.Context, tag name.Tag, desc *remote.Descriptor, predicate string) error {
	manifest, err := desc.Image()
	if err != nil {
		return err
	}
	parsed, err := manifest.Manifest()
	if err != nil {
		return err
	}
	rewritten, changed, empty := manifestWithoutPredicate(parsed, predicate)
	if !changed {
		return nil
	}
	if empty {
		return ignoreNotFound(remote.Delete(tag, remoteOptions(ctx)...))
	}
	// Put the original manifest with this predicate's layers removed. The config and the
	// remaining layer blobs are already in the registry. Rebuilding the image would publish
	// a new config digest the registry has never seen.
	raw, err := json.Marshal(rewritten)
	if err != nil {
		return err
	}
	return remote.Put(tag, &rawManifest{mediaType: desc.MediaType, raw: raw}, remoteOptions(ctx)...)
}

func manifestWithoutPredicate(manifest *v1.Manifest, predicate string) (*v1.Manifest, bool, bool) {
	kept := make([]v1.Descriptor, 0, len(manifest.Layers))
	for _, layer := range manifest.Layers {
		if predicateOf(layer) == predicate {
			continue
		}
		kept = append(kept, layer)
	}
	if len(kept) == len(manifest.Layers) {
		return manifest, false, false
	}
	updated := *manifest
	updated.Layers = kept
	return &updated, true, len(kept) == 0
}

type rawManifest struct {
	mediaType types.MediaType
	raw       []byte
}

func (m *rawManifest) RawManifest() ([]byte, error) { return m.raw, nil }

func (m *rawManifest) MediaType() (types.MediaType, error) { return m.mediaType, nil }

func fallbackTag(digest name.Digest) name.Tag {
	return digest.Context().Tag(strings.Replace(digest.DigestStr(), ":", "-", 1))
}

func classicAttTag(digest name.Digest) name.Tag {
	return digest.Context().Tag(strings.Replace(digest.DigestStr(), ":", "-", 1) + ".att")
}

func isNotFound(err error) bool {
	var transportErr *transport.Error
	return errors.As(err, &transportErr) && transportErr.StatusCode == http.StatusNotFound
}

func ignoreNotFound(err error) error {
	if err == nil || isNotFound(err) {
		return nil
	}
	return err
}
