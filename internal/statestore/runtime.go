package statestore

import (
	"context"
	"database/sql"
	"sort"
	"strings"
	"time"

	"github.com/daimoniac/suppline/internal/errors"
	"github.com/daimoniac/suppline/internal/semverutil"
)

func (s *Store) RecordClusterInventory(ctx context.Context, clusterName string, images []ClusterImageEntry, reportedAt time.Time) error {
	clusterName = strings.TrimSpace(clusterName)
	if clusterName == "" {
		return errors.NewPermanentf("cluster name cannot be empty")
	}

	normalizedImages := normalizeClusterInventoryEntries(images)

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return errors.NewTransientf("failed to begin transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	reportedAtUnix := reportedAt.UTC().Unix()
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO clusters (name, last_reported_at)
		VALUES (?, ?)
		ON CONFLICT(name) DO UPDATE SET last_reported_at = excluded.last_reported_at
	`, clusterName, reportedAtUnix); err != nil {
		return errors.NewTransientf("failed to upsert cluster: %w", err)
	}

	var clusterID int64
	if err := tx.QueryRowContext(ctx, `
		SELECT id FROM clusters WHERE name = ?
	`, clusterName).Scan(&clusterID); err != nil {
		return errors.NewTransientf("failed to query cluster id: %w", err)
	}

	if _, err := tx.ExecContext(ctx, `
		DELETE FROM cluster_images WHERE cluster_id = ?
	`, clusterID); err != nil {
		return errors.NewTransientf("failed to clear previous cluster inventory: %w", err)
	}

	insertStmt, err := tx.PrepareContext(ctx, `
		INSERT INTO cluster_images (cluster_id, namespace, image_ref, tag, digest, reported_at)
		VALUES (?, ?, ?, ?, ?, ?)
	`)
	if err != nil {
		return errors.NewTransientf("failed to prepare cluster image insert: %w", err)
	}
	defer insertStmt.Close()

	seenStmt, err := tx.PrepareContext(ctx, `
		INSERT INTO cluster_images_seen (cluster_id, namespace, image_ref, tag, digest, workloads, first_seen_at, last_seen_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(cluster_id, namespace, image_ref, tag, digest)
		DO UPDATE SET last_seen_at = excluded.last_seen_at, workloads = excluded.workloads
	`)
	if err != nil {
		return errors.NewTransientf("failed to prepare cluster image seen upsert: %w", err)
	}
	defer seenStmt.Close()

	for _, image := range normalizedImages {
		namespace := strings.TrimSpace(image.Namespace)
		imageRef := strings.TrimSpace(image.ImageRef)
		tag := strings.TrimSpace(image.Tag)
		digest := strings.TrimSpace(image.Digest)

		if _, err := seenStmt.ExecContext(
			ctx,
			clusterID,
			namespace,
			imageRef,
			tag,
			digest,
			joinWorkloadNames(image.Workloads),
			reportedAtUnix,
			reportedAtUnix,
		); err != nil {
			return errors.NewTransientf("failed to upsert cluster image seen row: %w", err)
		}

		if _, err := insertStmt.ExecContext(
			ctx,
			clusterID,
			namespace,
			imageRef,
			tag,
			digest,
			reportedAtUnix,
		); err != nil {
			return errors.NewTransientf("failed to insert cluster image: %w", err)
		}
	}

	if err := tx.Commit(); err != nil {
		return errors.NewTransientf("failed to commit cluster inventory transaction: %w", err)
	}

	return nil
}

// normalizeClusterInventoryEntries keeps distinct digest variants, but removes
// digest-less duplicates when any digest was observed for the same
// namespace/image_ref/tag tuple.
func normalizeClusterInventoryEntries(images []ClusterImageEntry) []ClusterImageEntry {
	if len(images) == 0 {
		return nil
	}

	groups := make(map[clusterImageIdentity]*normalizedClusterImageGroup)
	order := make([]clusterImageIdentity, 0, len(images))

	for _, image := range images {
		namespace := strings.TrimSpace(image.Namespace)
		imageRef := strings.TrimSpace(image.ImageRef)
		tag := strings.TrimSpace(image.Tag)
		digest := strings.TrimSpace(image.Digest)

		id := clusterImageIdentity{namespace: namespace, imageRef: imageRef, tag: tag}
		group, ok := groups[id]
		if !ok {
			group = &normalizedClusterImageGroup{
				identity:   id,
				digests:    make([]string, 0, 1),
				digestSeen: make(map[string]struct{}),
				workloads:  make(map[string][]string),
			}
			groups[id] = group
			order = append(order, id)
		}

		group.workloads[digest] = mergeWorkloadNames(group.workloads[digest], image.Workloads)

		if digest == "" {
			group.hasEmpty = true
			continue
		}

		if _, exists := group.digestSeen[digest]; exists {
			continue
		}
		group.digestSeen[digest] = struct{}{}
		group.digests = append(group.digests, digest)
	}

	result := make([]ClusterImageEntry, 0, len(images))
	for _, id := range order {
		group := groups[id]
		if len(group.digests) > 0 {
			for _, digest := range group.digests {
				result = append(result, ClusterImageEntry{
					Namespace: id.namespace,
					ImageRef:  id.imageRef,
					Tag:       id.tag,
					Digest:    digest,
					Workloads: group.workloads[digest],
				})
			}
			continue
		}

		if group.hasEmpty {
			result = append(result, ClusterImageEntry{
				Namespace: id.namespace,
				ImageRef:  id.imageRef,
				Tag:       id.tag,
				Digest:    "",
				Workloads: group.workloads[""],
			})
		}
	}

	return result
}

// ListClusterSummaries returns one summary row per cluster.
func (s *Store) ListClusterSummaries(ctx context.Context) ([]ClusterSummary, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT c.name, c.last_reported_at, COUNT(ci.id) AS image_count
		FROM clusters c
		LEFT JOIN cluster_images ci ON ci.cluster_id = c.id
		GROUP BY c.id, c.name, c.last_reported_at
		ORDER BY c.name ASC
	`)
	if err != nil {
		return nil, errors.NewTransientf("failed to query cluster summaries: %w", err)
	}
	defer rows.Close()

	summaries := make([]ClusterSummary, 0)
	for rows.Next() {
		var summary ClusterSummary
		var lastReported sql.NullInt64
		if err := rows.Scan(&summary.Name, &lastReported, &summary.ImageCount); err != nil {
			return nil, errors.NewTransientf("failed to scan cluster summary row: %w", err)
		}
		if lastReported.Valid {
			v := lastReported.Int64
			summary.LastReported = &v
		}
		summaries = append(summaries, summary)
	}

	if err := rows.Err(); err != nil {
		return nil, errors.NewTransientf("error iterating cluster summary rows: %w", err)
	}

	return summaries, nil
}

// ListClusterImages returns all runtime image rows for a specific cluster.
func (s *Store) ListClusterImages(ctx context.Context, clusterName string) ([]ClusterImageSummary, error) {
	clusterName = strings.TrimSpace(clusterName)
	if clusterName == "" {
		return nil, errors.NewPermanentf("cluster name cannot be empty")
	}

	rows, err := s.db.QueryContext(ctx, `
		SELECT ci.namespace, ci.image_ref, COALESCE(ci.tag, ''), COALESCE(ci.digest, '')
		FROM cluster_images ci
		JOIN clusters c ON c.id = ci.cluster_id
		WHERE c.name = ?
		ORDER BY ci.namespace ASC, ci.image_ref ASC
	`, clusterName)
	if err != nil {
		return nil, errors.NewTransientf("failed to query cluster images: %w", err)
	}
	defer rows.Close()

	images := make([]ClusterImageSummary, 0)
	for rows.Next() {
		var image ClusterImageSummary
		if err := rows.Scan(&image.Namespace, &image.ImageRef, &image.Tag, &image.Digest); err != nil {
			return nil, errors.NewTransientf("failed to scan cluster image row: %w", err)
		}
		images = append(images, image)
	}

	if err := rows.Err(); err != nil {
		return nil, errors.NewTransientf("error iterating cluster image rows: %w", err)
	}

	return images, nil
}

// SearchClusterImages returns current cluster-agent images matching the filters.
// cluster and namespace match exactly, ignoring case. image is a substring of the
// reference, tag, or digest. limit caps the rows. A limit above 40 is treated as 40.
func (s *Store) SearchClusterImages(ctx context.Context, cluster, namespace, image string, limit int) ([]ClusterRuntimeHit, error) {
	if limit <= 0 || limit > 40 {
		limit = 40
	}
	query := `
		SELECT c.name, ci.namespace, ci.image_ref, COALESCE(ci.tag, ''), COALESCE(ci.digest, '')
		FROM cluster_images ci
		JOIN clusters c ON c.id = ci.cluster_id
		WHERE 1 = 1`
	args := make([]any, 0, 6)
	if cluster = strings.TrimSpace(cluster); cluster != "" {
		query += ` AND LOWER(c.name) = LOWER(?)`
		args = append(args, cluster)
	}
	if namespace = strings.TrimSpace(namespace); namespace != "" {
		query += ` AND LOWER(ci.namespace) = LOWER(?)`
		args = append(args, namespace)
	}
	if image = strings.TrimSpace(image); image != "" {
		like := likeContains(image)
		query += ` AND (
			LOWER(ci.image_ref) LIKE ? ESCAPE '\'
			OR LOWER(COALESCE(ci.tag, '')) LIKE ? ESCAPE '\'
			OR LOWER(COALESCE(ci.digest, '')) LIKE ? ESCAPE '\'
		)`
		args = append(args, like, like, like)
	}
	query += ` ORDER BY c.name ASC, ci.namespace ASC, ci.image_ref ASC LIMIT ?`
	args = append(args, limit)

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, errors.NewTransientf("failed to search cluster images: %w", err)
	}
	defer rows.Close()

	hits := make([]ClusterRuntimeHit, 0)
	for rows.Next() {
		var hit ClusterRuntimeHit
		if err := rows.Scan(&hit.Cluster, &hit.Namespace, &hit.ImageRef, &hit.Tag, &hit.Digest); err != nil {
			return nil, errors.NewTransientf("failed to scan cluster runtime row: %w", err)
		}
		hits = append(hits, hit)
	}
	if err := rows.Err(); err != nil {
		return nil, errors.NewTransientf("error iterating cluster runtime rows: %w", err)
	}
	return hits, nil
}

func likeContains(value string) string {
	replacer := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return "%" + replacer.Replace(strings.ToLower(strings.TrimSpace(value))) + "%"
}

// DeleteClusterInventory removes a cluster and all of its inventory rows.
func (s *Store) DeleteClusterInventory(ctx context.Context, clusterName string) error {
	clusterName = strings.TrimSpace(clusterName)
	if clusterName == "" {
		return errors.NewPermanentf("cluster name cannot be empty")
	}

	if _, err := s.db.ExecContext(ctx, `
		DELETE FROM clusters WHERE name = ?
	`, clusterName); err != nil {
		return errors.NewTransientf("failed to delete cluster inventory: %w", err)
	}

	return nil
}

// RecordScan saves scan results with full vulnerability details in a transaction

func (s *Store) getRuntimeUsageForScans(ctx context.Context, scans []runtimeLookupInput) (map[string]RuntimeUsage, error) {
	usageByDigest := make(map[string]RuntimeUsage)
	if len(scans) == 0 {
		return usageByDigest, nil
	}

	digests := make([]string, 0, len(scans))
	seenDigests := make(map[string]struct{}, len(scans))
	for _, scan := range scans {
		digest := strings.TrimSpace(scan.Digest)
		if digest == "" {
			continue
		}
		if _, exists := seenDigests[digest]; exists {
			continue
		}
		seenDigests[digest] = struct{}{}
		digests = append(digests, digest)
	}

	byDigest, err := s.queryRuntimeUsageByDigests(ctx, digests)
	if err != nil {
		return nil, err
	}

	fallbackPairs := make([]repoTagPair, 0)
	fallbackPairSeen := make(map[string]struct{})
	for _, scan := range scans {
		digest := strings.TrimSpace(scan.Digest)
		repo := strings.TrimSpace(scan.Repository)
		tag := strings.TrimSpace(scan.Tag)
		if digest == "" || repo == "" || tag == "" {
			continue
		}

		cacheKey := normalizeRepositoryRef(repo) + "|" + tag
		if _, ok := fallbackPairSeen[cacheKey]; ok {
			continue
		}
		fallbackPairSeen[cacheKey] = struct{}{}
		fallbackPairs = append(fallbackPairs, repoTagPair{
			normalizedRepo: normalizeRepositoryRef(repo),
			tag:            tag,
		})
	}

	byRepoTag, err := s.queryRuntimeUsageByRepoTags(ctx, fallbackPairs)
	if err != nil {
		return nil, err
	}

	for _, scan := range scans {
		digest := strings.TrimSpace(scan.Digest)
		if digest == "" {
			continue
		}

		usage := byDigest[digest]
		repo := strings.TrimSpace(scan.Repository)
		tag := strings.TrimSpace(scan.Tag)
		if repo != "" && tag != "" {
			cacheKey := normalizeRepositoryRef(repo) + "|" + tag
			usage = mergeRuntimeUsage(usage, byRepoTag[cacheKey])
		}
		if usage.RuntimeUsed {
			usageByDigest[digest] = usage
		}
	}

	return usageByDigest, nil
}

type repoTagPair struct {
	normalizedRepo string
	tag            string
}

// maxBindParams bounds the placeholders per query chunk, keeping each statement small.
const maxBindParams = 900

func (s *Store) queryRuntimeUsageByRepoTags(ctx context.Context, pairs []repoTagPair) (map[string]RuntimeUsage, error) {
	result := make(map[string]RuntimeUsage)
	if len(pairs) == 0 {
		return result, nil
	}

	wanted := make(map[string]struct{}, len(pairs))
	tags := make([]string, 0, len(pairs))
	seenTags := make(map[string]struct{}, len(pairs))
	for _, pair := range pairs {
		if pair.normalizedRepo == "" || pair.tag == "" {
			continue
		}
		wanted[pair.normalizedRepo+"|"+pair.tag] = struct{}{}
		if _, ok := seenTags[pair.tag]; ok {
			continue
		}
		seenTags[pair.tag] = struct{}{}
		tags = append(tags, pair.tag)
	}
	if len(wanted) == 0 || len(tags) == 0 {
		return result, nil
	}

	locationsByKey := make(map[string][]RuntimeLocation)

	for start := 0; start < len(tags); start += maxBindParams {
		end := start + maxBindParams
		if end > len(tags) {
			end = len(tags)
		}
		tagChunk := tags[start:end]

		placeholders := strings.TrimSuffix(strings.Repeat("?,", len(tagChunk)), ",")
		query := `
			SELECT ci.image_ref, COALESCE(ci.tag, ''), COALESCE(ci.digest, ''), c.name, ci.namespace
			FROM cluster_images_seen ci
			JOIN clusters c ON c.id = ci.cluster_id
			WHERE ci.last_seen_at >= COALESCE(c.last_reported_at, 0)
			  AND COALESCE(ci.tag, '') IN (` + placeholders + `)
		`
		args := make([]interface{}, 0, len(tagChunk)+1)
		for _, tag := range tagChunk {
			args = append(args, tag)
		}

		rows, err := s.db.QueryContext(ctx, query, args...)
		if err != nil {
			return nil, errors.NewTransientf("failed to query runtime fallback usage by repo tags: %w", err)
		}

		for rows.Next() {
			var imageRef, imageTag, imageDigest, cluster, namespace string
			if err := rows.Scan(&imageRef, &imageTag, &imageDigest, &cluster, &namespace); err != nil {
				_ = rows.Close()
				return nil, errors.NewTransientf("failed to scan runtime fallback usage by repo tags: %w", err)
			}

			key := normalizeRepositoryRef(imageRef) + "|" + imageTag
			if _, ok := wanted[key]; !ok {
				continue
			}

			locationsByKey[key] = append(locationsByKey[key], RuntimeLocation{
				Cluster:   cluster,
				Namespace: namespace,
				ImageRef:  imageRef,
				Tag:       imageTag,
				Digest:    imageDigest,
			})
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return nil, errors.NewTransientf("error iterating runtime fallback usage by repo tags: %w", err)
		}
		if err := rows.Close(); err != nil {
			return nil, errors.NewTransientf("failed to close runtime fallback usage rows: %w", err)
		}
	}

	for key, locations := range locationsByKey {
		result[key] = buildRuntimeUsage(locations)
	}

	return result, nil
}

// RepositoryInUse reports whether any current cluster observation matches the
// repository by name, or runs a digest stored for it. The digest match covers
// clusters that pull a mirrored image from its source registry.
func (s *Store) RepositoryInUse(ctx context.Context, repository string) (bool, error) {
	usage, err := s.queryRuntimeUsageByRepository(ctx, repository)
	if err != nil {
		return false, err
	}
	if usage.RuntimeUsed {
		return true, nil
	}
	return s.runsStoredDigest(ctx, repository)
}

// runsStoredDigest reports whether a current cluster observation reports a
// digest stored for repository.
func (s *Store) runsStoredDigest(ctx context.Context, repository string) (bool, error) {
	repository = normalizeRepositoryRef(repository)
	if repository == "" {
		return false, nil
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT DISTINCT r.name
		FROM cluster_images_seen ci
		JOIN clusters c ON c.id = ci.cluster_id
		JOIN artifacts a ON a.digest = ci.digest
		JOIN repositories r ON r.id = a.repository_id
		WHERE ci.digest != '' AND ci.last_seen_at >= COALESCE(c.last_reported_at, 0)
		  AND LOWER(r.name) LIKE ? ESCAPE '\'
	`, likeContains(repositoryNameHint(repository)))
	if err != nil {
		return false, errors.NewTransientf("failed to query running stored digests: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return false, errors.NewTransientf("failed to scan running stored digest row: %w", err)
		}
		if normalizeRepositoryRef(name) == repository {
			return true, nil
		}
	}
	if err := rows.Err(); err != nil {
		return false, errors.NewTransientf("error iterating running stored digest rows: %w", err)
	}
	return false, nil
}

// GetRuntimeUsageForScan returns runtime usage for one scan detail response.
func (s *Store) GetRuntimeUsageForScan(ctx context.Context, digest, repository, tag string) (*RuntimeUsage, error) {
	digest = strings.TrimSpace(digest)
	repository = strings.TrimSpace(repository)
	tag = strings.TrimSpace(tag)

	if digest != "" {
		byDigest, err := s.queryRuntimeUsageByDigests(ctx, []string{digest})
		if err != nil {
			return nil, err
		}
		if usage, ok := byDigest[digest]; ok {
			fallbackUsage, err := s.queryRuntimeUsageByRepoTag(ctx, repository, tag)
			if err != nil {
				return nil, err
			}
			merged := mergeRuntimeUsage(usage, fallbackUsage)
			if merged.RuntimeUsed {
				return &merged, nil
			}
		}
	}

	usage, err := s.queryRuntimeUsageByRepoTag(ctx, repository, tag)
	if err != nil {
		return nil, err
	}

	return &usage, nil
}

// getMinInUseImageTagByRepositories returns the minimum in-use image tag per repository name using
// cluster inventory (same tag ordering as the "in use + newer" filter floor). Repositories with no
// in-use image are omitted from the result.
func (s *Store) getMinInUseImageTagByRepositories(ctx context.Context, repositories []string) (map[string]string, error) {
	if len(repositories) == 0 {
		return map[string]string{}, nil
	}
	byRepository, err := s.runtimeLocationsByRepository(ctx, "")
	if err != nil {
		return nil, err
	}
	seen := make(map[string]struct{}, len(repositories))
	out := make(map[string]string)
	for _, raw := range repositories {
		repo := strings.TrimSpace(raw)
		if repo == "" {
			continue
		}
		if _, ok := seen[repo]; ok {
			continue
		}
		seen[repo] = struct{}{}
		usage := buildRuntimeUsage(byRepository[normalizeRepositoryRef(repo)])
		if !usage.RuntimeUsed {
			continue
		}
		tags := uniqueTagsFromRuntimeUsage(usage)
		if m := semverutil.MinImageTagInList(tags); m != "" {
			out[repo] = m
		}
	}
	return out, nil
}

func uniqueTagsFromRuntimeUsage(usage RuntimeUsage) []string {
	seen := make(map[string]struct{})
	var out []string
	for _, ns := range usage.Runtime {
		for _, images := range ns {
			for _, img := range images {
				t := strings.TrimSpace(img.Tag)
				if t == "" {
					continue
				}
				if _, ok := seen[t]; ok {
					continue
				}
				seen[t] = struct{}{}
				out = append(out, t)
			}
		}
	}
	return out
}

func (s *Store) queryRuntimeUsageByDigests(ctx context.Context, digests []string) (map[string]RuntimeUsage, error) {
	result := make(map[string]RuntimeUsage)
	if len(digests) == 0 {
		return result, nil
	}

	placeholders := strings.TrimSuffix(strings.Repeat("?,", len(digests)), ",")
	query := `
		SELECT ci.digest, ci.image_ref, COALESCE(ci.tag, ''), c.name, ci.namespace
		FROM cluster_images_seen ci
		JOIN clusters c ON c.id = ci.cluster_id
		WHERE ci.last_seen_at >= COALESCE(c.last_reported_at, 0)
		  AND ci.digest IN (` + placeholders + `)
	`

	args := make([]interface{}, 0, len(digests)+1)
	for _, digest := range digests {
		args = append(args, digest)
	}

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, errors.NewTransientf("failed to query runtime usage by digest: %w", err)
	}
	defer rows.Close()

	locationsByDigest := make(map[string][]RuntimeLocation)
	for rows.Next() {
		var digest, imageRef, imageTag, cluster, namespace string
		if err := rows.Scan(&digest, &imageRef, &imageTag, &cluster, &namespace); err != nil {
			return nil, errors.NewTransientf("failed to scan runtime usage by digest: %w", err)
		}
		locationsByDigest[digest] = append(locationsByDigest[digest], RuntimeLocation{
			Cluster:   cluster,
			Namespace: namespace,
			ImageRef:  imageRef,
			Tag:       imageTag,
			Digest:    digest,
		})
	}

	if err := rows.Err(); err != nil {
		return nil, errors.NewTransientf("error iterating runtime usage by digest rows: %w", err)
	}

	for digest, locations := range locationsByDigest {
		result[digest] = buildRuntimeUsage(locations)
	}

	return result, nil
}

func (s *Store) queryRuntimeUsageByRepoTag(ctx context.Context, repository, tag string) (RuntimeUsage, error) {
	repository = normalizeRepositoryRef(repository)
	tag = strings.TrimSpace(tag)
	if repository == "" || tag == "" {
		return RuntimeUsage{}, nil
	}

	rows, err := s.db.QueryContext(ctx, `
		SELECT ci.image_ref, COALESCE(ci.tag, ''), COALESCE(ci.digest, ''), c.name, ci.namespace
		FROM cluster_images_seen ci
		JOIN clusters c ON c.id = ci.cluster_id
		WHERE ci.last_seen_at >= COALESCE(c.last_reported_at, 0)
		  AND COALESCE(ci.tag, '') = ?
	`, tag)
	if err != nil {
		return RuntimeUsage{}, errors.NewTransientf("failed to query runtime fallback usage: %w", err)
	}
	defer rows.Close()

	locations := make([]RuntimeLocation, 0)
	for rows.Next() {
		var imageRef, imageTag, imageDigest, cluster, namespace string
		if err := rows.Scan(&imageRef, &imageTag, &imageDigest, &cluster, &namespace); err != nil {
			return RuntimeUsage{}, errors.NewTransientf("failed to scan runtime fallback usage: %w", err)
		}

		if imageTag != tag {
			continue
		}
		if normalizeRepositoryRef(imageRef) != repository {
			continue
		}

		locations = append(locations, RuntimeLocation{
			Cluster:   cluster,
			Namespace: namespace,
			ImageRef:  imageRef,
			Tag:       imageTag,
			Digest:    imageDigest,
		})
	}

	if err := rows.Err(); err != nil {
		return RuntimeUsage{}, errors.NewTransientf("error iterating runtime fallback usage rows: %w", err)
	}

	return buildRuntimeUsage(locations), nil
}

func (s *Store) queryRuntimeUsageByRepository(ctx context.Context, repository string) (RuntimeUsage, error) {
	repository = normalizeRepositoryRef(repository)
	if repository == "" {
		return RuntimeUsage{}, nil
	}

	byRepository, err := s.runtimeLocationsByRepository(ctx, repository)
	if err != nil {
		return RuntimeUsage{}, err
	}
	return buildRuntimeUsage(byRepository[repository]), nil
}

// runtimeLocationsByRepository reads the observations of every cluster's latest
// inventory report, keyed by normalized repository. A normalized repository
// narrows the read to the image references that can match it. Callers that look
// up many repositories pass "" and read the inventory once.
func (s *Store) runtimeLocationsByRepository(ctx context.Context, repository string) (map[string][]RuntimeLocation, error) {
	query := `
		SELECT ci.image_ref, COALESCE(ci.tag, ''), COALESCE(ci.digest, ''), c.name, ci.namespace
		FROM cluster_images_seen ci
		JOIN clusters c ON c.id = ci.cluster_id
		WHERE ci.last_seen_at >= COALESCE(c.last_reported_at, 0)`
	var args []any
	if repository != "" {
		query += ` AND LOWER(ci.image_ref) LIKE ? ESCAPE '\'`
		args = append(args, likeContains(repositoryNameHint(repository)))
	}

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, errors.NewTransientf("failed to query runtime repository usage: %w", err)
	}
	defer rows.Close()

	byRepository := make(map[string][]RuntimeLocation)
	for rows.Next() {
		var location RuntimeLocation
		if err := rows.Scan(&location.ImageRef, &location.Tag, &location.Digest, &location.Cluster, &location.Namespace); err != nil {
			return nil, errors.NewTransientf("failed to scan runtime repository usage: %w", err)
		}
		repo := normalizeRepositoryRef(location.ImageRef)
		if repo == "" {
			continue
		}
		byRepository[repo] = append(byRepository[repo], location)
	}

	if err := rows.Err(); err != nil {
		return nil, errors.NewTransientf("error iterating runtime repository usage rows: %w", err)
	}

	return byRepository, nil
}

// repositoryNameHint returns the last path segment of a normalized repository.
// NormalizeRepositoryRef lowercases a reference and keeps its last path segment,
// so every reference that normalizes to the repository contains the segment.
func repositoryNameHint(repository string) string {
	return repository[strings.LastIndex(repository, "/")+1:]
}

func mergeRuntimeUsage(primary, secondary RuntimeUsage) RuntimeUsage {
	if !primary.RuntimeUsed {
		return secondary
	}
	if !secondary.RuntimeUsed {
		return primary
	}

	locations := make([]RuntimeLocation, 0)
	locations = appendRuntimeLocations(locations, primary.Runtime)
	locations = appendRuntimeLocations(locations, secondary.Runtime)

	return buildRuntimeUsage(locations)
}

func buildRuntimeUsage(locations []RuntimeLocation) RuntimeUsage {
	if len(locations) == 0 {
		return RuntimeUsage{}
	}

	runtime := make(RuntimeInventory)
	type entryIndex struct {
		cluster, namespace string
		index              int
	}
	entrySet := make(map[string]entryIndex, len(locations))

	for _, location := range locations {
		cluster := strings.TrimSpace(location.Cluster)
		namespace := strings.TrimSpace(location.Namespace)
		if cluster == "" {
			continue
		}

		key := strings.Join([]string{cluster, namespace, location.ImageRef, location.Tag, location.Digest}, "|")
		if existing, ok := entrySet[key]; ok {
			image := &runtime[existing.cluster][existing.namespace][existing.index]
			image.Workloads = mergeWorkloadNames(image.Workloads, location.Workloads)
			continue
		}

		namespaces := runtime[cluster]
		if namespaces == nil {
			namespaces = make(map[string][]RuntimeImage)
			runtime[cluster] = namespaces
		}

		entrySet[key] = entryIndex{cluster: cluster, namespace: namespace, index: len(namespaces[namespace])}
		namespaces[namespace] = append(namespaces[namespace], RuntimeImage{
			ImageRef:  location.ImageRef,
			Tag:       location.Tag,
			Digest:    location.Digest,
			Workloads: mergeWorkloadNames(nil, location.Workloads),
		})
	}

	if len(runtime) == 0 {
		return RuntimeUsage{}
	}

	for cluster, namespaces := range runtime {
		for namespace, images := range namespaces {
			ordered := append([]RuntimeImage(nil), images...)
			sort.Slice(ordered, func(i, j int) bool {
				if ordered[i].ImageRef != ordered[j].ImageRef {
					return ordered[i].ImageRef < ordered[j].ImageRef
				}
				if ordered[i].Tag != ordered[j].Tag {
					return ordered[i].Tag < ordered[j].Tag
				}
				return ordered[i].Digest < ordered[j].Digest
			})
			namespaces[namespace] = ordered
		}
		runtime[cluster] = namespaces
	}

	return RuntimeUsage{
		RuntimeUsed: true,
		Runtime:     runtime,
	}
}

func appendRuntimeLocations(locations []RuntimeLocation, runtime RuntimeInventory) []RuntimeLocation {
	for cluster, namespaces := range runtime {
		for namespace, images := range namespaces {
			for _, image := range images {
				locations = append(locations, RuntimeLocation{
					Cluster:   cluster,
					Namespace: namespace,
					ImageRef:  image.ImageRef,
					Tag:       image.Tag,
					Digest:    image.Digest,
				})
			}
		}
	}

	return locations
}

// NormalizeRepositoryRef canonicalizes an image reference to a repository-only
// form suitable for matching runtime inventory to scanned/configured images.
func NormalizeRepositoryRef(imageRef string) string {
	ref := strings.ToLower(strings.TrimSpace(imageRef))
	if ref == "" {
		return ""
	}

	if at := strings.Index(ref, "@"); at >= 0 {
		ref = ref[:at]
	}

	lastSlash := strings.LastIndex(ref, "/")
	lastColon := strings.LastIndex(ref, ":")
	if lastColon > lastSlash {
		ref = ref[:lastColon]
	}

	parts := strings.Split(ref, "/")
	if len(parts) == 0 {
		return ""
	}

	hasRegistry := false
	if len(parts) > 1 {
		first := parts[0]
		hasRegistry = strings.Contains(first, ".") || strings.Contains(first, ":") || first == "localhost"
	}

	registry := "docker.io"
	path := ""
	if hasRegistry {
		registry = parts[0]
		path = strings.Join(parts[1:], "/")
	} else {
		path = strings.Join(parts, "/")
	}

	if registry == "index.docker.io" || registry == "registry-1.docker.io" {
		registry = "docker.io"
	}

	if registry == "docker.io" && !strings.Contains(path, "/") {
		path = "library/" + path
	}

	if path == "" {
		return ""
	}

	return registry + "/" + path
}

func normalizeRepositoryRef(imageRef string) string {
	return NormalizeRepositoryRef(imageRef)
}

// annotateRunningDigests sets RuntimeUsed and Runtime on records from the cluster
// inventory, attributing each observation to exactly one digest:
//   - an observation that reports a digest belongs to that digest;
//   - an observation without a digest, or with a digest suppline never stored for
//     that repository, belongs to the Current tag binding of its repository:tag.
//
// A Superseded record therefore counts as running only while a cluster reports its
// digest. Pods rolled onto the tag's new digest stop counting it, and pods still on
// the old digest do not count the new binding.
func (s *Store) annotateRunningDigests(ctx context.Context, records []*ScanRecord) error {
	if len(records) == 0 {
		return nil
	}

	knownDigests, err := s.storedDigestsByRepository(ctx)
	if err != nil {
		return err
	}

	rows, err := s.db.QueryContext(ctx, `
		SELECT ci.image_ref, COALESCE(ci.tag, ''), COALESCE(ci.digest, ''), c.name, ci.namespace, COALESCE(ci.workloads, '')
		FROM cluster_images_seen ci
		JOIN clusters c ON c.id = ci.cluster_id
		WHERE ci.last_seen_at >= COALESCE(c.last_reported_at, 0)
	`)
	if err != nil {
		return errors.NewTransientf("failed to query runtime inventory: %w", err)
	}
	defer rows.Close()

	byDigest := make(map[string][]RuntimeLocation)
	byCurrentTag := make(map[string][]RuntimeLocation)
	for rows.Next() {
		var location RuntimeLocation
		var workloads string
		if err := rows.Scan(&location.ImageRef, &location.Tag, &location.Digest, &location.Cluster, &location.Namespace, &workloads); err != nil {
			return errors.NewTransientf("failed to scan runtime inventory row: %w", err)
		}
		location.Workloads = splitWorkloadNames(workloads)
		location.Tag = strings.TrimSpace(location.Tag)
		location.Digest = strings.TrimSpace(location.Digest)
		repo := normalizeRepositoryRef(location.ImageRef)
		if location.Digest != "" {
			byDigest[location.Digest] = append(byDigest[location.Digest], location)
			if _, known := knownDigests[repo][location.Digest]; known {
				continue
			}
		}
		if repo != "" && location.Tag != "" {
			key := repo + "|" + location.Tag
			byCurrentTag[key] = append(byCurrentTag[key], location)
		}
	}
	if err := rows.Err(); err != nil {
		return errors.NewTransientf("error iterating runtime inventory rows: %w", err)
	}

	for _, record := range records {
		locations := append([]RuntimeLocation(nil), byDigest[strings.TrimSpace(record.Digest)]...)
		if !record.Superseded {
			key := normalizeRepositoryRef(record.Repository) + "|" + strings.TrimSpace(record.Tag)
			locations = append(locations, byCurrentTag[key]...)
		}
		usage := buildRuntimeUsage(locations)
		record.RuntimeUsed = usage.RuntimeUsed
		record.Runtime = usage.Runtime
	}
	return nil
}

// storedDigestsByRepository returns every stored digest keyed by normalized repository.
func (s *Store) storedDigestsByRepository(ctx context.Context) (map[string]map[string]struct{}, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT DISTINCT r.name, a.digest
		FROM artifacts a
		JOIN repositories r ON r.id = a.repository_id
		WHERE a.digest != ''
	`)
	if err != nil {
		return nil, errors.NewTransientf("failed to query stored digests: %w", err)
	}
	defer rows.Close()

	out := make(map[string]map[string]struct{})
	for rows.Next() {
		var repository, digest string
		if err := rows.Scan(&repository, &digest); err != nil {
			return nil, errors.NewTransientf("failed to scan stored digest row: %w", err)
		}
		repo := normalizeRepositoryRef(repository)
		if out[repo] == nil {
			out[repo] = make(map[string]struct{})
		}
		out[repo][digest] = struct{}{}
	}
	if err := rows.Err(); err != nil {
		return nil, errors.NewTransientf("error iterating stored digest rows: %w", err)
	}
	return out, nil
}

// Workload names are Kubernetes "Kind/name" pairs. Names cannot contain commas,
// so cluster_images_seen.workloads stores them sorted and comma-separated.

func mergeWorkloadNames(a, b []string) []string {
	set := make(map[string]struct{}, len(a)+len(b))
	for _, list := range [][]string{a, b} {
		for _, name := range list {
			name = strings.TrimSpace(name)
			if name == "" || strings.Contains(name, ",") {
				continue
			}
			set[name] = struct{}{}
		}
	}
	if len(set) == 0 {
		return nil
	}
	out := make([]string, 0, len(set))
	for name := range set {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

func joinWorkloadNames(names []string) string {
	return strings.Join(mergeWorkloadNames(nil, names), ",")
}

func splitWorkloadNames(stored string) []string {
	if strings.TrimSpace(stored) == "" {
		return nil
	}
	return mergeWorkloadNames(nil, strings.Split(stored, ","))
}

// RunningImage is an image a cluster currently runs.
type RunningImage struct {
	Repository string
	Tag        string
	Digest     string // empty when the cluster reported no digest
}

// ListRunningUnscanned returns the images clusters currently run in the given
// repositories for which suppline has no scan: no artifact of that repository
// with the digest, or, when the cluster reported no digest, with the tag. One
// entry per repository and digest (or tag). Repository names are matched after
// NormalizeRepositoryRef, so docker.io/x/y and x/y are the same.
func (s *Store) ListRunningUnscanned(ctx context.Context, repositories []string) ([]RunningImage, error) {
	configured := make(map[string]string, len(repositories))
	for _, repository := range repositories {
		if key := normalizeRepositoryRef(repository); key != "" {
			configured[key] = repository
		}
	}
	if len(configured) == 0 {
		return nil, nil
	}

	scannedDigests := map[string]struct{}{}
	scannedTags := map[string]struct{}{}
	rows, err := s.db.QueryContext(ctx, `
		SELECT r.name, a.digest, COALESCE(a.tag, '')
		FROM artifacts a
		JOIN repositories r ON r.id = a.repository_id
		WHERE a.last_scan_id IS NOT NULL
	`)
	if err != nil {
		return nil, errors.NewTransientf("failed to query scanned artifacts: %w", err)
	}
	for rows.Next() {
		var name, digest, tag string
		if err := rows.Scan(&name, &digest, &tag); err != nil {
			_ = rows.Close()
			return nil, errors.NewTransientf("failed to scan artifact row: %w", err)
		}
		key := normalizeRepositoryRef(name)
		scannedDigests[key+"@"+digest] = struct{}{}
		if tag != "" {
			scannedTags[key+":"+tag] = struct{}{}
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, errors.NewTransientf("error iterating scanned artifacts: %w", err)
	}
	_ = rows.Close()

	rows, err = s.db.QueryContext(ctx, `
		SELECT ci.image_ref, COALESCE(ci.tag, ''), COALESCE(ci.digest, '')
		FROM cluster_images_seen ci
		JOIN clusters c ON c.id = ci.cluster_id
		WHERE ci.last_seen_at >= COALESCE(c.last_reported_at, 0)
	`)
	if err != nil {
		return nil, errors.NewTransientf("failed to query running images: %w", err)
	}
	defer rows.Close()
	seen := map[string]struct{}{}
	var out []RunningImage
	for rows.Next() {
		var imageRef, tag, digest string
		if err := rows.Scan(&imageRef, &tag, &digest); err != nil {
			return nil, errors.NewTransientf("failed to scan running image row: %w", err)
		}
		key := normalizeRepositoryRef(imageRef)
		repository, ok := configured[key]
		if !ok {
			continue
		}
		id := key + ":" + tag
		if digest != "" {
			id = key + "@" + digest
			if _, scanned := scannedDigests[id]; scanned {
				continue
			}
		} else if _, scanned := scannedTags[id]; scanned {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, RunningImage{Repository: repository, Tag: tag, Digest: digest})
	}
	if err := rows.Err(); err != nil {
		return nil, errors.NewTransientf("error iterating running images: %w", err)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Repository != out[j].Repository {
			return out[i].Repository < out[j].Repository
		}
		return out[i].Tag < out[j].Tag
	})
	return out, nil
}
