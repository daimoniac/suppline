export type ImageUsageFilter = 'all' | 'in-use' | 'in-use-newer' | 'not-in-use';

function isValidFilter(value: string | null): value is ImageUsageFilter {
  return value === 'all' || value === 'in-use' || value === 'in-use-newer' || value === 'not-in-use';
}

/**
 * The filter to show. With no cluster agent, "in use" matches nothing, so the
 * view is every image until the user picks a filter. A stored "all" or
 * "not in use" is kept: those were never written automatically. Once an agent
 * has reported, the unset choice is "in use + newer".
 */
export function defaultImageUsageFilter(opts: {
  stored: string | null;
  explicit: boolean;
  clusterCount: number | null;
}): ImageUsageFilter {
  const stored = isValidFilter(opts.stored) ? opts.stored : null;
  if (opts.explicit && stored) return stored;
  if (stored === 'all' || stored === 'not-in-use') return stored;
  if (opts.clusterCount === null || opts.clusterCount === 0) return 'all';
  return stored ?? 'in-use-newer';
}

/**
 * Whether defaultImageUsageFilter can still change once the agent count is
 * known. Pages wait for this before loading, so they do not load the "all"
 * view and then load again with the real filter.
 */
export function imageUsageFilterSettled(opts: {
  stored: string | null;
  explicit: boolean;
  clusterCount: number | null;
}): boolean {
  if (opts.clusterCount !== null) return true;
  const stored = isValidFilter(opts.stored) ? opts.stored : null;
  if (opts.explicit && stored) return true;
  return stored === 'all' || stored === 'not-in-use';
}
