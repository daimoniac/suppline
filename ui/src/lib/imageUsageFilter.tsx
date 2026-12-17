import { createContext, useCallback, useContext, useMemo, useState } from 'react';
import { defaultImageUsageFilter, imageUsageFilterSettled, type ImageUsageFilter } from './imageUsageDefault';

interface ImageUsageFilterContextValue {
  filter: ImageUsageFilter;
  setFilter: (next: ImageUsageFilter) => void;
  /** How many cluster agents have reported. null until that is known. */
  setClusterCount: (count: number) => void;
  /**
   * Query params for API requests (e.g. in_use_mode). Undefined when the filter is "all".
   * Prefer this over the legacy in_use boolean.
   */
  inUseRequestParams: Record<string, string> | undefined;
  /**
   * False while the filter may still change because the agent count is not
   * known yet. Wait for it to avoid loading a page twice.
   */
  filterSettled: boolean;
}

const STORAGE_KEY = 'suppline:image-usage-filter';
const EXPLICIT_KEY = 'suppline:image-usage-filter-explicit';

const ImageUsageFilterContext = createContext<ImageUsageFilterContextValue | null>(null);

/** Query params for /api/v1. Omitted when the filter is "all". */
function imageUsageToRequestParams(filter: ImageUsageFilter): Record<string, string> | undefined {
  switch (filter) {
    case 'all':
      return undefined;
    case 'in-use':
      return { in_use_mode: 'in_use' };
    case 'in-use-newer':
      return { in_use_mode: 'in_use_newer' };
    case 'not-in-use':
      return { in_use_mode: 'not_in_use' };
    default:
      return undefined;
  }
}

export function ImageUsageFilterProvider({ children }: { children: React.ReactNode }) {
  const [stored, setStored] = useState<string | null>(() => (
    typeof window === 'undefined' ? null : window.localStorage.getItem(STORAGE_KEY)
  ));
  const [explicit, setExplicit] = useState(() => (
    typeof window !== 'undefined' && window.localStorage.getItem(EXPLICIT_KEY) === '1'
  ));
  // null until we know whether a cluster agent has reported.
  const [clusterCount, setClusterCount] = useState<number | null>(null);

  const filter = defaultImageUsageFilter({ stored, explicit, clusterCount });
  const filterSettled = imageUsageFilterSettled({ stored, explicit, clusterCount });

  const setFilter = useCallback((next: ImageUsageFilter) => {
    setStored(next);
    setExplicit(true);
    window.localStorage.setItem(STORAGE_KEY, next);
    window.localStorage.setItem(EXPLICIT_KEY, '1');
  }, []);

  const value = useMemo<ImageUsageFilterContextValue>(() => ({
    filter,
    setFilter,
    setClusterCount,
    inUseRequestParams: imageUsageToRequestParams(filter),
    filterSettled,
  }), [filter, filterSettled, setFilter, setClusterCount]);

  return <ImageUsageFilterContext.Provider value={value}>{children}</ImageUsageFilterContext.Provider>;
}

export function useImageUsageFilter() {
  const ctx = useContext(ImageUsageFilterContext);
  if (!ctx) {
    throw new Error('useImageUsageFilter must be used within ImageUsageFilterProvider');
  }
  return ctx;
}
