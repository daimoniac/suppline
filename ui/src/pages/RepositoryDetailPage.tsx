import { useEffect, useState, useCallback, useMemo } from 'react';
import { Link, useParams, useSearchParams } from 'react-router';
import { useAuth } from '../lib/auth';
import { useToast } from '../lib/toast';
import { formatRelativeTime, cooldownDaysLeft, formatHeld, compareTagNames, heldDaysLeft } from '../lib/utils';
import { useImageUsageFilter } from '../lib/imageUsageFilter';
import { LoadingState, ErrorState, StatusBadge, VulnCounts, SortHeader, Pagination, ConfirmModal, RuntimeUsageBadge, PageFiltersBar, FilterActionButton, PolicyStatusSelect, PolicyDescriptionText, RepoName, FullRefWithCopy, ReleaseHeldModal } from '../components/ui';
import type { RepositoryTag } from '../lib/api';
import { ArrowLeft, LockOpen, RefreshCw } from 'lucide-react';
import { useSortablePaginationState } from '../lib/useSortablePaginationState';
import { usePageSizePreference } from '../lib/pageSizePreference';
import { scheduleEffectLoad } from '../lib/scheduleEffectLoad';

export default function RepositoryDetailPage() {
  const { name } = useParams<{ name: string }>();
  const decodedName = decodeURIComponent(name || '');
  const { apiClient } = useAuth();
  const { toast } = useToast();
  const { inUseRequestParams } = useImageUsageFilter();
  const { pageSize, setPageSize, options: pageSizeOptions } = usePageSizePreference();
  const [searchParams] = useSearchParams();

  const [allTags, setAllTags] = useState<RepositoryTag[]>([]);
  const [total, setTotal] = useState(0);
  const [policyDescription, setPolicyDescription] = useState('');
  const [policyExpression, setPolicyExpression] = useState('');
  const [heldCount, setHeldCount] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [search, setSearch] = useState(searchParams.get('search') || '');
  const [policyFilter, setPolicyFilter] = useState('all');
  const [confirmRescan, setConfirmRescan] = useState<{ type: 'repo' | 'tag'; name: string } | null>(null);
  const [releasingAll, setReleasingAll] = useState(false);
  const [releaseTag, setReleaseTag] = useState<RepositoryTag | null>(null);

  const policyFilteredTags = useMemo(() => {
    if (policyFilter === 'all') return allTags;
    return allTags.filter(t => (t.PolicyStatus || (t.PolicyPassed ? 'passed' : 'failed')) === policyFilter);
  }, [allTags, policyFilter]);

  const effectiveTotal = policyFilteredTags.length;

  const { sortColumn: sortCol, sortDirection: sortDir, toggleSort, page, setPage, totalPages, offset } = useSortablePaginationState({
    initialSortColumn: 'name',
    initialSortDirection: 'asc',
    resolveNewColumnDirection: () => 'asc',
    pageSize,
    totalItems: effectiveTotal,
  });

  const load = useCallback(async () => {
    if (!decodedName) return;
    setLoading(true);
    setError('');
    try {
      const fetchSize = 200;
      let fetchOffset = 0;
      let expectedTotal = 0;
      const collected: RepositoryTag[] = [];

      do {
        const resp = await apiClient.getRepository(decodedName, {
          limit: fetchSize,
          offset: fetchOffset,
          ...(search && { search }),
          ...(inUseRequestParams && inUseRequestParams),
        });
        const pageTags = resp?.Tags || [];
        expectedTotal = resp?.Total || 0;
        if (fetchOffset === 0) {
          setPolicyDescription(resp?.PolicyDescription || '');
          setPolicyExpression(resp?.PolicyExpression || '');
          setHeldCount(resp?.HeldCount || 0);
        }
        collected.push(...pageTags);
        fetchOffset += pageTags.length;

        if (pageTags.length === 0) break;
      } while (fetchOffset < expectedTotal);

      setAllTags(collected);
      setTotal(expectedTotal || collected.length);
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : 'Failed to load');
    } finally {
      setLoading(false);
    }
  }, [apiClient, decodedName, inUseRequestParams, search]);

  const filteredAndSortedTags = useMemo(() => {
    const colMap: Record<string, keyof RepositoryTag> = {
      name: 'Name',
      lastScanTime: 'LastScanTime',
      status: 'PolicyPassed',
    };
    const apiCol = colMap[sortCol] || 'Name';
    return [...policyFilteredTags].sort((a, b) => {
      const av = a[apiCol as keyof RepositoryTag] as unknown;
      const bv = b[apiCol as keyof RepositoryTag] as unknown;
      if (sortCol === 'name') {
        const cmp = compareTagNames(String(av || ''), String(bv || ''));
        return sortDir === 'asc' ? cmp : -cmp;
      }
      if (typeof av === 'number' && typeof bv === 'number') return sortDir === 'asc' ? av - bv : bv - av;
      if (typeof av === 'boolean' && typeof bv === 'boolean') {
        const an = av ? 1 : 0;
        const bn = bv ? 1 : 0;
        return sortDir === 'asc' ? an - bn : bn - an;
      }
      return sortDir === 'asc'
        ? String(av || '').localeCompare(String(bv || ''))
        : String(bv || '').localeCompare(String(av || ''));
    });
  }, [policyFilteredTags, sortCol, sortDir]);

  const tags = useMemo(() => {
    return filteredAndSortedTags.slice(offset, offset + pageSize);
  }, [filteredAndSortedTags, offset, pageSize]);

  useEffect(() => { scheduleEffectLoad(load); }, [load]);

  const releaseTagHeld = async (reason: string) => {
    if (!releaseTag) return;
    try {
      const result = await apiClient.releaseCooldown(decodedName, releaseTag.Held?.Digest || releaseTag.Digest, reason);
      toast(result.commit ? `Released; committed ${result.commit.slice(0, 7)}. The tag moves after a passing scan.` : 'Released. The tag moves after a passing scan.', 'success');
      await load();
    } catch (e: unknown) {
      toast(e instanceof Error ? e.message : 'Failed to release digest', 'error');
      throw e;
    }
  };

  const releaseAllHeld = async (reason: string) => {
    try {
      const result = await apiClient.releaseAllHeld(decodedName, reason);
      const what = `Released ${result.updated} held digest${result.updated === 1 ? '' : 's'}`;
      toast(result.commit ? `${what}; committed ${result.commit.slice(0, 7)}. Tags move after a passing scan.` : `${what}. Tags move after a passing scan.`, 'success');
      await load();
    } catch (e: unknown) {
      toast(e instanceof Error ? e.message : 'Failed to release held digests', 'error');
      throw e;
    }
  };

  const handleSort = (col: string) => {
    toggleSort(col);
  };

  const handleRescan = async (type: 'repo' | 'tag', n: string) => {
    setConfirmRescan(null);
    try {
      const resp = type === 'repo'
        ? await apiClient.triggerRepositoryRescan(decodedName)
        : await apiClient.triggerTagRescan(decodedName, n);
      toast(resp.message || 'Rescan triggered', 'success');
      setTimeout(load, 2000);
    } catch (e: unknown) {
      toast(e instanceof Error ? e.message : 'Failed', 'error');
    }
  };

  if (loading && tags.length === 0 && !search) return <LoadingState />;
  // A search-triggered error (e.g. no matches -> 404) should not hijack the whole page.
  if (error && !search) return <ErrorState message={error} onRetry={load} />;

  return (
    <div>
      <div className="flex flex-wrap items-center gap-4 mb-6">
        <Link to="/repositories" className="p-2 rounded-lg border border-border hover:bg-bg-tertiary transition-colors">
          <ArrowLeft className="w-4 h-4" />
        </Link>
        <div className="flex-1 min-w-0 basis-64">
          <h1 className="text-2xl font-bold"><RepoName repo={decodedName} iconClassName="w-5 h-5" /></h1>
          <FullRefWithCopy value={decodedName} />
          <p className="text-sm text-text-secondary">{effectiveTotal} tag{effectiveTotal !== 1 ? 's' : ''}{policyFilter !== 'all' ? ` (filtered from ${total})` : ''}</p>
          <PolicyDescriptionText
            description={policyDescription}
            expression={policyExpression}
            className="mt-1"
          />
        </div>
        {heldCount > 0 && (
          <button onClick={() => setReleasingAll(true)} title="Skip the rest of the cooldown of every held digest. Tags move after a passing scan." className="px-4 py-2 text-sm rounded-lg border border-info/30 text-info hover:bg-info-bg flex items-center gap-2 transition-colors">
            <LockOpen className="w-4 h-4" /> Release All Held ({heldCount})
          </button>
        )}
        <button onClick={() => setConfirmRescan({ type: 'repo', name: decodedName })} className="px-4 py-2 text-sm rounded-lg border border-warning/30 text-warning hover:bg-warning-bg flex items-center gap-2 transition-colors">
          <RefreshCw className="w-4 h-4" /> Rescan All
        </button>
      </div>

      <PageFiltersBar>
        <input
          value={search}
          onChange={e => { setSearch(e.target.value); setError(''); }}
          onKeyDown={e => { if (e.key === 'Enter') { setPage(1); load(); } }}
          placeholder="Filter tags..."
          className="flex-1 max-w-xs px-3 py-2 bg-bg-secondary border border-border rounded-lg text-sm text-text-primary placeholder:text-text-muted focus:outline-none focus:border-accent/50 transition-colors"
        />
        <PolicyStatusSelect value={policyFilter} onChange={v => { setPolicyFilter(v); setPage(1); }} />
        <FilterActionButton onClick={() => { setPage(1); load(); }}>Filter</FilterActionButton>
      </PageFiltersBar>

      <div className="bg-bg-primary border border-border rounded-xl overflow-hidden">
        {tags.length === 0 ? (
          <div className="p-12 text-center text-text-secondary text-sm">
            {search ? (
              <>
                <p className="mb-3">No tags matching &ldquo;{search}&rdquo;</p>
                <button onClick={() => { setSearch(''); setError(''); setPage(1); }} className="px-4 py-2 bg-accent text-bg-primary rounded-lg text-sm font-medium hover:bg-accent-hover transition-colors">Clear search</button>
              </>
            ) : error ? (
              <>
                <p className="mb-3">{error}</p>
                <button onClick={() => { setError(''); load(); }} className="px-4 py-2 bg-accent text-bg-primary rounded-lg text-sm font-medium hover:bg-accent-hover transition-colors">Retry</button>
              </>
            ) : 'No tags found'}
          </div>
        ) : (
          <div className="overflow-x-auto"><table className="w-full"><thead><tr className="border-b border-border">
            <SortHeader column="name" label="Tag" sortColumn={sortCol} sortDirection={sortDir} onSort={handleSort} />
            <SortHeader column="lastScanTime" label="Last Scan" sortColumn={sortCol} sortDirection={sortDir} onSort={handleSort} />
            <th className="px-4 py-3 text-left text-xs font-medium text-text-secondary uppercase">Vulns</th>
            <SortHeader column="status" label="Status" sortColumn={sortCol} sortDirection={sortDir} onSort={handleSort} />
            <th className="px-4 py-3 text-left text-xs font-medium text-text-secondary uppercase">Action</th>
          </tr></thead><tbody>
            {tags.map(tag => {
              const isPending = tag.PolicyStatus === 'pending';
              return (
                <tr key={tag.Name} className="border-b border-border/50 hover:bg-bg-secondary transition-colors">
                  <td className="px-4 py-3 text-sm text-accent">
                    {tag.Digest ? (
                      <Link className="hover:underline" to={`/repositories/${encodeURIComponent(decodedName)}/tags/${encodeURIComponent(tag.Digest)}`}>{tag.Name}</Link>
                    ) : (
                      <span>{tag.Name}</span>
                    )}
                  </td>
                  <td className="px-4 py-3 text-sm text-text-secondary">{tag.LastScanTime ? formatRelativeTime(tag.LastScanTime) : 'Never'}</td>
                  <td className="px-4 py-3"><VulnCounts critical={tag.VulnerabilityCount?.Critical} high={tag.VulnerabilityCount?.High} medium={tag.VulnerabilityCount?.Medium} low={tag.VulnerabilityCount?.Low} exempted={tag.VulnerabilityCount?.Exempted} /></td>
                  <td className="px-4 py-3">
                    <div className="flex items-center gap-2 flex-wrap">
                      {tag.ScanError ? <span className="text-xs text-danger" title={tag.ScanError}>Error</span> : <StatusBadge passed={tag.PolicyPassed} status={tag.PolicyStatus} />}
                      {(tag.Held || isPending) && (
                        <span className="px-1.5 py-0.5 rounded text-[10px] font-semibold bg-warning-bg text-warning" title="A digest for this tag waits out its cooldown: the tag moves to it after the cooldown and a passing scan">
                          {formatHeld(tag.Held ? heldDaysLeft(tag.Held.RemainingSeconds) : cooldownDaysLeft(tag.ReleaseAgeSeconds, tag.MinimumReleaseAgeSeconds, tag.LastScanTime))}
                        </span>
                      )}
                      <RuntimeUsageBadge inUse={!!tag.RuntimeUsed} runtime={tag.Runtime} whitelisted={!!tag.Whitelisted} />
                    </div>
                  </td>
                  <td className="px-4 py-3">
                    {/* Below sm the buttons show their icon only and stack, so the column stays narrow. */}
                    <div className="flex flex-col sm:flex-row items-start sm:items-center gap-2">
                      {tag.Held && (
                        <button onClick={() => setReleaseTag(tag)} title="Release held: skip the rest of the cooldown" aria-label={`Release held tag ${tag.Name}`} className="px-2 sm:px-3 py-1 text-xs rounded border border-info/30 text-info hover:bg-info-bg flex items-center gap-1 transition-colors">
                          <LockOpen className="w-3 h-3" /><span className="hidden sm:inline">Release</span>
                        </button>
                      )}
                      <button onClick={() => setConfirmRescan({ type: 'tag', name: tag.Name })} title="Rescan" aria-label={`Rescan tag ${tag.Name}`} className="px-2 sm:px-3 py-1 text-xs rounded border border-warning/30 text-warning hover:bg-warning-bg flex items-center gap-1 transition-colors">
                        <RefreshCw className="w-3 h-3" /><span className="hidden sm:inline">Rescan</span>
                      </button>
                    </div>
                  </td>
                </tr>
              );
            })}
          </tbody></table></div>
        )}
        <Pagination
          currentPage={page}
          totalPages={totalPages}
          total={effectiveTotal}
          pageSize={pageSize}
          onPageChange={setPage}
          onPageSizeChange={(size) => { setPageSize(size); setPage(1); }}
          pageSizeOptions={pageSizeOptions}
          itemLabel="tags"
        />
      </div>

      <ReleaseHeldModal
        open={releaseTag !== null}
        title="Release held"
        message={releaseTag ? `Skip the rest of the cooldown of ${releaseTag.Name} (${(releaseTag.Held?.Digest || releaseTag.Digest).slice(0, 19)}…). This is recorded in suppline.yml. The tag still moves only after a passing scan and attestation.` : ''}
        confirmLabel="Release now"
        onRelease={releaseTagHeld}
        onClose={() => setReleaseTag(null)}
      />

      <ReleaseHeldModal
        open={releasingAll}
        title="Release all held"
        message={`Skip the rest of the cooldown of every held digest in ${decodedName}. Each release is recorded in suppline.yml. A tag still moves only after a passing scan and attestation.`}
        confirmLabel="Release all"
        onRelease={releaseAllHeld}
        onClose={() => setReleasingAll(false)}
      />

      <ConfirmModal
        open={!!confirmRescan}
        title={`Rescan ${confirmRescan?.type === 'repo' ? 'Repository' : 'Tag'}`}
        message={confirmRescan?.type === 'repo' ? `Rescan all images in "${decodedName}"?` : `Rescan tag "${confirmRescan?.name}" in "${decodedName}"?`}
        onConfirm={() => confirmRescan && handleRescan(confirmRescan.type, confirmRescan.name)}
        onCancel={() => setConfirmRescan(null)}
      />
    </div>
  );
}

