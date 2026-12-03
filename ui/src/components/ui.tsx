import { cn, severityColor, copyToClipboard, truncateDigest, getRuntimeClusterCount, getRuntimeClusterNames } from '../lib/utils';
import { Loader2, AlertCircle, Search, ChevronUp, ChevronDown, Copy, Server, Flame } from 'lucide-react';
import { Fragment, useState, type ReactNode } from 'react';
import { siCodeberg, siDigitalocean, siDocker, siGitea, siGithub, siGitlab, siGooglecloud, siJfrog, siRedhat } from 'simple-icons';
import { parseImageRef, type RegistryInfo, type RegistryKind } from '../lib/registry';
import type { KEVInfo, RuntimeInventory } from '../lib/api';
import { kevBadgeTitle } from '../lib/kev';
import { Link } from 'react-router';
import { useImageUsageFilter } from '../lib/imageUsageFilter';
import { useToast } from '../lib/toast';

export function StatusBadge({ passed, label, status }: { passed: boolean; label?: string; status?: string }) {
  const isPending = status === 'pending';
  return <span className={cn('inline-flex items-center px-2 py-0.5 rounded text-xs font-medium', isPending ? 'bg-warning-bg text-warning' : passed ? 'bg-success-bg text-success' : 'bg-danger-bg text-danger')}>{label || (isPending ? 'Held' : passed ? 'Passed' : 'Failed')}</span>;
}

/** Labelled one-liner for a human-readable CEL policy; hides when description is empty. */
export function PolicyDescriptionText({
  description,
  expression,
  label = 'Policy gate',
  className,
}: {
  description?: string | null;
  expression?: string | null;
  label?: string;
  className?: string;
}) {
  if (!description) return null;
  return (
    <p className={cn('text-xs text-text-muted', className)} title={expression || undefined}>
      <span className="text-text-muted">{label}: </span>
      <span className="text-text-secondary">{description}</span>
    </p>
  );
}

export function SeverityBadge({ severity, count }: { severity: string; count?: number }) {
  return <span className={cn('inline-flex items-center gap-1 px-2 py-0.5 rounded text-xs font-semibold text-white', severityColor(severity))}>{count !== undefined ? count : severity.toUpperCase()}</span>;
}

export function VulnCounts({ critical, high, medium, low, exempted }: { critical?: number; high?: number; medium?: number; low?: number; exempted?: number }) {
  const items = [{ severity: 'critical', count: critical }, { severity: 'high', count: high }, { severity: 'medium', count: medium }, { severity: 'low', count: low }, { severity: 'exempted', count: exempted }].filter(i => i.count !== undefined);
  return <div className="flex items-center gap-1 flex-wrap">{items.map(i => <SeverityBadge key={i.severity} severity={i.severity} count={i.count} />)}</div>;
}

export function LoadingState({ message = 'Loading...' }: { message?: string }) {
  return <div className="flex flex-col items-center justify-center py-20 text-text-secondary"><Loader2 className="w-8 h-8 animate-spin mb-3 text-accent" /><p className="text-sm">{message}</p></div>;
}

export function EmptyState({ icon, title, message }: { icon?: ReactNode; title: string; message: string }) {
  return <div className="flex flex-col items-center justify-center py-16 text-text-secondary">{icon || <Search className="w-12 h-12 mb-4 opacity-30" />}<h3 className="text-lg font-semibold text-text-primary mb-1">{title}</h3><p className="text-sm">{message}</p></div>;
}

export function ErrorState({ message, onRetry }: { message: string; onRetry?: () => void }) {
  return (
    <div className="flex flex-col items-center justify-center py-16 text-text-secondary">
      <AlertCircle className="w-12 h-12 mb-4 text-danger opacity-60" />
      <h3 className="text-lg font-semibold text-text-primary mb-1">Error</h3>
      <p className="text-sm mb-4">{message}</p>
      {onRetry && <button onClick={onRetry} className="px-4 py-2 bg-accent text-bg-primary rounded-lg text-sm font-medium hover:bg-accent-hover transition-colors">Retry</button>}
    </div>
  );
}

export function SortHeader({ column, label, sortColumn, sortDirection, onSort }: { column: string; label: string; sortColumn: string; sortDirection: 'asc' | 'desc'; onSort: (column: string) => void }) {
  const active = sortColumn === column;
  return (
    <th className="px-4 py-3 text-left text-xs font-medium text-text-secondary uppercase tracking-wider cursor-pointer hover:text-text-primary select-none transition-colors" onClick={() => onSort(column)}>
      <div className="flex items-center gap-1">{label}{active && (sortDirection === 'asc' ? <ChevronUp className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />)}</div>
    </th>
  );
}

export function Pagination({ currentPage, totalPages, total, pageSize, onPageChange, onPageSizeChange, pageSizeOptions, itemLabel = 'items' }: {
  currentPage: number;
  totalPages: number;
  total: number;
  pageSize: number;
  onPageChange: (page: number) => void;
  onPageSizeChange?: (pageSize: number) => void;
  pageSizeOptions?: readonly number[];
  itemLabel?: string;
}) {
  if (total <= 0) return null;
  const start = (currentPage - 1) * pageSize + 1;
  const end = Math.min(currentPage * pageSize, total);
  const showNav = totalPages > 1;
  return (
    <div className="flex items-center justify-between gap-3 px-4 py-3 border-t border-border flex-wrap">
      <div className="flex items-center gap-3 flex-wrap">
        <span className="text-sm text-text-secondary">{start}–{end} of {total} {itemLabel}</span>
        {onPageSizeChange && pageSizeOptions && pageSizeOptions.length > 0 && (
          <label className="flex items-center gap-2 text-sm text-text-secondary">
            <span className="text-text-muted">Show</span>
            <select
              value={pageSize}
              onChange={e => onPageSizeChange(Number(e.target.value))}
              className="px-2 py-1 bg-bg-secondary border border-border rounded-lg text-sm text-text-primary focus:outline-none focus:border-accent/50 transition-colors"
              aria-label={`Items per page for ${itemLabel}`}
            >
              {pageSizeOptions.map(size => (
                <option key={size} value={size}>{size}</option>
              ))}
            </select>
            <span className="text-text-muted">{itemLabel}</span>
          </label>
        )}
      </div>
      {showNav && (
        <div className="flex items-center gap-1">
          {[{ label: '«', page: 1, disabled: currentPage === 1 }, { label: '‹', page: currentPage - 1, disabled: currentPage === 1 }, { label: '›', page: currentPage + 1, disabled: currentPage === totalPages }, { label: '»', page: totalPages, disabled: currentPage === totalPages }].map((btn, i) => (
            <button key={i} disabled={btn.disabled} onClick={() => onPageChange(btn.page)} className="px-2.5 py-1 text-sm rounded border border-border text-text-secondary hover:bg-bg-tertiary disabled:opacity-30 disabled:cursor-not-allowed transition-colors">{btn.label}</button>
          ))}
          <span className="text-xs text-text-muted ml-2">Page {currentPage}/{totalPages}</span>
        </div>
      )}
    </div>
  );
}

export function ConfirmModal({ open, title, message, onConfirm, onCancel, children, confirmLabel = 'Confirm', confirmDisabled = false }: {
  open: boolean; title: string; message: string; onConfirm: () => void; onCancel: () => void;
  /** Extra content between the message and the buttons, such as an input. */
  children?: ReactNode;
  confirmLabel?: string;
  confirmDisabled?: boolean;
}) {
  if (!open) return null;
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60" onClick={onCancel}>
      <div className="bg-bg-secondary border border-border rounded-xl p-6 max-w-md w-full mx-4 shadow-2xl" onClick={e => e.stopPropagation()}>
        <h3 className="text-lg font-semibold mb-2">{title}</h3>
        <p className="text-sm text-text-secondary mb-6">{message}</p>
        {children && <div className="mb-6">{children}</div>}
        <div className="flex justify-end gap-3">
          <button onClick={onCancel} className="px-4 py-2 text-sm rounded-lg border border-border text-text-secondary hover:bg-bg-tertiary transition-colors">Cancel</button>
          <button onClick={onConfirm} disabled={confirmDisabled} className="px-4 py-2 text-sm rounded-lg bg-accent text-bg-primary font-medium hover:bg-accent-hover transition-colors disabled:opacity-50 disabled:cursor-not-allowed">{confirmLabel}</button>
        </div>
      </div>
    </div>
  );
}

/**
 * Asks for the reason of a cooldown release and runs it. The reason is
 * recorded with the release in suppline.yml.
 */
export function ReleaseHeldModal({ open, title, message, confirmLabel, onRelease, onClose }: {
  open: boolean; title: string; message: string; confirmLabel: string;
  /** Performs the release. A rejection keeps the modal open. */
  onRelease: (reason: string) => Promise<void>;
  onClose: () => void;
}) {
  const [reason, setReason] = useState('');
  const [releasing, setReleasing] = useState(false);
  if (!open) return null;
  const confirm = async () => {
    if (!reason.trim()) return;
    setReleasing(true);
    try {
      await onRelease(reason.trim());
      setReason('');
      onClose();
    } catch {
      // The caller reported the error; keep the reason for another try.
    } finally {
      setReleasing(false);
    }
  };
  return (
    <ConfirmModal
      open
      title={title}
      message={message}
      confirmLabel={releasing ? 'Releasing…' : confirmLabel}
      confirmDisabled={releasing || !reason.trim()}
      onConfirm={confirm}
      onCancel={() => { if (!releasing) onClose(); }}
    >
      <label className="block text-xs text-text-secondary mb-1" htmlFor="release-held-reason">Reason</label>
      <input
        id="release-held-reason"
        value={reason}
        onChange={e => setReason(e.target.value)}
        onKeyDown={e => { if (e.key === 'Enter') void confirm(); }}
        placeholder="e.g. CVE-2026-1234 hotfix"
        autoFocus
        className="w-full px-3 py-2 bg-bg-primary border border-border rounded-lg text-sm text-text-primary placeholder:text-text-muted focus:outline-none focus:border-accent/50"
      />
    </ConfirmModal>
  );
}

export function PageHeader({ title, subtitle, showImageUsage = true }: { title: string; subtitle: string; showImageUsage?: boolean }) {
  const { filter } = useImageUsageFilter();
  const filterLabel = filter === 'all'
    ? 'All images'
    : filter === 'in-use'
      ? 'In use'
      : filter === 'in-use-newer'
        ? 'In use + newer'
        : 'Not in use';
  return (
    <div className="mb-6">
      <h1 className="text-2xl font-bold">{title}</h1>
      <p className="text-sm text-text-secondary mt-1">{subtitle}</p>
      {showImageUsage && <div className="mt-2"><span className="inline-flex items-center px-2.5 py-1 rounded-md text-xs font-medium bg-bg-secondary border border-border text-text-secondary">Image usage filter: <span className="ml-1 text-text-primary">{filterLabel}</span></span></div>}
    </div>
  );
}

export function DigestLinkWithCopy({ digest, to, showAsCode = false, wrap = false }: { digest: string; to?: string; showAsCode?: boolean; wrap?: boolean }) {
  const { toast } = useToast();
  const display = truncateDigest(digest);
  const digestNode = showAsCode ? <code className="text-xs text-text-muted font-mono">{display}</code> : to ? <Link to={to} className="text-xs text-accent font-mono hover:underline">{display}</Link> : <span className="text-xs text-text-muted font-mono">{display}</span>;
  return <div className={`flex items-center gap-1 ${wrap ? 'flex-wrap' : ''}`}>{digestNode}<button className="text-text-muted hover:text-text-primary p-0.5" onClick={() => { copyToClipboard(digest).then(ok => toast(ok ? 'Copied!' : 'Failed to copy', ok ? 'success' : 'error')); }}><Copy className="w-3 h-3" /></button></div>;
}

export function RuntimeUsageBadge({ inUse, runtime, showWhenNotInUse = false, showClusterCount = false, whitelisted = false }: { inUse: boolean; runtime?: RuntimeInventory; showWhenNotInUse?: boolean; showClusterCount?: boolean; whitelisted?: boolean }) {
  if (whitelisted) {
    return <span className="px-1.5 py-0.5 rounded text-[10px] font-semibold bg-bg-tertiary text-white" title="Included due to housekeeping whitelist">Whitelisted</span>;
  }

  if (!inUse && !showWhenNotInUse) return null;

  const clusterNames = getRuntimeClusterNames(runtime);
  const label = inUse ? (showClusterCount ? `In use on ${getRuntimeClusterCount(runtime)} cluster(s)` : 'In use') : 'Not in use';
  const title = inUse && clusterNames.length ? `Running on: ${clusterNames.join(', ')}` : label;
  return <span className={`px-1.5 py-0.5 rounded text-[10px] font-semibold ${inUse ? 'bg-success-bg text-success' : 'bg-bg-tertiary text-text-muted'}`} title={title}>{label}</span>;
}

export function PageFiltersBar({ children }: { children: ReactNode }) {
  return <div className="flex gap-3 mb-4 flex-wrap">{children}</div>;
}

export function FilterActionButton({ children, onClick, variant = 'primary' }: { children: ReactNode; onClick: () => void; variant?: 'primary' | 'secondary' }) {
  return <button onClick={onClick} className={variant === 'primary' ? 'px-4 py-2 bg-accent text-bg-primary rounded-lg text-sm font-medium hover:bg-accent-hover transition-colors' : 'px-4 py-2 border border-border rounded-lg text-sm text-text-secondary hover:bg-bg-tertiary transition-colors'}>{children}</button>;
}

export function FilterSelect({ value, onChange, options }: { value: string; onChange: (v: string) => void; options: { value: string; label: string }[] }) {
  return (
    <select value={value} onChange={e => onChange(e.target.value)}
      className="px-3 py-2 bg-bg-secondary border border-border rounded-lg text-sm text-text-primary focus:outline-none focus:border-accent/50 transition-colors">
      {options.map(o => <option key={o.value} value={o.value}>{o.label}</option>)}
    </select>
  );
}

const POLICY_STATUS_OPTIONS = [
  { value: 'all', label: 'All Statuses' },
  { value: 'passed', label: 'Passed' },
  { value: 'failed', label: 'Failed' },
  { value: 'pending', label: 'Pending' },
];

export function PolicyStatusSelect({ value, onChange }: { value: string; onChange: (v: string) => void }) {
  return <FilterSelect value={value} onChange={onChange} options={POLICY_STATUS_OPTIONS} />;
}

/** Marks a CVE in the CISA Known Exploited Vulnerabilities catalog; renders nothing otherwise. */
export function KEVBadge({ info }: { info?: KEVInfo | null }) {
  if (!info) return null;
  return (
    <span title={kevBadgeTitle(info)} className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-xs font-medium bg-danger-bg text-danger whitespace-nowrap">
      <Flame className="w-3 h-3" />
      Known exploited
      {info.Ransomware && <span className="text-[10px] uppercase tracking-wide opacity-80">· ransomware</span>}
    </span>
  );
}

const maliciousCheckLabels: Record<string, string> = {
  ok: 'Checked',
  stale: 'Stale data',
  unavailable: 'Not checked',
};

/** Status of a malicious-package check: green when it ran on current data. */
export function MaliciousCheckBadge({ status, findings = 0 }: { status?: string | null; findings?: number }) {
  if (!status) {
    return <span className="inline-flex items-center px-2 py-0.5 rounded text-xs font-medium bg-bg-tertiary text-text-muted">Not checked</span>;
  }
  if (findings > 0) {
    return <span className="inline-flex items-center px-2 py-0.5 rounded text-xs font-medium bg-danger-bg text-danger">{findings} malicious</span>;
  }
  return (
    <span className={cn(
      'inline-flex items-center px-2 py-0.5 rounded text-xs font-medium',
      status === 'ok' ? 'bg-success-bg text-success' : 'bg-warning-bg text-warning',
    )}>
      {maliciousCheckLabels[status] ?? status}
    </span>
  );
}

const REGISTRY_ICONS: Record<Exclude<RegistryKind, 'other'>, { path: string }> = {
  dockerhub: siDocker,
  gitlab: siGitlab,
  github: siGithub,
  redhat: siRedhat,
  gcp: siGooglecloud,
  jfrog: siJfrog,
  gitea: siGitea,
  codeberg: siCodeberg,
  digitalocean: siDigitalocean,
};

// Literal class names so Tailwind picks them up.
const REGISTRY_COLORS: Record<RegistryKind, string> = {
  dockerhub: 'text-registry-dockerhub',
  gitlab: 'text-registry-gitlab',
  github: 'text-registry-github',
  redhat: 'text-registry-redhat',
  gcp: 'text-registry-gcp',
  jfrog: 'text-registry-jfrog',
  gitea: 'text-registry-gitea',
  codeberg: 'text-registry-codeberg',
  digitalocean: 'text-registry-digitalocean',
  other: 'text-registry-other',
};

/** Brand icon for a registry; a generic server icon for unknown hosts. */
export function RegistryIcon({ registry, className }: { registry: RegistryInfo; className?: string }) {
  const classes = cn('w-3.5 h-3.5 shrink-0', REGISTRY_COLORS[registry.kind], className);
  if (registry.kind === 'other') return <Server className={classes} aria-label={registry.label} role="img" />;
  return (
    <svg viewBox="0 0 24 24" fill="currentColor" className={classes} role="img" aria-label={registry.label}>
      <path d={REGISTRY_ICONS[registry.kind].path} />
    </svg>
  );
}

/**
 * Repository or image reference shown without its registry host, with a
 * registry icon in front. The full reference is in the tooltip.
 * truncate="start" keeps the end of the path visible ("…/dev/frontline").
 */
export function RepoName({ repo, suffix, truncate, className, iconClassName }: { repo: string; suffix?: ReactNode; truncate?: 'start' | 'end'; className?: string; iconClassName?: string }) {
  const parsed = parseImageRef(repo);
  const title = `${parsed.registry.label} · ${parsed.full}`;
  return (
    <span className={cn('inline-flex items-center gap-1.5 align-middle', truncate ? 'min-w-0 max-w-full' : 'break-words', className)} title={title}>
      <RegistryIcon registry={parsed.registry} className={iconClassName} />
      {truncate === 'start' ? (
        // rtl puts the ellipsis on the left; the LRMs keep the path itself left-to-right.
        <span className="truncate min-w-0" style={{ direction: 'rtl', textAlign: 'left' }}>{'‎'}{parsed.path}{suffix}{'‎'}</span>
      ) : (
        <span className={cn(truncate === 'end' && 'truncate min-w-0', !truncate && 'min-w-0')}>{truncate ? parsed.path : breakAfterSlashes(parsed.path)}{suffix}</span>
      )}
    </span>
  );
}

// Lets paths wrap at "/" instead of mid-word.
function breakAfterSlashes(path: string) {
  return path.split('/').map((part, i, parts) => (
    <Fragment key={i}>{part}{i < parts.length - 1 && <>/<wbr /></>}</Fragment>
  ));
}

/** Full image reference with a copy button, for detail page headers. */
export function FullRefWithCopy({ value }: { value: string }) {
  const { toast } = useToast();
  return (
    <div className="flex items-center gap-1 text-xs text-text-muted font-mono break-all">
      <span>{value}</span>
      <button className="text-text-muted hover:text-text-primary p-0.5 shrink-0" title="Copy full reference" onClick={() => { copyToClipboard(value).then(ok => toast(ok ? 'Copied!' : 'Failed to copy', ok ? 'success' : 'error')); }}><Copy className="w-3 h-3" /></button>
    </div>
  );
}
