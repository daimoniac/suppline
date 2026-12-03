import { useEffect, useState } from 'react';
import { Link, useParams } from 'react-router';
import { useAuth } from '../lib/auth';
import { useToast } from '../lib/toast';
import { formatRelativeTime, formatDate, truncateDigest, copyToClipboard, cooldownDaysLeft, formatHeld, getRuntimeClusterCount, getRuntimeNamespaceEntries, isPast } from '../lib/utils';
import { scheduleEffectLoad } from '../lib/scheduleEffectLoad';
import { LoadingState, ErrorState, StatusBadge, SeverityBadge, MaliciousCheckBadge, RepoName, KEVBadge, ReleaseHeldModal } from '../components/ui';
import type { AppliedVEXStatement, HeldTag, MaliciousCheck, ScanDetail, Vulnerability } from '../lib/api';
import { ArrowLeft, LockOpen, RefreshCw, Copy, CheckCircle, XCircle, ChevronDown, ChevronRight, ExternalLink, Skull } from 'lucide-react';

export default function ScanDetailPage() {
  const { digest, name } = useParams<{ digest: string; name?: string }>();
  const { apiClient } = useAuth();
  const { toast } = useToast();
  const [scan, setScan] = useState<ScanDetail | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [expandedSeverities, setExpandedSeverities] = useState<Set<string>>(new Set());
  const [expandedVEXStatements, setExpandedVEXStatements] = useState<Set<number>>(new Set());
  const [rescanning, setRescanning] = useState(false);
  const [releasing, setReleasing] = useState(false);
  const [held, setHeld] = useState<HeldTag | null>(null);

  const isArtifactView = !!name;

  const load = async () => {
    setLoading(true);
    setError('');
    try {
      const result = await apiClient.getScanByDigest(digest || '');
      setScan(result);
      // The server decides what is held for the tag: this digest, or an update
      // held behind the tag. A failure only hides the release button.
      const repository = name || result.Repository;
      let nextHeld: HeldTag | null = null;
      if (repository && result.Tag) {
        try {
          const repo = await apiClient.getRepository(repository, { search: result.Tag, limit: 50 });
          nextHeld = repo?.Tags?.find(t => t.Name === result.Tag)?.Held ?? null;
        } catch {
          nextHeld = null;
        }
      }
      setHeld(nextHeld);
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : 'Failed to load scan');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => { scheduleEffectLoad(load); }, [digest]); // eslint-disable-line react-hooks/exhaustive-deps -- reload when digest changes

  const handleRescan = async () => {
    if (!digest) return;
    setRescanning(true);
    try {
      const resp = await apiClient.triggerScan({ digest });
      toast(resp.message || 'Rescan triggered', 'success');
    } catch (e: unknown) {
      toast(e instanceof Error ? e.message : 'Failed', 'error');
    } finally {
      setRescanning(false);
    }
  };

  const releaseHeld = async (reason: string) => {
    if (!scan) return;
    try {
      const result = await apiClient.releaseCooldown(name || scan.Repository, held?.Digest || scan.Digest, reason);
      toast(result.commit ? `Released; committed ${result.commit.slice(0, 7)}. The tag moves after a passing scan.` : 'Released. The tag moves after a passing scan.', 'success');
      await load();
    } catch (e: unknown) {
      toast(e instanceof Error ? e.message : 'Failed to release digest', 'error');
      throw e;
    }
  };

  const toggleSeverity = (sev: string) => {
    setExpandedSeverities(prev => {
      const n = new Set(prev);
      if (n.has(sev)) n.delete(sev);
      else n.add(sev);
      return n;
    });
  };

  const toggleVEXStatement = (idx: number) => {
    setExpandedVEXStatements(prev => {
      const n = new Set(prev);
      if (n.has(idx)) n.delete(idx);
      else n.add(idx);
      return n;
    });
  };

  if (loading) return <LoadingState message="Loading scan details…" />;
  if (error) return <ErrorState message={error} onRetry={load} />;
  if (!scan) return null;

  const vexStatements = scan.AppliedVEXStatements || [];
  const exemptedIds = new Set(vexStatements.map(t => t.CVEID));
  const activeVulns = (scan.Vulnerabilities || []).filter(v => !exemptedIds.has(v.CVEID));
  const grouped = groupBySeverity(activeVulns);
  const runtimeEntries = getRuntimeNamespaceEntries(scan.Runtime);

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-wrap items-center gap-4">
        <Link to={isArtifactView ? `/repositories/${encodeURIComponent(name || '')}` : '/scans'} className="p-2 rounded-lg border border-border hover:bg-bg-tertiary transition-colors">
          <ArrowLeft className="w-4 h-4" />
        </Link>
        <div className="flex-1 min-w-0 basis-64">
          <h1 className="text-2xl font-bold">Scan Detail</h1>
          <p className="text-sm text-text-secondary"><RepoName repo={scan.Repository} suffix={scan.Tag ? `:${scan.Tag}` : undefined} /></p>
        </div>
        {held && (
          <button onClick={() => setReleasing(true)} title="Skip the rest of the cooldown. The tag moves after a passing scan." className="px-4 py-2 text-sm rounded-lg border border-info/30 text-info hover:bg-info-bg flex items-center gap-2 transition-colors">
            <LockOpen className="w-4 h-4" /> Release Held
          </button>
        )}
        <button onClick={handleRescan} disabled={rescanning} className="px-4 py-2 text-sm rounded-lg border border-warning/30 text-warning hover:bg-warning-bg flex items-center gap-2 disabled:opacity-50 transition-colors">
          <RefreshCw className={`w-4 h-4 ${rescanning ? 'animate-spin' : ''}`} /> {rescanning ? 'Rescanning…' : 'Trigger Rescan'}
        </button>
      </div>

      <ReleaseHeldModal
        open={releasing}
        title="Release held"
        message={`Skip the rest of the cooldown of ${(held?.Digest || scan.Digest).slice(0, 19)}… in ${name || scan.Repository}${scan.Tag ? ` (${scan.Tag})` : ''}. This is recorded in suppline.yml. The tag still moves only after a passing scan and attestation.`}
        confirmLabel="Release now"
        onRelease={releaseHeld}
        onClose={() => setReleasing(false)}
      />

      {/* Image Info */}
      <div className="bg-bg-primary border border-border rounded-xl p-5">
        <h2 className="text-sm font-semibold mb-4">Image Information</h2>
        <div className="grid grid-cols-2 md:grid-cols-3 gap-4">
          <InfoItem label="Repository" value={
            <Link className="text-accent hover:underline" to={`/repositories/${encodeURIComponent(scan.Repository)}`}><RepoName repo={scan.Repository} /></Link>
          } />
          <InfoItem label={scan.Tags && scan.Tags.length > 1 ? 'Tags' : 'Tag'} value={
            scan.Tags && scan.Tags.length > 0
              ? <div className="flex flex-wrap gap-1">{scan.Tags.map((t, i) => <code key={i} className="px-1.5 py-0.5 rounded bg-bg-tertiary text-xs">{t.Tag}</code>)}</div>
              : <span>{scan.Tag || 'N/A'}</span>
          } />
          <InfoItem label="Digest" value={
            <div className="flex items-center gap-1">
              <code className="text-xs text-text-muted font-mono">{truncateDigest(scan.Digest)}</code>
              <button className="text-text-muted hover:text-text-primary" onClick={() => copyToClipboard(scan.Digest).then(ok => toast(ok ? 'Copied!' : 'Failed', ok ? 'success' : 'error'))}>
                <Copy className="w-3 h-3" />
              </button>
            </div>
          } />
          <InfoItem label="Runtime" value={
            <div className="space-y-1">
              <span className={`inline-flex px-1.5 py-0.5 rounded text-[10px] font-semibold ${scan.RuntimeUsed ? 'bg-success-bg text-success' : 'bg-bg-tertiary text-text-muted'}`}>
                {scan.RuntimeUsed ? `In use on ${getRuntimeClusterCount(scan.Runtime)} cluster(s)` : 'Not in use'}
              </span>
              {scan.RuntimeUsed && runtimeEntries.length > 0 && (
                <div className="space-y-2 text-xs text-text-secondary">
                  {runtimeEntries.map(({ cluster, namespace, images }) => (
                    <div key={`${cluster}-${namespace}`}>
                      <div className="font-medium text-text-primary">{cluster}/{namespace}</div>
                      <div className="mt-1 space-y-1">
                        {images.map((image, idx) => (
                          <div key={`${cluster}-${namespace}-${image.ImageRef}-${image.Tag}-${image.Digest}-${idx}`} className="font-mono text-[11px] text-text-secondary break-all">
                            <RepoName repo={image.ImageRef} suffix={image.Tag ? `:${image.Tag}` : undefined} />{image.Digest ? ` @ ${truncateDigest(image.Digest)}` : ''}
                          </div>
                        ))}
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          } />
          <InfoItem label="Scanned" value={<span title={formatDate(scan.CreatedAt)}>{formatRelativeTime(scan.CreatedAt)}</span>} />
          <InfoItem label="Policy" value={
            <div className="flex flex-col gap-1">
              <StatusBadge
                passed={scan.PolicyPassed}
                status={scan.PolicyStatus}
                label={scan.PolicyStatus === 'pending' ? 'Held' : undefined}
              />
              {scan.PolicyStatus === 'pending' && (
                <div className="text-xs text-warning font-medium">
                  {formatHeld(cooldownDaysLeft(scan.ReleaseAgeSeconds, scan.MinimumReleaseAgeSeconds, scan.CreatedAt))}
                </div>
              )}
            </div>
          } />
          <InfoItem label="Attestation" value={
            <div className="flex flex-wrap items-center gap-2">
              <AttestBadge label="SCAI" attested={scan.SCAIAttested}
                title="Policy verdict signed for admission control (Kyverno/OPA)" />
              {(scan.VEXAttested || vexStatements.length > 0) && (
                <AttestBadge label="VEX" attested={scan.VEXAttested}
                  title="Applied VEX exemptions" />
              )}
              <AttestBadge label="SBOM" attested={scan.SBOMAttested}
                title="Not published when createSBOMAttestation is false" />
              <AttestBadge label="Vuln" attested={scan.VulnAttested}
                title="Not published when createVulnerabilityAttestation is false" />
            </div>
          } />
          <InfoItem label="Malicious packages" value={
            <MaliciousCheckBadge status={scan.Malicious?.Status} findings={(scan.Malicious?.Findings ?? []).filter(f => !f.Exempted).length} />
          } />
        </div>
      </div>

      {scan.Malicious && (scan.Malicious.Findings?.length ?? 0) > 0 && <MaliciousSection check={scan.Malicious} vexStatements={vexStatements} />}

      {/* Vulnerability Summary */}
      <div className="bg-bg-primary border border-border rounded-xl p-5">
        <h2 className="text-sm font-semibold mb-4">Vulnerability Summary</h2>
        <div className="grid grid-cols-4 gap-4">
          {[
            { sev: 'critical', count: scan.CriticalVulnCount },
            { sev: 'high', count: scan.HighVulnCount },
            { sev: 'medium', count: scan.MediumVulnCount },
            { sev: 'low', count: scan.LowVulnCount },
          ].map(i => (
            <div key={i.sev} className="text-center p-3 rounded-lg bg-bg-secondary">
              <SeverityBadge severity={i.sev} />
              <div className="text-xl font-bold mt-2">{i.count || 0}</div>
            </div>
          ))}
        </div>
      </div>

      {/* Vulnerability Details */}
      {activeVulns.length > 0 && (
        <div className="bg-bg-primary border border-border rounded-xl p-5">
          <h2 className="text-sm font-semibold mb-4">Vulnerability Details</h2>
          <div className="space-y-2">
            {Object.entries(grouped).filter(([, vulns]) => vulns.length > 0).map(([sev, vulns]) => (
              <div key={sev} className="border border-border rounded-lg overflow-hidden">
                <button onClick={() => toggleSeverity(sev)} className="w-full flex items-center justify-between px-4 py-3 hover:bg-bg-secondary transition-colors">
                  <div className="flex items-center gap-2">
                    {expandedSeverities.has(sev) ? <ChevronDown className="w-4 h-4" /> : <ChevronRight className="w-4 h-4" />}
                    <SeverityBadge severity={sev} />
                    <span className="text-sm text-text-secondary">{vulns.length} vulnerabilit{vulns.length !== 1 ? 'ies' : 'y'}</span>
                  </div>
                </button>
                {expandedSeverities.has(sev) && (
                  <div className="border-t border-border divide-y divide-border/50">
                    {vulns.map((v, i) => <VulnItem key={i} vuln={v} />)}
                  </div>
                )}
              </div>
            ))}
          </div>
        </div>
      )}

      {/* VEX Statements */}
      <div className="bg-bg-primary border border-border rounded-xl p-5">
        <h2 className="text-sm font-semibold mb-4">Applied VEX Statements ({vexStatements.length})</h2>
        {vexStatements.length === 0 ? (
          <p className="text-sm text-text-secondary">No VEX statements applied</p>
        ) : (
          <div className="space-y-2">
            {vexStatements.map((stmt, idx) => {
              const mitigated = (scan.Vulnerabilities || []).filter(v => v.CVEID === stmt.CVEID);
              const isExpired = stmt.ExpiresAt && isPast(stmt.ExpiresAt);
              return (
                <div key={idx} className="border border-border rounded-lg overflow-hidden">
                  <button onClick={() => toggleVEXStatement(idx)} className="w-full flex items-center justify-between px-4 py-3 hover:bg-bg-secondary transition-colors">
                    <div className="flex items-center gap-3 min-w-0">
                      {expandedVEXStatements.has(idx) ? <ChevronDown className="w-4 h-4 flex-shrink-0" /> : <ChevronRight className="w-4 h-4 flex-shrink-0" />}
                      <span className="text-sm font-mono font-medium">{stmt.CVEID}</span>
                      <span className={`px-1.5 py-0.5 rounded text-[10px] font-semibold ${isExpired ? 'bg-danger-bg text-danger' : 'bg-success-bg text-success'}`}>
                        {isExpired ? 'EXPIRED' : 'ACTIVE'}
                      </span>
                      {stmt.State && <span className="px-1.5 py-0.5 rounded text-[10px] font-medium bg-info-bg text-info">{stmt.State}</span>}
                    </div>
                    <span className="text-xs text-text-muted truncate max-w-sm">{stmt.Detail}</span>
                  </button>
                  {expandedVEXStatements.has(idx) && (
                    <div className="border-t border-border p-4 bg-bg-secondary">
                      <div className="text-xs text-text-secondary space-y-1 mb-3">
                        {stmt.State && <div><span className="text-text-muted">State:</span> {stmt.State}</div>}
                        {stmt.Justification && <div><span className="text-text-muted">Justification:</span> {stmt.Justification}</div>}
                        {stmt.Detail && <div><span className="text-text-muted">Detail:</span> {stmt.Detail}</div>}
                        <div><span className="text-text-muted">Applied:</span> {formatDate(stmt.AppliedAt)}</div>
                        <div><span className="text-text-muted">Expires:</span> {stmt.ExpiresAt ? formatDate(stmt.ExpiresAt) : 'Never'}</div>
                      </div>
                      {mitigated.length > 0 && (
                        <div>
                          <div className="text-xs font-medium text-text-secondary mb-2">Exempted Vulnerabilities ({mitigated.length})</div>
                          <div className="space-y-1">{mitigated.map((v, vi) => <VulnItem key={vi} vuln={v} compact />)}</div>
                        </div>
                      )}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
}

function MaliciousSection({ check, vexStatements }: { check: MaliciousCheck; vexStatements: AppliedVEXStatement[] }) {
  const findings = check.Findings ?? [];
  const active = findings.filter(finding => !finding.Exempted).length;
  return (
    <div className={`bg-bg-primary border rounded-xl p-5 ${active > 0 ? 'border-danger/40' : 'border-border'}`}>
      <h2 className={`text-sm font-semibold mb-1 flex items-center gap-2 ${active > 0 ? 'text-danger' : 'text-text-secondary'}`}>
        <Skull className="w-4 h-4" /> Malicious packages ({active}{active !== findings.length ? ` + ${findings.length - active} false positive` : ''})
      </h2>
      <p className="text-xs text-text-muted mb-4">
        Known-malicious packages from ossf/malicious-packages. Remove the package and rebuild the image. Only a hand-written vex statement in state false_positive exempts one, for an image that contains a different package with the same name.
        {check.SnapshotAt > 0 && <> Matched against the feed as of {formatDate(check.SnapshotAt)}.</>}
      </p>
      <div className="divide-y divide-border/50 border border-border rounded-lg">
        {findings.map((finding, i) => {
          const statement = finding.Exempted ? vexStatements.find(s => s.CVEID === finding.ID) : undefined;
          return (
          <div key={`${finding.ID}-${finding.PURL}-${i}`} className={`px-4 py-3 ${finding.Exempted ? 'opacity-60' : ''}`}>
            <div className="flex flex-wrap items-center gap-2">
              <a href={finding.URL || `https://osv.dev/vulnerability/${encodeURIComponent(finding.ID)}`} target="_blank" rel="noopener noreferrer" className="text-sm font-medium text-accent hover:underline inline-flex items-center gap-1">
                {finding.ID} <ExternalLink className="w-3 h-3" />
              </a>
              <span className="text-sm font-mono">{finding.PackageName}@{finding.Version}</span>
              <span className="px-1.5 py-0.5 rounded text-[10px] font-medium bg-bg-tertiary text-text-secondary">{finding.Ecosystem}</span>
              {finding.Exempted && <span className="px-1.5 py-0.5 rounded text-[10px] font-semibold bg-bg-tertiary text-text-secondary">False positive</span>}
            </div>
            {finding.Summary && <p className="text-xs text-text-muted mt-1">{finding.Summary}</p>}
            {statement?.Detail && <p className="text-xs text-text-secondary mt-1"><span className="text-text-muted">VEX:</span> {statement.Detail}</p>}
            {finding.PURL && <p className="text-[11px] text-text-muted font-mono mt-1 break-all">{finding.PURL}</p>}
          </div>
          );
        })}
      </div>
    </div>
  );
}

function InfoItem({ label, value }: { label: string; value: React.ReactNode }) {
  return (
    <div>
      <div className="text-xs text-text-muted mb-1">{label}</div>
      <div className="text-sm">{value}</div>
    </div>
  );
}

function AttestBadge({ label, attested, title }: { label: string; attested: boolean; title?: string }) {
  return (
    <span title={title} className={`inline-flex items-center gap-1 px-2 py-0.5 rounded text-xs font-medium ${attested ? 'bg-success-bg text-success' : 'bg-danger-bg text-danger'}`}>
      {attested ? <CheckCircle className="w-3 h-3" /> : <XCircle className="w-3 h-3" />}
      {label}
    </span>
  );
}

function VulnItem({ vuln, compact }: { vuln: Vulnerability; compact?: boolean }) {
  return (
    <div className={compact ? 'p-2 rounded bg-bg-tertiary' : 'px-4 py-3'}>
      <div className="flex items-start gap-2 mb-1">
        {compact && <SeverityBadge severity={vuln.Severity} />}
        <span className="text-sm font-medium">
          {vuln.PrimaryURL ? (
            <a href={vuln.PrimaryURL} target="_blank" rel="noopener noreferrer" className="text-accent hover:underline flex items-center gap-1">
              {vuln.CVEID} <ExternalLink className="w-3 h-3" />
            </a>
          ) : vuln.CVEID}
        </span>
        <KEVBadge info={vuln.KEV} />
        {vuln.Title && <span className="text-xs text-text-secondary truncate">{vuln.Title}</span>}
      </div>
      <div className="flex gap-4 text-xs text-text-muted">
        <span><span className="text-text-secondary">Pkg:</span> {vuln.PackageName}</span>
        <span><span className="text-text-secondary">Ver:</span> {vuln.InstalledVersion}</span>
        {vuln.FixedVersion && <span className="text-accent"><span className="text-text-secondary">Fix:</span> {vuln.FixedVersion}</span>}
      </div>
      {!compact && vuln.Description && <p className="text-xs text-text-muted mt-1 line-clamp-2">{vuln.Description}</p>}
    </div>
  );
}

function groupBySeverity(vulns: Vulnerability[]): Record<string, Vulnerability[]> {
  const r: Record<string, Vulnerability[]> = { CRITICAL: [], HIGH: [], MEDIUM: [], LOW: [] };
  vulns.forEach(v => { const s = (v.Severity || 'LOW').toUpperCase(); (r[s] || (r[s] = [])).push(v); });
  return r;
}
