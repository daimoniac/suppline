# Image Lifecycle State Machine

How a single image digest moves through suppline, from upstream registry to a policy verdict the cluster can enforce.

An in-place repository (`in-place:` in `suppline.yml`) skips the mirror: the watcher reads the repository CI pushed to, choosing tags with the entry's tag filters plus the tags a cluster runs, and a CI scan request (`POST /api/v1/scan-requests`) queues a digest directly, ahead of discovery. From **Queued** on the lifecycle is the same, except that there is no cooldown and no tag runway: attestations are written next to the digest where it lives, and nothing is ever `pending`.

## Full lifecycle

```mermaid
stateDiagram-v2
    direction TB

    [*] --> Mirrored : in-process mirror copies from upstream

    Mirrored --> Watched : watcher poll resolves tag → digest

    Watched --> Skipped : digest unchanged and within rescanInterval<br/>or manual rescan already queued
    Skipped --> Watched : next poll

    Watched --> Queued : never scanned · digest changed<br/>interval elapsed · API rescan · startup replay

    Queued --> Scanning : worker dequeue (deduped by repository and digest)

    Scanning --> Retrying : transient error
    Retrying --> Scanning : exponential backoff
    Retrying --> Abandoned : attempts exhausted
    Scanning --> ScanFailed : permanent error
    Scanning --> Vanished : MANIFEST_UNKNOWN

    Scanning --> Evaluating : SBOM + vulnerabilities

    Evaluating --> Attesting : passed or failed
    Evaluating --> Persisted : pending, attestation skipped
    Attesting --> Persisted : signatures pushed

    Persisted --> Passed : policy_status = passed
    Persisted --> Failed : policy_status = failed
    Persisted --> Pending : policy_status = pending

    Passed --> Watched : rescan interval or new digest
    Failed --> Watched : rescan, VEX update, policy re-eval
    Failed --> Triage : no active exemption for a failing CVE
    Triage --> Evaluating : vex-auto updated, repository requeued
    Pending --> Watched : cooldown over
    ScanFailed --> Watched : manual rescan or startup replay
    Abandoned --> Watched : next poll
    Vanished --> [*] : state purged

    Mirrored : local registry holds the digest
    Watched : shouldScanImage gate
    Skipped : no task enqueued, alias tag may be bound
    Queued : ScanTask with repo, digest and tag. A duplicate request joins the pending task
    Scanning : Trivy produces SBOM and CVEs
    Evaluating : VEX resolved at scan time, then CEL expression
    Attesting : cosign SBOM, vuln, VEX, SCAI
    Persisted : Scan record written
    Passed : deployable under verified-only admission
    Failed : blocked, evidence still published
    Triage : gitops context plus LLM, writes vex-auto or records a rejection
    Pending : held in its cooldown, no attestation
    ScanFailed : error record, visible as failed in UI
    Abandoned : no record written, retried on next poll
    Vanished : digest gone from registry
```

## Watcher scan gate

`shouldScanImage` decides whether a polled tag becomes a queued task. It fails open: if the state lookup itself errors, the image is enqueued rather than silently skipped.

```mermaid
flowchart TD
    A[Tag digest from local registry] --> B{Scan record for this repository and digest?}
    B -- no --> E[Enqueue: IsFirstScan]
    B -- yes --> C{Digest matches record?}
    C -- no --> F[Enqueue: fresh scan]
    C -- yes --> D{rescanInterval elapsed?}
    D -- yes --> G[Enqueue: IsRescan]
    D -- no --> H{Manual rescan pending?}
    H -- yes --> I[Skip, task already queued]
    H -- no --> J[Skip, up to date]
    B -. lookup error .-> K[Enqueue anyway, fail-open]
```

The tag runway (`internal/runway`) owns every tag the in-process mirror writes. The mirror copies a changed digest by digest and offers it. When a tag already exists, it stays on the previous digest until the new one has a passing SCAI attestation (`passed` or `passed-with-exceptions`); the worker reports each persisted scan back to the runway, which then moves the tag and the Current tag binding together. A failed or pending scan leaves the tag where it is and is retried on the rescan interval, or sooner when the attestation itself failed to publish. Without a cooldown, a tag that does not exist yet is published immediately, and the runway queues its first scan at once instead of waiting for the next watcher pass.

With a cooldown (`cooldown`), every new digest is a Held digest, new tags included. The runway writes a hold tag `sha256-<hex>.hold` before anything else happens to the digest. It points at a small OCI index that references the held digest, so registry GC keeps the digest, and records when suppline first saw it, the upstream repository, and the tags it is a candidate for. The scan runs at once, so a malicious-feed match or a policy failure shows during the hold; a passing scan stays `pending` without an attestation until the cooldown is over, and the rescan due then attests it and moves the tag. When upstream moves a tag faster than the cooldown, each offer reviews all candidates of that tag and publishes the newest attested one; older candidates are dropped. A candidate is also dropped when upstream points the tag back at the digest the target already names, or deletes the tag. A failing candidate keeps its hold tag so it can be triaged. On startup, and after the database is thrown away, the runway rebuilds its candidates and first-seen times from the hold tags; mirror cleanup keeps the hold tags of held digests and deletes any other.

A scan takes its tag's Current tag binding only when the registry tag resolves to the scanned digest. A held digest, and a superseded digest still running in a cluster, are recorded behind the current binding and keep their scan for renewal. When the runway publishes a tag on another digest, a candidate it still holds keeps its scan too; it is released once the runway drops it.

A tag move records the new digest as that tag's current binding. The previous digest stays on this same rescan schedule while cluster inventory still reports it, so its SCAI `validUntil` is renewed for clusters pinned to `tag@digest`. Inventory includes workload specs, so a pin is enough even when the pod is not running. A tag-only reference follows the tag's new digest. Once inventory stops reporting the old digest, its retained binding is removed and renewal stops.

Inventory can also report a digest suppline never saw as a tag head, under a tag the target repository does not have: a Helm chart that pins `tag@digest` from upstream, where the mirror copied the digest but never named it with that tag. While the digest's manifest is in the repository, discovery scans it under the cluster's tag, the pipeline keeps that tag instead of cleaning the digest up, and discovery keeps the binding while a cluster runs it. Once the manifest is gone the digest is skipped, so a release that retention deleted is not scanned and dropped every cycle.

## Pipeline phases

The worker runs four phases per task. Each phase can end the task early.

| Phase | Does | Early exits |
|-------|------|-------------|
| Scan | Trivy SBOM + vulnerability scan, then the malicious-package check on the SBOM | `MANIFEST_UNKNOWN` triggers digest cleanup; permanent errors record a failed scan. The malicious-package check never ends the task: without data it records `unavailable` |
| Evaluate | Apply active `not_affected` VEX, then the CEL expression, then the malicious-package gate (`malicious-packages.block`) | `pending` verdict sets `ShouldAttest=false` and skips attestation |
| Attest | cosign SBOM, vulnerability, VEX, and SCAI attestations | VEX attestation only when CVEs were exempted |
| Persist | Write scan record, vulnerabilities, tag bindings | Transient errors retry; permanent errors are logged without undoing attestations |

After persist, a `failed` decision enqueues Triage. Triage does not run on the scan worker. Malicious-package findings are never triaged.

### Malicious-package re-match

The malicious-packages feed syncs on its own schedule (`malicious-packages.sync_interval`). After each sync that changed something, a separate rematcher compares the stored package inventory of every current digest with the feed, without rescanning:

| Trigger | Matched | Then |
|---------|---------|------|
| New or changed advisories | Digests holding a package those advisories name | Digest whose latest scan lacks the advisory: urgent rescan (per repository) |
| First load, re-clone, or recovery from stale | Every digest with an inventory | Same; and a latest scan recorded `unavailable`/`stale` with no new match gets its stored check set to `ok` (its SCAI is not re-signed) |

Withdrawn advisories never trigger a rescan; the next interval rescan drops them.

## Triage

Triage is the escalation layer for a CEL failure. It answers whether that CVE affects this deployment, using gitops checkouts as the source of context.

```mermaid
flowchart TD
    fail[CEL status failed] --> queue[Queue one job per repository and CVE]
    queue --> skip{Already decided for these git SHAs and this package set?}
    skip -->|yes| done[Leave the gate failed]
    skip -->|commit changed inside retriage_interval| done
    skip -->|no| pull[Pull every context repo once per batch]
    pull --> session[One session per repository: image context, then one verdict per CVE]
    session --> guard[Guardrails per CVE]
    guard -->|dry-run or rejected| record[triage_runs row]
    guard -->|not_affected or flipped to affected| write[One vex-auto commit for the session]
    write --> swap[Hot-swap vex-auto and rescan the repository once]
    swap --> fail
```

### What gets queued

A failed scan queues one job for each policy-failure finding that does not already have an unexpired `not_affected` statement. The job is the repository and the CVE. The digest is chosen when the job runs, not when the scan is recorded, because `vex` and `vex-auto` apply to every tag of that repository. By default a repository is queued only when one of its digests is running in a cluster (`only_in_use`, the same runtime window as the `source="runtime"` alerts). Set `only_in_use: false` to triage every failure. At run time, with `only_in_use` on, a CVE that is absent from every in-use digest is skipped. A renewal or retry whose CVE is gone from the current scans is skipped and the statement is left to expire. Hand-written `vex` and generated `vex-auto` both count. Jobs sit on a separate queue so scans are not blocked. Each batch pulls the configured gitops repositories once, then groups jobs by repository. A group larger than `llm.max_group` (default 8) is split. **Triage now** in the UI queues the policy failures in the current view and runs them again even when a cached decision exists. The same views also copy a coding-agent prompt for those failures. The Triage view and the Tasks triage card copy a prompt for the current runs that stayed uncertain or were rejected, one finding at a time or all of them together. Semver range updates, unused sync entries, and unused VEX statements are written from the Tasks view with the same config commit path.

### Dedupe

A job is skipped when the latest cached run (`dry_run`, `committed`, `written`, `rejected_by_guardrail`) used the same checkout SHAs and the same CVE facts: the id, the sorted set of package name, installed version, and fixed version across current scans of the repository, and the highest severity. The advisory description and the digest are not part of the key, so two digests of one image do not retrigger each other. A changed checkout is retried at most once per `retriage_interval` (default 24h). `error` and `push_failed` are not cached, so those pairs are tried again. Renewal of a statement inside `renew_before` of `expires_at` bypasses the same-SHA cache once the interval has elapsed.

### Decision

The model may only create `not_affected` when all of the following hold:

- the justification is in `allowed_justifications` (default: `requires_configuration`, `requires_environment`, `protected_at_perimeter`, `protected_at_runtime`, `protected_by_mitigations`, `code_not_reachable`)
- confidence is at least `min_confidence` (default 0.8)
- every positive evidence quote matches a line suppline actually read. `requires_configuration` and `requires_environment` may cite a gitops line or a public checkout line. Other deployment justifications need a gitops line. `code_not_reachable`, and `code_not_present` when it is allowed, need a public line, an empty grep of a directory that was fully fetched from the image commit (cited by the `grep_id` that grep returned; the stored path is the directory walked), an empty grep of the scanned image when that grep says citable: absence, an empty `image_files` path search of the image, the `package_files` rows that show what the package the scanner matched installs (read from the image's apk, dpkg, or rpm database; rpm is read from `rpmdb.sqlite`, `Packages.db`, or BerkeleyDB `Packages` under `var/lib/rpm` or `usr/lib/sysimage/rpm`, and its rows are the package's name, version, arch, and paths decoded from the header, numbered within the result), or an `image_linked_by` result: which executables and libraries load a shared library through their ELF dynamic sections, directly or through other libraries. An empty `image_linked_by` result is absence only when no file of the image was left out of the unpack. It also lists files that name the library without linking it and, given a symbol, files that carry a static copy, such as a bundled Node or Chromium. A CVE reported only in kernel header packages on every current digest skips the session: suppline writes `not_affected` with `code_not_present` after the KEV check, with `rule:kernel-headers` in the detail. A `grep_id` whose search returned rows is those lines. An empty grep does not satisfy `requires_configuration` or `requires_environment`. A search of a parent that was not fully fetched is not absence. An empty grep of the gitops tree is not evidence. An image grep reports absence only when the name would still have been present in a script, a source file, or a Go binary. A skipped stripped native library that belongs to the package is not absence, and an image grep is never absence for a kernel package. The image unpack leaves out a file over 64 MiB, or one that would take the image past 512 MiB, and lists it; a native file left out this way makes a content grep not absence, and `image_files` still finds it by path. A second checkout of the same commit adds a directory. The image commit comes from OCI source and revision labels, otherwise from the upstream tag's SLSA provenance, otherwise from a unique GitHub commit search of a `-sha-` tag, otherwise from a version tag (`3.5.0` or `v3.5.0`) looked up in the GitHub repository the source label names. An upstream tag that is a single-platform image has no attestation index, and `image_source` says so. The built-in decision policy accepts a low residual risk with `requires_configuration` or `requires_environment`, and rates a finding that is not exposed to the public down one severity step. `triage.prompt` replaces that policy text
- the CVE is not in the CISA KEV feed (`block_kev`, default true). The catalog comes from the shared `kev` feed (see [CONFIGURATION.md](CONFIGURATION.md#known-exploited-vulnerabilities-kev)), which falls back to CISA's GitHub copy when `cisa.gov` rejects the fetch. Before the first sync, or once the catalog is older than `kev.stale_after`, no new exemption is written and the run is retried
- `mode` is `enforce`. `dry-run` (the default) only records the decision

`vex` is never edited by the agent. One session inspects a single representative digest (an in-use digest first, newest image, then widest placement) and decides each CVE in its own turn after a shared context phase. When more than one digest of the repository is in use, a `not_affected` verdict must set `covers_listed_digests`. A grep recorded for another CVE cannot be cited. The statements from one session are upserted into `vex-auto` in one commit, the in-memory set is hot-swapped once, and the repository is rescanned once. A CVE turn that fails does not drop statements already decided. A person can edit a run in the Triage view and save it into `vex`, which then wins on that id. Older runs for the same repository and CVE stay in `triage_runs` and are marked superseded in `GET /api/v1/triage`. The Triage view never shows them: `GET /api/v1/triage/statements` and `GET /api/v1/triage/repositories` read only the newest run of each pair (`GET /api/v1/triage?latest=true` does the same). `GET /api/v1/triage/status` reports `Sessions` (one per repository in flight, with the CVE currently being decided) and `Queued`. A finished run can be queued again from the Triage view, and each policy failure can be queued from Policy Exceptions. On a matching id, `vex` wins and the auto statement has no effect. `detail` records that the statement was auto-generated, plus the model, session id, timestamp, checkout SHAs, the written `state`, the `model_verdict` and its `confidence`, the cited evidence, a `guard` line when the guardrails rather than the model decided the state (a KEV listing), and the model's reasoning. `expires_at` is set to now plus `expiry` (default 30 days).

### Apply

With `config_repo`, suppline fetches the remote, reapplies the edit on the new HEAD, commits as the configured bot author (`chore(vex): auto-triage ... [skip ci]`), and pushes to the branch (remote HEAD when `branch` is empty). GitLab does not start a pipeline for that `vex-auto` commit. The credentials must be allowed to push to that branch. A non-fast-forward rejection is retried three times. Any other rejection, or a non-fast-forward that survives the retries, is stored as `push_failed`. There is no merge-request fallback.

Without `config_repo`, suppline copies the current file to `suppline.yml.bak.1` (newest) through `.bak.N` (`backup_retention`, default 10) and atomically replaces the file. Enforce mode refuses to start when that file is not writable, which is the case for a read-only ConfigMap mount.

After a successful write, only the in-memory `vex-auto` set for that repository is replaced, and current scans of the repository are requeued. A later rollout that loads the same file does not change the decision.

### Lifecycle

A sweep, hourly and once at startup, requeues auto statements within `renew_before` (default 7 days) of expiry. A repeated `not_affected` extends `expires_at`. A model verdict of `affected`, or a new KEV listing, flips an existing `not_affected` auto statement to `affected` and clears `justification` (CycloneDX allows a justification only on `not_affected`). The row stays in `vex-auto`. `affected` does not exempt the CVE, so the gate fails again. The reasoning is stored in `detail`. An `uncertain` verdict, a `not_affected` verdict the guardrails reject, or an unreachable KEV feed does not change the existing statement: the session could not prove its case again, often because a tool failed, and that is not evidence that the image is affected. The run is stored as `rejected_by_guardrail`, shows as open in the Triage view, and the statement stays until it expires or a person decides. When a CVE has an existing auto statement, the decision turn can call `recheck_evidence`, which replays the citations of the run that wrote it (found by the `triage_id` in `detail`) against the current image and checkouts and returns new `grep_id`s.

### Budget and audit

`triage_runs` stores the verdict, justification, confidence, evidence, model, checkout SHAs, token count, status, session id, commit SHA, and `written_state`: the state of the statement the run wrote, or would write in dry-run mode, which differs from the verdict when the guardrails decided it. Context-phase tokens are split across the CVEs that returned a verdict. `GET /api/v1/triage` reads that table. `GET /api/v1/triage/repositories` is the default Triage view: one card per running repository with its tags, policy result, and every CVE that blocks a running tag or is exempt on one. Each CVE has a phase (`uncertain`, `error`, `not_triaged`, `running`, `queued`, `decided`, `exempt`) and a plain `Reason`. When triage left a CVE alone, `ReasonCode` and `ReasonAt` say why: `cached` (same gitops commits and package set as the last run), `budget`, `not_in_scans`, `not_in_use`, or `exempt`. Those skip reasons are kept in memory, so a restart forgets them, and the next accepted job clears them. A CVE that fails only on a tag that is not running does not appear. `GET /api/v1/triage/statements` is the statement list: one row per repository and CVE, including hand-written exemptions, with `NeedsFix` set on an open triage. `TriagedAt` is the latest run for that row and is what the triage view sorts by. A repeat run moves the row. A statement with no run stays at zero. Tokens count toward `daily_token_budget` (default 2,000,000) per UTC day. When the budget is spent, triage waits until the next UTC day. `suppline_triage_budget_exhausted` is 1 during that wait. `POST /api/v1/triage/budget/reset` starts a new window at the current time, leaves earlier runs in `triage_runs`, and wakes that wait. The Triage view shows the spend and the reset button when a limit is configured. The window still ends at the next UTC midnight.

## Error handling

| Error class | Behavior | Resulting state |
|-------------|----------|-----------------|
| Transient | Retry with backoff up to `RetryAttempts` (default 3) | Recovers, or abandoned with no record |
| Permanent | No retry | `ScanFailed` record with `policy_status=failed` |
| Manifest not found | Cleanup of stored state for the digest | Removed from tracking |
| Unknown | Treated as permanent | `ScanFailed` |

## Policy terminals

| Status | Attested | Meaning | Typical cause |
|--------|----------|---------|---------------|
| `passed` | Yes | Gate open, deployable under verified-only admission | CEL expression true after VEX exemptions |
| `failed` | Yes | Gate closed, evidence still published for audit | CEL expression false, e.g. `criticalCount > 0` |
| `pending` | No | Held, re-evaluated once the cooldown is over | The CEL expression passed but the cooldown (`cooldown`) is not over |

See [POLICY.md](POLICY.md) for CEL expressions and VEX semantics, and [CONFIGURATION.md](CONFIGURATION.md) for `rescanInterval` and `cooldown`.
