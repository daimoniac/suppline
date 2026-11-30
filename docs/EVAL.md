---
layout: default
title: Eval quick start
description: Zero-credential Docker Compose eval for suppline — mirror, scan, gate, and attest in one afternoon
---

# Eval quick start

**Stop maintaining supply-chain glue** — mirror, scan, policy, and cosign attestations in one system, and admit only what passed.

This path is throwaway: start Compose, watch one image **pass** (with attestations) and one **fail**. No registry credentials, no cosign setup, no editing config, and no clone or build.

Production installs should **bring your own registry** (Helm). See [Private registry setup](REGISTRY.md) and [First cluster](FIRST_CLUSTER.md).

## Used in production

[SocialHub](https://www.socialhub.io) runs suppline in production as the intake gate for third-party images — continuous mirror → Trivy scan → CEL policy → Sigstore attestations, with cluster admission verifying the verdict. Their CI is a fair reference for how the gate fits a real platform pipeline.

## Run it

Download one file and start it. Compose 2.23.1 or newer reads the config from inside it:

```bash
curl -fsSLO https://github.com/daimoniac/suppline/releases/latest/download/docker-compose.eval.yml
docker compose -f docker-compose.eval.yml up -d
```

It pulls the released images, so there is nothing to build. First boot starts Postgres, pulls images, and downloads Trivy’s DB — give it a few minutes. To use other host ports, set `SUPPLINE_UI_PORT`, `SUPPLINE_METRICS_PORT` or `SUPPLINE_REGISTRY_PORT`.

<details>
<summary>Working on suppline itself? Build from a checkout instead</summary>

```bash
git clone https://github.com/daimoniac/suppline.git && cd suppline
docker compose up --build -d
```

`--build` picks up the current tree. The commands below work the same; use `docker compose` without `-f`.

</details>

Then:

1. Open **http://localhost:8080**
2. Log in with API key **`demo`**
3. Wait until repositories `demo-pass` and `demo-fail` appear
4. Confirm **demo-pass** is policy-passed with attestations; **demo-fail** is blocked

API check:

```bash
curl -s http://localhost:9090/health
curl -s -H "Authorization: Bearer demo" http://localhost:8080/api/v1/scans | head
```

| Port | Service |
|------|---------|
| 8080 | Web UI (API key `demo`), REST API, Swagger |
| 5000 | Throwaway registry (localhost only) |
| 9090 | Metrics |
| 4954 | Trivy |

## What the demo does

| Piece | Behavior |
|-------|----------|
| Registry | Bundled `registry:3` over HTTP — **not** for production |
| Sources | `public.ecr.aws` (no auth). Docker Hub is optional via `.env` |
| Signing | Cosign keypair auto-generated on first start (into `./keys/demo` from a checkout, into a `keys` volume with the downloaded file) |
| `demo-pass` / `demo-fail` | Intentional CEL `true` / `false` so pass+fail always show for the gate |
| `demo-default` | No `policy:` at all, so the [built-in default](POLICY.md#default-policy) judges it. The UI shows that policy in words |
| `demo-semver` | Repository sync with `semverRange: ">=3.20.0 <3.20.3"` + allow `^3\.20\.[0-2]$` → tags `3.20.0`, `3.20.1`, `3.20.2` |
| `demo-vex` | Blocks `CVE-2023-5363` unless VEX-exempted; ships a `not_affected` exception so the image **passes** |
| `demo-mal` | Declares npm `flatmap-stream@0.1.1` ([MAL-2025-20690](https://github.com/ossf/malicious-packages), the event-stream backdoor). The policy expression passes; the malicious-package gate **fails** it. The image carries the name and version only, not the package's code |
| Malicious-package feed | Cloned on first start into the `malicious-data` volume (a few hundred MB). `demo-mal` stays unchecked until that clone finishes, then a rescan records the finding |
| API key | Fixed `demo` — local eval only |

Config lives in [`suppline.demo.yml`](https://github.com/daimoniac/suppline/blob/main/suppline.demo.yml).

## You’re done when

- [ ] UI loads with key `demo`
- [ ] `demo-pass` shows **passed** and attestations on the digest
- [ ] `demo-fail` shows **failed** with the demo failure message
- [ ] `demo-default` shows **passed**, with the default policy described in words rather than as a custom policy
- [ ] `demo-semver` shows **three** tags (`3.20.0`, `3.20.1`, `3.20.2`)
- [ ] `demo-vex` shows **passed** with `CVE-2023-5363` exempted (tag `3.18.3`; VEX Statements / scan detail)
- [ ] `demo-mal` shows **failed** with `malicious packages found: MAL-2025-20690` (after the feed clone; the Malicious Packages view lists it)
- [ ] Attestation gate POC admits pass / denies fail:

```bash
docker compose -f docker-compose.eval.yml --profile eval-gate run --rm eval-gate
# from a checkout, on the host (needs cosign + jq):
./scripts/eval-attestation-gate.sh
```

- [ ] (Optional) Kyverno ImageValidatingPolicy YAML: `curl -s -H "Authorization: Bearer demo" http://localhost:8080/api/v1/integration/kyverno/policy`

The gate POC verifies the SCAI signature with the demo public key, checks `validUntil`, and applies the same `scanStatus` allow-list as Kyverno (`passed` / `passed-with-exceptions`). It does **not** spin up a cluster — that is the lightweight proof that admission would accept `demo-pass` and reject `demo-fail`.

## Optional: Docker Hub sources

Demo defaults avoid Hub rate limits. To mirror Hub images later, create a `.env`:

```bash
DOCKER_USERNAME=your-user
DOCKER_PASSWORD=your-token
```

Then add Hub `creds` + `sync` entries (see `suppline.yml.example`). Compose loads `.env` when present.

**Note:** If your `.env` already sets `ATTESTATION_KEY` for a production install, the eval entrypoint still uses `./keys/demo` with password `demo` — it will not reuse that production key.

## Next: your own cluster

[First cluster](FIRST_CLUSTER.md) takes you from here to a real cluster without a big-bang cutover: install the agent, mirror what already runs, start with the built-in default policy, and apply admission in `Audit` before `Deny`. [How suppline compares](COMPARISON.md) covers what it adds next to Trivy Operator, Harbor and Kyverno alone.

Whatever you do next, generate your own cosign keys — never reuse the demo key from this eval.

## Discoverability (later)

Eval quality comes first. Publishing to Artifact Hub / awesome-lists is tracked in [DISCOVERABILITY.md](DISCOVERABILITY.md).
