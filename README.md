<p align="center">
  <img src="suppline.cloud/brand/logo-stacked.svg" alt="suppline" width="300"/>
</p>

<p align="center">
  <strong>Stop exploitable images before they run in Kubernetes.</strong><br/>
  Mirror → Scan → Gate → Attest → Run.
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache%202.0-blue.svg" alt="Apache 2.0"/></a>
  <img src="https://img.shields.io/badge/go-1.27-00ADD8.svg" alt="Go 1.27"/>
  <img src="https://img.shields.io/badge/deploy-Docker%20Compose%20%7C%20Helm-2496ED.svg" alt="Docker Compose or Helm"/>
  <a href="https://suppline.cloud"><img src="https://img.shields.io/badge/docs-suppline.cloud-6f42c1.svg" alt="Documentation"/></a>
</p>

---

**Which third-party images in your clusters have a known-exploited CVE right now?** Most teams scan what they build, once, in CI. The databases, ingress controllers and operators they pull get a look on the day they are deployed, if at all, and nothing stops the next bad release.

suppline is a self-hosted gate for the third-party container images your Kubernetes clusters run: it mirrors them into your registry, rescans every digest with Trivy, blocks known-exploited (CISA KEV) CVEs and malicious packages, and signs a verdict that Kyverno checks before a pod starts. If suppline is down, the gate still holds.

One Go binary with PostgreSQL and Trivy, on your own infrastructure. No SaaS, no phone-home. **Used in production at [SocialHub](https://www.socialhub.io).**

<p align="center">
  <img src="suppline.cloud/dashboard-overview.png" alt="suppline dashboard: policy failures, releases held in cooldown, active VEX statements and vulnerabilities by severity" width="820"/>
</p>

## Try it

No credentials, no clone, no build. Compose 2.23.1 or newer:

```bash
curl -fsSLO https://github.com/daimoniac/suppline/releases/latest/download/docker-compose.eval.yml
docker compose -f docker-compose.eval.yml up -d
```

Open **http://localhost:8080** and log in with API key **`demo`**. The first boot pulls images and downloads Trivy's vulnerability database, so give it a few minutes.

You should then see one image **pass** (with signed attestations), one **fail**, and, once the malicious-package feed has been cloned, one **blocked** because it declares a known-malicious package. Prove the admit/deny gate without a cluster:

```bash
docker compose -f docker-compose.eval.yml --profile eval-gate run --rm eval-gate
```

Checklist, ports, and what each demo image is for: **[docs/EVAL.md](docs/EVAL.md)**.

## Run it on a cluster

**[docs/FIRST_CLUSTER.md](docs/FIRST_CLUSTER.md)** installs suppline, builds the mirror list from the images the cluster already runs, and keeps admission in report-only mode until you choose to enforce.

With no `policy:` in the config, every image is judged by the built-in default: no critical vulnerabilities, and no high vulnerability that is known exploited. The UI states that in words. Tightening it, exemptions, and per-repository rules are in **[docs/POLICY.md](docs/POLICY.md)**.

A production install uses Helm and a registry you already run. The chart's [README](charts/suppline/README.md) has the install; [docs/REGISTRY.md](docs/REGISTRY.md) covers the registry.

## What it does

<p align="center">
  <img src="suppline.cloud/images/architecture-diagram.svg" alt="suppline mirrors upstream images into your registry, scans them with Trivy, evaluates policy, signs attestations, and serves the result to the cluster" width="760"/>
</p>

1. **Mirror** the repositories you list into your registry.
2. **Scan** each new digest with Trivy.
3. **Gate** it with your policy. A failure on an image that is actually running can be triaged.
4. **Attest** the verdict with cosign, next to the image.
5. **Run** from the mirror. Kyverno verifies the attestation at admission, so the gate holds while suppline is down.

The exact lifecycle is in [docs/STATE_MACHINE.md](docs/STATE_MACHINE.md).

## Documentation

| | |
|---|---|
| [Eval](docs/EVAL.md) | The Compose try-out above, in full |
| [First cluster](docs/FIRST_CLUSTER.md) | From a running cluster to gated admission |
| [Policy](docs/POLICY.md) | The default policy, CEL, exemptions |
| [Configuration](docs/CONFIGURATION.md) | `suppline.yml`, secrets, scanning images you build yourself |
| [Registry](docs/REGISTRY.md) | Bring your own registry |
| [Observability](docs/OBSERVABILITY.md) | Health endpoints and metrics |
| [How it compares](docs/COMPARISON.md) | Next to Trivy Operator, Harbor, Kyverno |
| [Guide: block known-exploited images](https://suppline.cloud/guides/block-known-exploited-images/) | CISA KEV at Kubernetes admission, step by step |
| [Chart](charts/suppline/README.md) | Helm install |
| [Release](docs/RELEASE.md) | Images and the OCI chart |
| [Contributing](AGENTS.md#development) | Build, test, layout |
| [Brand](docs/BRAND.md) | The crab, colors, type and voice |

Live API reference, once it is running: http://localhost:8080/swagger

## License

Apache 2.0 — see [LICENSE](LICENSE). Issues: [github.com/daimoniac/suppline/issues](https://github.com/daimoniac/suppline/issues).

If suppline is useful to you, a star on GitHub helps other platform teams find it.
