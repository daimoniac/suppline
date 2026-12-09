---
layout: default
title: Discoverability backlog
description: Later-step listings for suppline once the zero-cred eval path is proven
---

# Discoverability backlog

Do these **after** the [eval quick start](EVAL.md) works for strangers (`docker compose up --build` → pass + fail + attestations). Listing a broken first run wastes the only inbound channel we want.

## Done in this phase

- GitHub README + topics aligned to the glue + attest positioning
- [suppline.cloud](https://suppline.cloud) SEO (title/description, eval quick start, SocialHub reference)
- Helm chart BYO-registry defaults + example config in-repo
- Semver release pipeline (tag `v*` → GHCR images + OCI chart) — [RELEASE.md](RELEASE.md)

## Also done

- Pull-only eval: the release workflow generates `docker-compose.eval.yml` (`scripts/build-eval-compose.sh`) and attaches it to the GitHub Release; EVAL.md and the README lead with it
- [First cluster](FIRST_CLUSTER.md) page, [comparison](COMPARISON.md) page, and `values-lab.yaml` for a throwaway cluster
- Artifact Hub metadata in `charts/suppline/Chart.yaml` (category, license, links)

## Later step 1 — Helm / Artifact Hub

- [x] GHCR packages are public: the chart and `ghcr.io/daimoniac/suppline` pull anonymously (checked 2026-12-09 at v0.20.7; the UI is built into the main image, so there is no `-ui` image)
- [x] `helm show chart oci://ghcr.io/daimoniac/charts/suppline --version 0.20.7` works without a login
- [x] The release attaches `docker-compose.eval.yml` (v0.20.7 has it)
- [x] Chart metadata for Artifact Hub: `icon`, links to the docs on GitHub (the old `suppline.cloud/*.html` links were 404), and absolute links in the chart README, which Artifact Hub renders
- [ ] Cut a release so the published chart carries that metadata (`git tag vX.Y.Z && git push origin vX.Y.Z`) — see [RELEASE.md](RELEASE.md)
- [ ] Add the repository on [Artifact Hub](https://artifacthub.io/): sign in → Control Panel → Repositories → Add. Kind **Helm charts**, name `suppline`, URL `oci://ghcr.io/daimoniac/charts/suppline`
- [ ] Claim ownership for the Verified Publisher badge: put the `repositoryID` Artifact Hub shows into `artifacthub-repo.yml` and push it next to the chart:
  ```bash
  oras push ghcr.io/daimoniac/charts/suppline:artifacthub.io \
    --config /dev/null:application/vnd.cncf.artifacthub.config.v1+yaml \
    artifacthub-repo.yml:application/vnd.cncf.artifacthub.repository-metadata.layer.v1.yaml
  ```
- Optional: `artifacthub.io/images` in `Chart.yaml` at release time, so Artifact Hub shows a security report for the image
- Chart README leads with BYO registry for prod; links the Compose eval as the try-before path

Canonical chart OCI path: **`oci://ghcr.io/daimoniac/charts/suppline`**

## Later step 2 — awesome-lists (one-shot PRs)

Only when the eval checklist in [EVAL.md](EVAL.md) is honest. One PR each, then stop. Researched 2026-12-09; none lists suppline yet.

| List | Section | Status |
|---|---|---|
| [kai5263499/awesome-container-security](https://github.com/kai5263499/awesome-container-security) | Image, last entry (after Stackurity) | Submit: merges within days |
| [magnologan/awesome-k8s-security](https://github.com/magnologan/awesome-k8s-security) | Tools > Defending, last entry | Submit: merged in batches, weeks to months |
| [veggiemonk/awesome-docker](https://github.com/veggiemonk/awesome-docker) | Supply Chain, alphabetical (between policy-controller and witness) | Submit: may get "Hold" for low traction |
| [bureado/awesome-software-supply-chain-security](https://github.com/bureado/awesome-software-supply-chain-security) | Point-of-use validations, after sigstore/policy-controller | Submit: best fit, slow maintainer |
| [nubenetes/awesome-kubernetes](https://github.com/nubenetes/awesome-kubernetes) | `docs/kubernetes-security.md` > Admission Control, last line | Submit: a bot merges; no emoji or bold |
| [sottlmarek/DevSecOps](https://github.com/sottlmarek/DevSecOps) | Supply chain specific tools, last row | Submit: PR text must give stars and maturity |
| [rootsongjc/awesome-cloud-native](https://github.com/rootsongjc/awesome-cloud-native) | Security & Compliance, alphabetical | Wait: needs 50 stars |
| [ramitsurana/awesome-kubernetes](https://github.com/ramitsurana/awesome-kubernetes) | `docs/projects/projects.md` > Security | Wait: needs 25 stars and 3 contributors |

Skipped: awesome-selfhosted (bans LLM-written submissions, and sends deployment tooling to awesome-sysadmin), awesome-go (needs a coverage badge of 80% or more), and lists with no merges since 2023–2025.

Entries, each in its list's style:

```
kai5263499/awesome-container-security
### [suppline](https://github.com/daimoniac/suppline)
* Open-source (Apache-2.0), self-hosted gate for the third-party images a Kubernetes cluster runs. Mirrors them into your own registry and scans every digest with Trivy, again on an interval and on the day CISA adds one of its CVEs to the KEV catalog.
* Fails images with critical or known-exploited CVEs or known-malicious packages (ossf/malicious-packages). Exceptions are VEX statements in Git that expire.
* Signs the verdict, SBOM and vulnerability report with cosign, and generates the Kyverno policies that verify them at admission and point pods at the mirror.

magnologan/awesome-k8s-security
[suppline - Self-hosted gate for third-party images: mirrors them into your registry, rescans every digest with Trivy, fails critical, CISA KEV or known-malicious findings, and signs verdicts Kyverno verifies at admission](https://github.com/daimoniac/suppline)

veggiemonk/awesome-docker  (PR template: "This project exists to gate the third-party images a cluster runs.")
- [suppline](https://github.com/daimoniac/suppline) - Gate third-party images: mirror them, rescan with Trivy, fail known-exploited CVEs, and sign verdicts Kyverno verifies.

bureado/awesome-software-supply-chain-security
* [daimoniac/suppline: Self-hosted gate for third-party container images that mirrors them, rescans every digest with Trivy, fails critical, CISA KEV and known-malicious findings, and signs cosign attestations Kyverno verifies at admission](https://github.com/daimoniac/suppline)

nubenetes/awesome-kubernetes
- [daimoniac/suppline](https://github.com/daimoniac/suppline) Self-hosted gate for third-party images: mirrors them into your registry, rescans every digest with Trivy, fails critical, CISA KEV or known-malicious findings, and generates Kyverno policies that verify its cosign attestations at admission

sottlmarek/DevSecOps
| **suppline** | [https://github.com/daimoniac/suppline](https://github.com/daimoniac/suppline) | Self-hosted gate for third-party container images: mirror, Trivy rescans, CISA KEV and malicious-package checks, cosign verdicts verified by Kyverno |![suppline](https://img.shields.io/github/stars/daimoniac/suppline?style=for-the-badge)|

rootsongjc/awesome-cloud-native  (at 50 stars)
- [suppline](https://github.com/daimoniac/suppline) - Self-hosted gate for third-party container images that rescans them with Trivy, fails known-exploited CVEs, and signs verdicts Kyverno verifies at admission.

ramitsurana/awesome-kubernetes  (at 25 stars and 3 contributors)
* [suppline](https://github.com/daimoniac/suppline) - Self-hosted gate that mirrors third-party images, rescans them with Trivy, fails known-exploited CVEs, and signs verdicts Kyverno verifies at admission.
```
