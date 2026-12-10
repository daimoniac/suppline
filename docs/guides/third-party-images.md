---
title: Secure the third-party container images in your Kubernetes cluster
description: Signing images in CI and requiring signatures with Kyverno covers the images you build. Here is what it misses for third-party images, and how to close the gap with a mirror, rescans and signed verdicts that expire.
---

# Signing your images doesn't protect the ones you didn't build

Most guides to Kubernetes supply chain security end in the same place: sign every image in CI with cosign, attach an SBOM, and have Kyverno admit only images signed by your key. That setup is worth having. It proves an image came from your pipeline and was not changed on the way.

It also covers only the images you build. A typical cluster runs as many images it did not build: databases, ingress controllers, cert-manager, operators, exporters, CSI drivers. This guide is about those.

At SocialHub:) we build on open source wherever we can, without proprietary vendor lock-in and on European infrastructure. That means trusting hundreds of container images from many registries, and the hundreds of thousands of open source libraries and maintainers behind them. We found no open source tool that let us control that risk.
The OpenSSF Malicious Packages database recorded over 190,000 malicious open source packages in 2025 and more than 21,000 more in 2026 so far.
Harbor can mirror upstream images and block pulls above a severity, but a severity cutoff blocks production images over CVEs that never matter, with no real triage. With suppline, the gate is ours.

## Where the usual setup stops

**You cannot sign what you did not build.** A policy that requires your signature either blocks every upstream image, or, more often, has exclusions: `kube-system`, a list of trusted registries, an image pattern. Everything behind those exclusions is admitted unchecked.

**An upstream signature proves origin, not safety.** Some projects sign their images with Sigstore, and checking that signature is worth doing. It tells you who built the image. It says nothing about the vulnerabilities in it, and a compromised build would be signed too.

**A signature does not expire.** It is true on the day it is made and stays true forever. When a CVE in that image lands in the [CISA Known Exploited Vulnerabilities catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) a month later, the signature still verifies and the image is still admitted.

**Tags move, and new releases arrive at once.** `redis:7` today is not the image you checked last week. A bad upstream release, whether vulnerable or malicious, reaches the cluster on the next pull.

<!-- TODO(author): a real case if you have one. Which upstream image was clean when you deployed it and later carried a known-exploited CVE, or which release you would have liked to hold back? -->

## What closes the gap

1. **A copy you control.** Mirror the upstream repositories into your own registry and pull only from there. A deleted tag or a Docker Hub outage no longer breaks a deploy, and you have a place to attach your own attestations to images you did not build.
2. **A verdict, not only a signature.** Scan every digest, decide with a policy, and sign that decision as an attestation. Admission then checks your verdict for each image, your own and third-party ones alike.
3. **A verdict that expires.** Give it a validity date and renew it with each rescan. An image that is no longer rescanned stops passing, and one that a new KEV entry hits turns to failed.
4. **Rescans when the world changes.** Rescanning on a schedule finds new CVEs eventually. Rescanning when CISA adds a CVE to the KEV catalog finds the ones being exploited the same day.
5. **A cooldown for new releases.** Hold a new upstream digest for a few days before it reaches the cluster. A malicious release that is found and pulled within that time never reaches you.

None of this replaces signing your own images. It adds the same kind of check for everything else.

## Doing it with suppline

[suppline](https://suppline.cloud/) is a self-hosted gate for the third-party container images your Kubernetes clusters run: it mirrors them into your registry, rescans every digest with Trivy, blocks known-exploited (CISA KEV) CVEs and malicious packages, and signs a verdict that Kyverno checks before a pod starts.

Each point above maps to a setting:

| Need | In suppline |
|---|---|
| A copy you control | `sync:` entries in `suppline.yml`, in the regsync format |
| A verdict | A CEL policy per repository; the default fails on any critical and on any known-exploited high, and a known-malicious package always fails |
| A verdict that expires | A SCAI attestation signed with cosign, with a `validUntil` that each rescan renews |
| Rescans when the world changes | `rescanInterval` (7 days by default), plus an urgent rescan when the KEV catalog adds a CVE an image carries |
| A cooldown | `cooldown: 7d` on `defaults` or per entry; a digest is scanned at once but attested only after the cooldown |
| Admission | A generated Kyverno `ImageValidatingPolicy`, starting in `Audit` |

A cooldown entry looks like this:

```yaml
defaults:
  cooldown: 7d

sync:
  - source: docker.io/library/redis
    target: registry.example.com/library_redis
    type: repository
```

Kyverno checks a signature, not a call to suppline, so admission keeps working while suppline is down. Your own images can go through the same gate: suppline can scan and attest images in your registry without mirroring them, and CI can request a scan.

To start from what a cluster already runs instead of writing the list by hand, follow [First cluster](../FIRST_CLUSTER.md). For the KEV part alone, see [Block images with known-exploited vulnerabilities](block-known-exploited-images.md).

## Related

- [How suppline compares](../COMPARISON.md) to Trivy Operator, Harbor and Kyverno alone
- [Cooldown](../CONFIGURATION.md#cooldown): how held digests behave
- [Policy](../POLICY.md): CEL, CISA KEV, malicious packages and VEX
