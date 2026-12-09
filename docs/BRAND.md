---
layout: default
title: Brand
description: The suppline crab, colors, type and voice
---

# Brand

suppline is a harbor for container images. Upstream images arrive, get inspected, and only cleared cargo leaves the quay. The crab works that quay, and the rest of the brand follows from it.

## The crab

| File | Use |
|---|---|
| [`crab.svg`](../suppline.cloud/brand/crab.svg) | The mark alone: favicons, small spaces |
| [`logo.svg`](../suppline.cloud/brand/logo.svg) | Crab and wordmark side by side: headers, slides |
| [`logo-stacked.svg`](../suppline.cloud/brand/logo-stacked.svg) | Crab above the wordmark: README, Artifact Hub, social avatars |

- Harbor blue on light backgrounds, Tide on dark ones. One color for the whole mark: no outlines, gradients, shadows or rotation.
- Keep clear space equal to the container's height on every side. The mark is at least 24 px tall.
- The quay line under the crab is part of the mark. On the website, the same line (8 px, Harbor) separates dark sections from light ones.
- The social card and the PNG icons are rendered from [`scripts/site/images.html`](../scripts/site/images.html) by `scripts/site/render-images.sh`.

## Color

| Name | Hex | Use |
|---|---|---|
| Harbor | `#1b5073` | The crab, links, the quay line |
| Deep | `#0c2232` | Dark sections |
| Paper | `#f6f4ef` | Page background |
| Ink | `#142230` | Text |
| Ink 2 | `#4a5763` | Secondary text |
| Tide | `#cfe0ea` | The crab on dark backgrounds |
| Signal | `#f2c230` | Held, and the one main action on a dark section |
| Pass | `#17734a` | Passed |
| Fail | `#b3261e` | Failed |

The verdict colors come from the sea: green and red like a ship's starboard and port lights, yellow like the Q flag a ship flies while it waits for clearance. Use Pass, Fail and Signal for verdicts only. The one exception is Signal on the main call to action.

## Type

IBM Plex, served from [`suppline.cloud/fonts/ibm-plex`](../suppline.cloud/fonts/ibm-plex) under the SIL Open Font License. No other fonts and no font services.

- **Plex Sans Condensed Bold** for headings, like the markings on a container
- **Plex Sans** Regular and SemiBold for text
- **Plex Mono** Regular and Medium for code, image references and labels; labels are uppercase with 0.1em tracking

## Motifs

- **Container ribs**: faint vertical stripes on dark sections.
- **The manifest**: a list of images with a stamped verdict each, in mono uppercase, turned 3°.
- **Stations**: the pipeline as numbered steps on one quay, 01 Mirror, 02 Scan, 03 Gate, 04 Attest, 05 Run.

Verdicts use the product's words: Passed, Failed, Held.

## The one-sentence definition

Use this sentence, word for word, wherever suppline is introduced: the README, the website, the chart, `llms.txt`, listings and posts. Search engines and language models learn what suppline is from the places that agree.

> suppline is a self-hosted gate for the third-party container images your Kubernetes clusters run: it mirrors them into your registry, rescans every digest with Trivy, blocks known-exploited (CISA KEV) CVEs and malicious packages, and signs a verdict that Kyverno checks before a pod starts.

Where space is short (GitHub description, chart description), shorten it but keep the order: third-party images, Kubernetes, Trivy rescans, CISA KEV and malicious packages, Kyverno.

## Voice

- Start with the reader's problem, then say what suppline does about it.
- Name the tools: Trivy, cosign, Kyverno, CISA KEV. No "seamless", "next-gen" or "AI-powered".
- Short sentences that say what happens, including what suppline does not do.
- suppline is lowercase, also at the start of a sentence.
