#!/usr/bin/env python3
"""Publish the docs and guides on suppline.cloud.

Usage: scripts/site/build-docs.py [SITE_DIR]   (default: suppline.cloud)
Needs: pip install -r scripts/site/requirements.txt, and for the Mermaid
diagrams `npm ci` in scripts/site plus Chrome or Chromium (the Pages workflow
does both; set CHROME to pick the browser)

For every page below it writes an HTML page (SITE_DIR/docs/<slug>/index.html)
and a plain Markdown copy for language models (SITE_DIR/docs/<slug>.md). It
also writes SITE_DIR/docs/index.html, SITE_DIR/llms-full.txt (llms.txt plus
every Markdown copy) and SITE_DIR/sitemap.xml. Mermaid diagrams become inline
SVG in the brand colors of scripts/site/mermaid.json; the Markdown copies keep
the Mermaid source. All of it is build output: the
Pages workflow runs this before uploading the site, and .gitignore keeps it
out of git.

The header, footer and logo symbols are copied from SITE_DIR/index.html, so
the homepage stays their only source. Links between published pages point at
the published pages; every other repository link points at GitHub.
"""
import hashlib
import html
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

from markdown_it import MarkdownIt
from mdit_py_plugins.anchors import anchors_plugin

SITE = "https://suppline.cloud/"
REPO = "https://github.com/daimoniac/suppline/blob/main/"
ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))

# (section, slug, source, nav label, description when the source has none)
PAGES = [
    ("guides", "block-known-exploited-images", "docs/guides/block-known-exploited-images.md", "Block known-exploited images", None),
    ("guides", "third-party-images", "docs/guides/third-party-images.md", "Third-party images", None),
    ("docs", "comparison", "docs/COMPARISON.md", "How it compares", None),
    ("docs", "eval", "docs/EVAL.md", "Eval quick start", None),
    ("docs", "first-cluster", "docs/FIRST_CLUSTER.md", "First cluster", None),
    ("docs", "policy", "docs/POLICY.md", "Policy",
     "The default policy, CEL expressions per repository, CISA KEV and malicious-package checks, and VEX exemptions that expire."),
    ("docs", "configuration", "docs/CONFIGURATION.md", "Configuration",
     "Every field of suppline.yml and the environment variables suppline reads."),
    ("docs", "registry", "docs/REGISTRY.md", "Registry",
     "Use your own OCI registry for the suppline mirror, or the registry the Helm chart can bring for a lab."),
    ("docs", "helm-chart", "charts/suppline/README.md", "Helm chart",
     "Install suppline in production from the Helm chart at oci://ghcr.io/daimoniac/charts/suppline."),
    ("docs", "state-machine", "docs/STATE_MACHINE.md", "State machine",
     "How an image digest moves through suppline: sync, scan, policy, attestation, rescans and errors."),
    ("docs", "observability", "docs/OBSERVABILITY.md", "Observability", None),
    ("docs", "release", "docs/RELEASE.md", "Release process", None),
    ("docs", "brand", "docs/BRAND.md", "Brand", None),
]
BY_SOURCE = {p[2]: p for p in PAGES}

FRONT_MATTER = re.compile(r"\A---\n(.*?)\n---\n+", re.S)
LINK = re.compile(r"(\]\()([^)\s]+)(\))")


def page_url(section, slug):
    return f"/{section}/{slug}/"


def resolve(target, src, mode):
    """Rewrite one Markdown link target for mode "html" or "md"."""
    if re.match(r"^([a-z][a-z0-9+.-]*:|#|/)", target):
        return target
    path, _, anchor = target.partition("#")
    anchor = "#" + anchor if anchor else ""
    resolved = os.path.normpath(os.path.join(os.path.dirname(src), path))
    if resolved in BY_SOURCE:
        section, slug = BY_SOURCE[resolved][:2]
        if mode == "html":
            return page_url(section, slug) + anchor
        return f"{SITE}{section}/{slug}.md{anchor}"
    if resolved.startswith("suppline.cloud/"):
        rest = resolved[len("suppline.cloud/"):]
        return ("/" if mode == "html" else SITE) + rest + anchor
    return REPO + resolved + anchor


def rewrite_links(text, src, mode):
    return LINK.sub(lambda m: m.group(1) + resolve(m.group(2), src, mode) + m.group(3), text)


def read_source(src):
    with open(os.path.join(ROOT, src), encoding="utf-8") as f:
        text = f.read()
    meta = {}
    m = FRONT_MATTER.match(text)
    if m:
        for line in m.group(1).splitlines():
            key, _, value = line.partition(":")
            meta[key.strip()] = value.strip().strip('"')
        text = text[m.end():]
    h1 = re.search(r"^# (.+)$", text, re.M)
    if not h1:
        sys.exit(f"{src}: no level-1 heading")
    meta.setdefault("title", h1.group(1).strip())
    return meta, text


def extract(index, start, end):
    i = index.index(start)
    return index[i:index.index(end, i) + len(end)]


MERMAID = re.compile(r'<pre><code class="language-mermaid">(.*?)</code></pre>', re.S)
_mermaid_tmp = None
DIAGRAM_FIT = 900  # px; about the width of the text column


def render_mermaid(source):
    """Render one Mermaid diagram to an SVG string with mermaid-cli."""
    global _mermaid_tmp
    here = os.path.dirname(os.path.abspath(__file__))
    mmdc = os.path.join(here, "node_modules", ".bin", "mmdc")
    chrome = os.environ.get("CHROME") or next(
        (b for b in ("google-chrome", "chromium", "chromium-browser") if shutil.which(b)), None)
    if not os.path.exists(mmdc) or not chrome:
        sys.exit("Mermaid needs `npm ci` in scripts/site and Chrome or Chromium (or set CHROME)")
    if _mermaid_tmp is None:
        _mermaid_tmp = tempfile.mkdtemp(prefix="suppline-mermaid-")
        with open(os.path.join(_mermaid_tmp, "puppeteer.json"), "w") as f:
            json.dump({"executablePath": shutil.which(chrome) or chrome, "args": ["--no-sandbox"]}, f)
    svg_id = "diagram-" + hashlib.sha1(source.encode()).hexdigest()[:10]
    src = os.path.join(_mermaid_tmp, svg_id + ".mmd")
    out = os.path.join(_mermaid_tmp, svg_id + ".svg")
    with open(src, "w", encoding="utf-8") as f:
        f.write(source)
    subprocess.run([mmdc, "--quiet", "-i", src, "-o", out, "-I", svg_id, "-b", "transparent",
                    "-c", os.path.join(here, "mermaid.json"),
                    "-p", os.path.join(_mermaid_tmp, "puppeteer.json")], check=True)
    with open(out, encoding="utf-8") as f:
        svg = f.read()
    svg = re.sub(r"\A<\?xml[^>]*>\s*", "", svg)
    svg = svg.replace("<svg ", '<svg role="img" aria-label="Diagram" ', 1)
    # Mermaid scales a diagram down to the column. Past this width the text
    # would be unreadable, so a wide diagram keeps its size and scrolls.
    width = float(re.search(r'max-width:\s*([\d.]+)px', svg).group(1))
    if width > DIAGRAM_FIT:
        svg = re.sub(r'width="100%"', f'width="{width:.0f}"', svg, count=1)
        svg = re.sub(r'max-width:\s*[\d.]+px;?', "max-width: none;", svg, count=1)
    return svg, width > DIAGRAM_FIT


def render_md(md, text, src):
    body = md.render(rewrite_links(text, src, "html"))
    body = body.replace("<table>", '<div class="table"><table>').replace("</table>", "</table></div>")
    def figure(m):
        svg, wide = render_mermaid(html.unescape(m.group(1)))
        if wide:
            return ('<figure class="diagram diagram-wide" tabindex="0">' + svg
                    + "<figcaption>Wide diagram: scroll sideways to see all of it.</figcaption></figure>")
        return '<figure class="diagram">' + svg + "</figure>"

    body = MERMAID.sub(figure, body)
    return body.replace("<pre><code", "<pre data-copy><code")


def page(chrome, *, title, description, url, body, md_url=None, current=None):
    nav = []
    for heading, section in (("Guides", "guides"), ("Docs", "docs")):
        nav.append(f'<p class="kicker">{heading}</p>\n<ul>')
        for sec, slug, _, label, _ in PAGES:
            if sec != section:
                continue
            aria = ' aria-current="page"' if current == (sec, slug) else ""
            nav.append(f'<li><a href="{page_url(sec, slug)}"{aria}>{html.escape(label)}</a></li>')
        nav.append("</ul>")
    alternate = f'\n<link rel="alternate" type="text/markdown" href="{md_url}">' if md_url else ""
    t, d = html.escape(title), html.escape(description)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{t} · suppline</title>
<meta name="description" content="{d}">
<link rel="canonical" href="{url}">{alternate}
<meta name="theme-color" content="#0c2232">
<meta property="og:type" content="article">
<meta property="og:site_name" content="suppline">
<meta property="og:url" content="{url}">
<meta property="og:title" content="{t}">
<meta property="og:description" content="{d}">
<meta property="og:image" content="{SITE}og.png">
<meta property="og:image:width" content="1200">
<meta property="og:image:height" content="630">
<meta name="twitter:card" content="summary_large_image">
<link rel="icon" href="/favicon.ico" sizes="48x48">
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<link rel="apple-touch-icon" href="/apple-touch-icon.png">
<link rel="preload" href="/fonts/ibm-plex/IBMPlexSans-Regular-Latin1.woff2" as="font" type="font/woff2" crossorigin>
<link rel="preload" href="/fonts/ibm-plex/IBMPlexSansCondensed-Bold-Latin1.woff2" as="font" type="font/woff2" crossorigin>
<link rel="stylesheet" href="/css/site.css">
</head>
<body>
{chrome["symbols"]}
<a class="skip" href="#main">Skip to content</a>

{chrome["header"]}

<main id="main" class="doc">
  <div class="wrap doc-grid">
    <article class="prose">
{body}
    </article>
    <nav class="doc-nav" aria-label="Documentation pages">
{chr(10).join(nav)}
    </nav>
  </div>
</main>

{chrome["footer"]}

{chrome["script"]}
</body>
</html>
"""


def main():
    site = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "suppline.cloud"))
    with open(os.path.join(site, "index.html"), encoding="utf-8") as f:
        index = f.read()
    # The homepage links its own sections as "#how"; elsewhere they need "/#how".
    to_home = lambda s: re.sub(r'(<a [^>]*href=")#', r"\1/#", s)
    chrome = {
        "symbols": extract(index, '<svg width="0"', "</svg>"),
        "header": to_home(extract(index, '<header class="top">', "</header>")),
        "footer": to_home(extract(index, '<footer class="foot">', "</footer>")),
        "script": extract(index, "<script>\ndocument.querySelectorAll('pre[data-copy]')", "</script>"),
    }
    md = MarkdownIt("commonmark", {"html": True}).enable("table").enable("strikethrough")
    md.use(anchors_plugin, min_level=1, max_level=6)

    with open(os.path.join(site, "llms.txt"), encoding="utf-8") as f:
        full = [f.read().rstrip() + "\n"]
    urls = [SITE + "docs/"]
    listing = {"guides": [], "docs": []}

    for section, slug, src, label, fallback in PAGES:
        meta, text = read_source(src)
        description = meta.get("description") or fallback
        if not description:
            sys.exit(f"{src}: needs a description in its front matter or in PAGES")
        url = f"{SITE}{section}/{slug}/"
        md_url = f"/{section}/{slug}.md"
        body = render_md(md, text, src)
        body += f'<p class="doc-source">Source: <a href="{REPO}{src}">{src}</a> · <a href="{md_url}">Markdown</a></p>'

        out = os.path.join(site, section, slug)
        os.makedirs(out, exist_ok=True)
        with open(os.path.join(out, "index.html"), "w", encoding="utf-8") as f:
            f.write(page(chrome, title=meta["title"], description=description, url=url,
                         body=body, md_url=md_url, current=(section, slug)))
        plain = rewrite_links(text, src, "md")
        with open(os.path.join(site, section, slug + ".md"), "w", encoding="utf-8") as f:
            f.write(plain)
        full.append(f"\n---\n\nSource: {SITE}{section}/{slug}.md\n\n{plain.rstrip()}\n")
        urls.append(url)
        listing[section].append(
            f'<li><a href="{page_url(section, slug)}">{html.escape(meta["title"])}</a>'
            f"<p>{html.escape(description)}</p></li>")

    body = ('<h1>Documentation</h1>\n<p class="intro">How to try suppline, put it in front of a cluster, '
            'and configure it. The same pages are in <a href="/llms.txt">llms.txt</a> for language models.</p>\n'
            '<h2>Guides</h2>\n<ul class="doc-list">' + "".join(listing["guides"]) + "</ul>\n"
            '<h2>Reference</h2>\n<ul class="doc-list">' + "".join(listing["docs"]) + "</ul>")
    with open(os.path.join(site, "docs", "index.html"), "w", encoding="utf-8") as f:
        f.write(page(chrome, title="Documentation",
                     description="suppline documentation: try it with Docker Compose, gate a first cluster, write policy in CEL, and configure mirroring, scanning and attestation.",
                     url=SITE + "docs/", body=body))

    with open(os.path.join(site, "llms-full.txt"), "w", encoding="utf-8") as f:
        f.write("".join(full))
    with open(os.path.join(site, "sitemap.xml"), "w", encoding="utf-8") as f:
        f.write('<?xml version="1.0" encoding="UTF-8"?>\n'
                '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" '
                'xmlns:image="http://www.google.com/schemas/sitemap-image/1.1">\n'
                f"  <url><loc>{SITE}</loc>"
                f"<image:image><image:loc>{SITE}og.png</image:loc></image:image>"
                f"<image:image><image:loc>{SITE}dashboard-overview.png</image:loc></image:image></url>\n"
                + "".join(f"  <url><loc>{u}</loc></url>\n" for u in urls)
                + "</urlset>\n")
    print(f"published {len(PAGES)} pages, the docs index, llms-full.txt and sitemap.xml into {site}")


if __name__ == "__main__":
    main()
