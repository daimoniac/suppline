#!/usr/bin/env python3
"""Tell IndexNow search engines (Bing, Yandex, Seznam, Naver) that every page
in the built sitemap may have changed.

Usage: scripts/site/indexnow.py [SITE_DIR]   (default: suppline.cloud)

Runs after the Pages deploy, once the key file SITE_DIR/<key>.txt is live.
The key is public by design: IndexNow checks that the file at keyLocation
holds it, which proves the request comes from the site's owner.
"""
import glob
import json
import os
import re
import sys
import urllib.request

HOST = "suppline.cloud"
ENDPOINT = "https://api.indexnow.org/indexnow"
ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))


def main():
    site = sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "suppline.cloud")
    keys = [p for p in glob.glob(os.path.join(site, "*.txt"))
            if re.fullmatch(r"[0-9a-f]{32}", os.path.basename(p)[:-4])]
    if len(keys) != 1:
        sys.exit(f"expected one IndexNow key file in {site}, found {len(keys)}")
    key = os.path.basename(keys[0])[:-4]
    with open(os.path.join(site, "sitemap.xml"), encoding="utf-8") as f:
        urls = re.findall(r"<url><loc>([^<]+)</loc>", f.read())
    body = json.dumps({
        "host": HOST,
        "key": key,
        "keyLocation": f"https://{HOST}/{key}.txt",
        "urlList": urls,
    }).encode()
    req = urllib.request.Request(ENDPOINT, data=body, method="POST",
                                 headers={"Content-Type": "application/json; charset=utf-8"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        print(f"IndexNow: HTTP {resp.status} for {len(urls)} URLs")


if __name__ == "__main__":
    main()
