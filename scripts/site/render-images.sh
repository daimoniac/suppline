#!/usr/bin/env bash
# Renders suppline.cloud/og.png, the PNG icons and favicon.ico from scripts/site/images.html.
# Needs Google Chrome (or Chromium) and Node. Run from anywhere: scripts/site/render-images.sh
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
site="$here/../../suppline.cloud"
chrome="${CHROME:-$(command -v google-chrome || command -v chromium || command -v chromium-browser)}"
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT

shot() { # id width height out
  "$chrome" --headless=new --disable-gpu --hide-scrollbars --force-device-scale-factor=1 \
    --default-background-color=00000000 --window-size="$2,$3" \
    --screenshot="$4" "file://$here/images.html#$1" >/dev/null 2>&1
}

shot og 1200 630 "$site/og.png"
shot apple-180 180 180 "$site/apple-touch-icon.png"
shot app-192 192 192 "$site/web-app-manifest-192x192.png"
shot app-512 512 512 "$site/web-app-manifest-512x512.png"
shot ico-96 96 96 "$site/favicon-96x96.png"
shot ico-48 48 48 "$tmp/48.png"
shot ico-32 32 32 "$tmp/32.png"

# favicon.ico holding the 32 and 48 px PNGs
node -e '
const fs = require("fs");
const pngs = process.argv.slice(1, 3).map(f => fs.readFileSync(f));
const head = Buffer.alloc(6 + 16 * pngs.length);
head.writeUInt16LE(0, 0); head.writeUInt16LE(1, 2); head.writeUInt16LE(pngs.length, 4);
let off = head.length;
pngs.forEach((p, i) => {
  const e = 6 + 16 * i, size = p.readUInt32BE(16);
  head[e] = size; head[e + 1] = size; head.writeUInt16LE(1, e + 4); head.writeUInt16LE(32, e + 6);
  head.writeUInt32LE(p.length, e + 8); head.writeUInt32LE(off, e + 12); off += p.length;
});
fs.writeFileSync(process.argv[3], Buffer.concat([head, ...pngs]));
' "$tmp/32.png" "$tmp/48.png" "$site/favicon.ico"
echo "rendered og.png, icons and favicon.ico into $site"
