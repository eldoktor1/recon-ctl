#!/usr/bin/env bash
# Build the recon-v4 sandbox image: Go tools from the host's ~/go/bin plus the egress proxy's CA.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
CTX="$(mktemp -d /tmp/v4-sandbox-ctx.XXXXXX)"
trap 'rm -rf "$CTX"' EXIT
cp "$HERE/Dockerfile" "$HERE/entrypoint.sh" "$CTX/"
mkdir -p "$CTX/bin"
# The tools a worker reaches for. All static Go binaries, so they run in the slim image.
for t in httpx nuclei katana ffuf jsluice dalfox sourcemapper unfurl qsreplace gf nomore403 crlfuzz \
         hakrawler subjs urlfinder Gxss kxss interactsh-client gau waybackurls tlsx fingerprintx; do
  [[ -x "$HOME/go/bin/$t" ]] && cp "$HOME/go/bin/$t" "$CTX/bin/"
done
cp "$HOME/recon/state/mitm/mitmproxy-ca-cert.pem" "$CTX/recon-mitm-ca.crt"
docker build -q -t recon-v4-sandbox:latest "$CTX"
echo "built recon-v4-sandbox:latest with: $(ls "$CTX/bin" | tr '\n' ' ')"
