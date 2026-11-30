#!/bin/sh
# Publish registry:5000/demo-mal:1 for the Compose eval.
#
# The image is busybox plus two files that name npm flatmap-stream 0.1.1:
# a package-lock.json and node_modules/flatmap-stream/package.json. That
# package is MAL-2025-20690 (the event-stream backdoor). The files carry the
# name and version only, which is what the SBOM and the malicious-package
# check match. They do not contain the package's code.
set -eu

case "$(uname -m)" in
  x86_64) arch=Linux_x86_64 ;;
  aarch64|arm64) arch=Linux_arm64 ;;
  *) echo "unsupported architecture: $(uname -m)" >&2; exit 1 ;;
esac

wget -q -O /tmp/crane.tgz \
  "https://github.com/google/go-containerregistry/releases/download/v0.20.6/go-containerregistry_${arch}.tar.gz"
tar -C /usr/local/bin -xzf /tmp/crane.tgz crane

mkdir -p /work/app/node_modules/flatmap-stream
cat > /work/app/package-lock.json << 'EOF'
{
  "name": "demo-mal",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "requires": true,
  "packages": {
    "": {
      "name": "demo-mal",
      "version": "1.0.0"
    },
    "node_modules/flatmap-stream": {
      "version": "0.1.1"
    }
  }
}
EOF
printf '%s\n' '{"name":"flatmap-stream","version":"0.1.1"}' \
  > /work/app/node_modules/flatmap-stream/package.json
tar -C /work -cf /tmp/layer.tar app

crane mutate --insecure --platform linux/amd64 \
  public.ecr.aws/docker/library/busybox:1.36.1 \
  --append /tmp/layer.tar \
  -t registry:5000/demo-mal:1
