#!/usr/bin/env bash
# Build the PentAI sandbox + egress gateway images (§6).
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo "[build] sandbox image (pentai-sandbox:latest) …"
docker build -t pentai-sandbox:latest -f "$HERE/sandbox/Dockerfile" "$HERE/sandbox"

echo "[build] egress gateway image (pentai-gateway:latest) …"
docker build -t pentai-gateway:latest -f "$HERE/sandbox/gateway.Dockerfile" "$HERE/sandbox"

echo "[build] done."
