#!/usr/bin/env bash
# Copyright (c) 2026 Paul Moore. All rights reserved.
# Proprietary and confidential. Unauthorised copying, use or distribution is prohibited.
# Start the local SearXNG instance used by Inspector Rabbit.
set -euo pipefail
cd "$(dirname "$0")"
if [[ ! -f .env ]]; then
  umask 077
  echo "SEARXNG_SECRET=$(openssl rand -hex 32)" > .env
  echo "Generated .env with a new SearXNG secret."
fi
if command -v docker >/dev/null && docker info >/dev/null 2>&1; then
  docker compose up -d
elif command -v podman >/dev/null; then
  # plain podman run: works rootless without a podman socket / compose provider
  set -a; source .env; set +a
  podman rm -f inspector-rabbit-searxng >/dev/null 2>&1 || true
  podman run -d --name inspector-rabbit-searxng --restart unless-stopped \
    -p 127.0.0.1:8888:8080 \
    -v "$PWD/settings.yml:/etc/searxng/settings.yml:ro,Z" \
    -e SEARXNG_BASE_URL=http://127.0.0.1:8888/ -e SEARXNG_SECRET="$SEARXNG_SECRET" \
    --cap-drop ALL --cap-add CHOWN --cap-add SETGID --cap-add SETUID \
    docker.io/searxng/searxng:latest
else
  echo "Install Docker or Podman first." >&2; exit 1
fi
echo "Waiting for SearXNG on http://127.0.0.1:8888 ..."
for _ in $(seq 1 30); do
  if curl -fsS "http://127.0.0.1:8888/search?q=test&format=json" -o /dev/null 2>/dev/null; then
    echo "SearXNG is up. In Inspector Rabbit: Settings → Dorks Engine → SearXNG URL = http://127.0.0.1:8888"
    exit 0
  fi
  sleep 2
done
echo "SearXNG did not answer yet — check: docker/podman logs inspector-rabbit-searxng" >&2
exit 1
