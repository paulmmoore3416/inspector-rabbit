#!/usr/bin/env bash
# Run the onion-search crawler in isolated rootless Podman containers.
#
#   ./crawl.sh [crawl options]     e.g. ./crawl.sh --max-pages 300 --seed http://xxxx.onion/
#   ./crawl.sh --leak-test         prove the crawler container cannot reach the internet directly
#   ./crawl.sh --stop              stop the Tor container
#   ./crawl.sh --rebuild ...       rebuild both images first
#
# Isolation:
#   - the crawler sits on an --internal network with no internet route; Tor is
#     the only container on both that network and the outside one
#   - both containers: read-only root, all capabilities dropped,
#     no-new-privileges, memory and process limits, non-root users
#   - the crawler can write only the index folder, and nothing else of yours
#   - Tor's SOCKS port is never published to the host or the LAN
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
DATA="${IR_ONION_DIR:-$HOME/.local/share/inspector-rabbit/onion}"
NET=ir-onion-internal
TOR_IMG=localhost/ir-onion-tor:1
CRAWL_IMG=localhost/ir-onion-crawler:1
TOR_NAME=ir-onion-tor
HARDEN=(--read-only --cap-drop=all --security-opt=no-new-privileges --pids-limit=256)

command -v podman >/dev/null || { echo "podman is not installed" >&2; exit 2; }

if [[ "${1:-}" == "--stop" ]]; then podman rm -f "$TOR_NAME" >/dev/null 2>&1 || true; echo "stopped"; exit 0; fi
if [[ "${1:-}" == "--rebuild" ]]; then shift; podman rmi -f "$TOR_IMG" "$CRAWL_IMG" >/dev/null 2>&1 || true; fi

if ! podman image exists "$TOR_IMG"; then
    podman build -q -t "$TOR_IMG" -f "$HERE/Containerfile.tor" "$HERE" >&2
fi
if ! podman image exists "$CRAWL_IMG" || [[ "$HERE/../../src/modules/onion_engine.py" -nt "$HERE/.built" ]]; then
    ctx="$(mktemp -d)"; trap 'rm -rf "$ctx"' EXIT
    cp "$HERE/Containerfile.crawler" "$HERE/../../src/modules/onion_engine.py" "$ctx/"
    podman build -q -t "$CRAWL_IMG" -f "$ctx/Containerfile.crawler" "$ctx" >&2
    touch "$HERE/.built"
fi

podman network exists "$NET" || podman network create --internal "$NET" >/dev/null

if [[ "$(podman inspect -f '{{.State.Running}}' "$TOR_NAME" 2>/dev/null)" != "true" ]]; then
    podman rm -f "$TOR_NAME" >/dev/null 2>&1 || true
    podman run -d --name "$TOR_NAME" --network podman --network "$NET:alias=tor" \
        "${HARDEN[@]}" --memory=256m --tmpfs /var/lib/tor:rw,mode=0700,U \
        "$TOR_IMG" >/dev/null
    echo '{"type": "log", "message": "Started the Tor container; waiting for it to connect…"}'
fi

mkdir -p "$DATA" && chmod 700 "$DATA"
CRAWL_RUN=(podman run --rm --network "$NET" "${HARDEN[@]}" --memory=768m --cpus=2
           --userns=keep-id:uid=1000,gid=1000 --tmpfs /tmp:rw,size=64m -e IR_TOR_WAIT=180
           -v "$DATA:/data:rw")

if [[ "${1:-}" == "--leak-test" ]]; then
    "${CRAWL_RUN[@]}" --entrypoint python "$CRAWL_IMG" -I -c '
import socket, requests
for host in ("example.com", "1.1.1.1"):
    try:
        requests.get(f"http://{host}/", timeout=8); print(f"LEAK: reached {host} directly")
    except Exception as e: print(f"ok: {host} unreachable directly ({type(e).__name__})")
'
    exit 0
fi

exec "${CRAWL_RUN[@]}" "$CRAWL_IMG" crawl "$@"
