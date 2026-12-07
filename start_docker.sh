#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

IMAGE="login-lab"
NAME="login-lab"
PORT="5000"
CLOUDFLARED="./bin/cloudflared"

if ! command -v docker >/dev/null 2>&1; then
  echo "ERROR: docker not found"
  exit 1
fi

# Stop any stale tunnel/container from a previous run.
pkill -f "[c]loudflared tunnel" 2>/dev/null || true
if docker ps -a --format '{{.Names}}' | grep -qx "$NAME"; then
  docker rm -f "$NAME" >/dev/null
fi

echo "Building $IMAGE..."
docker build -t "$IMAGE" .

echo "Starting container..."
docker run -d --rm --name "$NAME" -p "${PORT}:5000" "$IMAGE" >/dev/null

code=""
for _ in $(seq 1 30); do
  code=$(curl -s -o /dev/null -m 2 -w "%{http_code}" "http://127.0.0.1:${PORT}/health" || true)
  [ "$code" = "200" ] && break
  sleep 1
done

if [ "$code" != "200" ]; then
  echo "ERROR: app did not start. Container logs:"
  docker logs "$NAME" 2>&1 | tail -30
  exit 1
fi

if [ "${NO_TUNNEL:-0}" = "1" ]; then
  echo "Local:  http://localhost:${PORT}/"
  echo "(NO_TUNNEL=1: public tunnel not started)"
  exit 0
fi

if [ ! -x "$CLOUDFLARED" ]; then
  echo "cloudflared not found; downloading it..."
  ./bin/get_cloudflared.sh
fi

: > /tmp/cloudflared.log
setsid "$CLOUDFLARED" tunnel --url "http://localhost:${PORT}" \
  --no-autoupdate --protocol http2 \
  > /tmp/cloudflared.log 2>&1 < /dev/null &

url=""
for _ in $(seq 1 40); do
  url=$(grep -Eo "https://[a-z0-9-]+\.trycloudflare\.com" /tmp/cloudflared.log | head -1 || true)
  [ -n "$url" ] && break
  sleep 1
done

if [ -z "$url" ]; then
  echo "ERROR: no tunnel URL. See /tmp/cloudflared.log"
  exit 1
fi

pcode=""
for _ in $(seq 1 30); do
  pcode=$(curl -s -o /dev/null -m 5 -w "%{http_code}" "$url/health" || true)
  [ "$pcode" = "200" ] && break
  sleep 2
done

echo "Local:  http://localhost:${PORT}/"
echo "Public: $url"
echo "Health: $pcode"
if [ "$pcode" != "200" ]; then
  echo "WARNING: public health returned '$pcode' (DNS may need a few seconds)."
fi
