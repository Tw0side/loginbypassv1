#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

# Downloads the cloudflared binary for the current OS/arch into ./cloudflared.
# Only needed for the optional public tunnel; the lab itself runs without it.

case "$(uname -s)" in
  Linux) os="linux" ;;
  Darwin) os="darwin" ;;
  *)
    echo "Unsupported OS: $(uname -s). Install cloudflared manually from" >&2
    echo "https://github.com/cloudflare/cloudflared/releases and place it at bin/cloudflared." >&2
    exit 1
    ;;
esac

case "$(uname -m)" in
  x86_64|amd64) arch="amd64" ;;
  arm64|aarch64) arch="arm64" ;;
  *)
    echo "Unsupported architecture: $(uname -m)." >&2
    echo "Install cloudflared manually from https://github.com/cloudflare/cloudflared/releases" >&2
    exit 1
    ;;
esac

base="https://github.com/cloudflare/cloudflared/releases/latest/download"

if [ "$os" = "darwin" ]; then
  url="${base}/cloudflared-darwin-${arch}.tgz"
  tmp="$(mktemp -d)"
  trap 'rm -rf "$tmp"' EXIT
  echo "Downloading ${url}"
  curl -fL --retry 3 -o "${tmp}/cloudflared.tgz" "$url"
  tar -xzf "${tmp}/cloudflared.tgz" -C "$tmp"
  install -m 0755 "${tmp}/cloudflared" ./cloudflared
else
  url="${base}/cloudflared-linux-${arch}"
  echo "Downloading ${url}"
  curl -fL --retry 3 -o ./cloudflared.part "$url"
  chmod +x ./cloudflared.part
  mv ./cloudflared.part ./cloudflared
fi

echo "Installed $(pwd)/cloudflared"
./cloudflared --version
