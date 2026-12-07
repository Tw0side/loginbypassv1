#!/usr/bin/env bash
if pgrep -f "[c]loudflared tunnel" >/dev/null; then
  pkill -f "[c]loudflared tunnel"
  echo "tunnel stopped"
else
  echo "tunnel not running"
fi

if pgrep -f "^python3 app\.py$" >/dev/null; then
  pkill -f "^python3 app\.py$"
  echo "app stopped"
else
  echo "app not running"
fi

if command -v docker >/dev/null 2>&1 && docker ps -a --format '{{.Names}}' | grep -qx "login-lab"; then
  docker rm -f login-lab >/dev/null
  echo "container removed"
else
  echo "container not running"
fi
