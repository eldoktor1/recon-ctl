#!/usr/bin/env bash
# recon_v4_proxy.sh {start|stop|status}: the engine's own egress (docs/design_v4_engine.md, item 6).
#
# A second egress_policy_proxy instance on 127.0.0.1:8898, plus a unix-socket bridge that the
# --network none sandbox containers mount as their ONLY route out:
#   EGRESS_STRICT=1   an out-of-scope host is refused, not tunnelled (own APIs and OAST pass)
#   EGRESS_RECORD=1   every in-scope exchange -> ~/recon/v4/flows/<day>.jsonl under its task id
#   EGRESS_METHODS    GET, HEAD, OPTIONS, POST only; PUT/PATCH/DELETE never leave
# Program tag, headers, pacing and focus apply exactly as on the daemon's proxy. Same CA, so the
# sandbox image trusts it. Fails closed: no proxy, no bridge, no engine task.
set -uo pipefail
BASE_DIR="${BASE_DIR:-$HOME/recon}"
STATE_DIR="$BASE_DIR/state"
RUN="$BASE_DIR/v4/run"
PORT="${V4_PROXY_PORT:-8898}"
SOCK="$RUN/proxy.sock"
ADDON="$(cd "$(dirname "$0")/.." && pwd)/tools/egress_policy_proxy.py"
mkdir -p "$RUN" "$BASE_DIR/v4/flows"

alive() { [[ -s "$1" ]] && kill -0 "$(cat "$1")" 2>/dev/null; }

start() {
  [[ -f "$STATE_DIR/vpn_down" ]] && { echo "refusing: vpn_down is set"; return 1; }
  if ! alive "$RUN/proxy.pid"; then
    EGRESS_INSTANCE=v4 EGRESS_STRICT=1 EGRESS_RECORD=1 EGRESS_METHODS="${V4_METHODS:-GET,HEAD,OPTIONS,POST}" \
      setsid mitmdump -q --listen-host 127.0.0.1 -p "$PORT" --set confdir="$STATE_DIR/mitm" \
        --set ssl_insecure=true --set stream_large_bodies=8m --set proxyauth=any -s "$ADDON" \
        </dev/null >>"$BASE_DIR/logs/v4_proxy.log" 2>&1 &
    echo $! > "$RUN/proxy.pid"
  fi
  if ! alive "$RUN/bridge.pid"; then
    rm -f "$SOCK"
    setsid socat "UNIX-LISTEN:$SOCK,fork,mode=666" "TCP:127.0.0.1:$PORT" </dev/null >>"$BASE_DIR/logs/v4_proxy.log" 2>&1 &
    echo $! > "$RUN/bridge.pid"
  fi
  for _ in $(seq 1 20); do ss -ltn | grep -q "127.0.0.1:$PORT " && [[ -S "$SOCK" ]] && { echo "v4 proxy up on :$PORT, bridge $SOCK"; return 0; }; sleep 0.5; done
  echo "v4 proxy did not come up"; return 1
}

stop() {
  for p in bridge proxy; do alive "$RUN/$p.pid" && kill "$(cat "$RUN/$p.pid")" 2>/dev/null; rm -f "$RUN/$p.pid"; done
  rm -f "$SOCK"; echo "v4 proxy stopped"
}

status() {
  if alive "$RUN/proxy.pid" && alive "$RUN/bridge.pid" && [[ -S "$SOCK" ]]; then echo "up"; return 0; fi
  echo "down"; return 1
}

case "${1:-status}" in
  start) start ;; stop) stop ;; status) status ;;
  *) echo "usage: $0 {start|stop|status}"; exit 2 ;;
esac
