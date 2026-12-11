#!/usr/bin/env bash
# Runs the HP2P route grid across network scenarios and collects each joiner's
# connection report. Needs: `bash net.sh up`, coturn, strict-proxy.py and
# `wrangler dev --ip 0.0.0.0` running (see README), plus built binaries.
#
# env: BIN (hp2p-node), PKG (scripts/build-web.sh --node output), NDC_ROOT, SECS, OUT, ONLY
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/.." && pwd)
BIN=${BIN:-$ROOT/target/release/hp2p-node}
PKG=${PKG:-$ROOT/target/pkg-node}
SECS=${SECS:-20}
OUT=${OUT:-$HERE/results}
W=http://203.0.113.1:8787
PROXY=http://203.0.113.1:3128
# The bench is a closed network: drop this machine's own proxy settings.
NOENV="env -u HTTP_PROXY -u HTTPS_PROXY -u http_proxy -u https_proxy -u ALL_PROXY -u all_proxy -u NO_PROXY -u no_proxy"
mkdir -p "$OUT"

# name | profile A (host) | profile B (joiner) | joiner kind | joiner flags
SCENARIOS=(
  "open|open|open|binary|"
  "symmetric-nat|symmetric|symmetric|binary|"
  "udp-blocked|open|udp-blocked|binary|"
  "tcp-only|open|tcp-only|binary|"
  "strict-proxy|open|proxy-only|binary|--proxy $PROXY"
  "no-webrtc|open|open|binary|--no-webrtc"
  "browser-open|open|open|browser|"
  "browser-symmetric-nat|symmetric|symmetric|browser|"
  "browser-udp-blocked|open|udp-blocked|browser|"
)

run() {
  IFS='|' read -r name pa pb kind flags <<<"$1"
  bash "$HERE/net.sh" profile a "$pa"
  bash "$HERE/net.sh" profile b "$pb"
  ip netns exec hp2p-cli-a $NOENV "$BIN" host --worker $W </dev/null >"$OUT/$name.host.log" 2>&1 &
  local hp=$!
  local code=""
  for _ in $(seq 50); do
    code=$(grep -m1 '^CODE' "$OUT/$name.host.log" | awk '{print $2}')
    [ -n "$code" ] && break
    sleep 0.1
  done
  if [ "$kind" = binary ]; then
    timeout $((SECS + 30)) ip netns exec hp2p-cli-b $NOENV "$BIN" join "$code" --worker $W --secs "$SECS" $flags \
      >"$OUT/$name.join.out" 2>"$OUT/$name.join.log"
  else
    timeout $((SECS + 30)) ip netns exec hp2p-cli-b $NOENV node "$ROOT/test/browser-in-node.mjs" \
      "$PKG" $W join "$code" "$SECS" $flags >"$OUT/$name.join.out" 2>"$OUT/$name.join.log"
  fi
  kill $hp 2>/dev/null; wait $hp 2>/dev/null
  local res; res=$(grep -m1 '^RESULT' "$OUT/$name.join.out" || echo "RESULT none")
  echo "$name ${res#RESULT }" | tee -a "$OUT/grid.txt"
}

: >"$OUT/grid.txt"
for s in "${SCENARIOS[@]}"; do
  if [ -n "${ONLY:-}" ] && [[ "$s" != "$ONLY|"* ]]; then continue; fi
  run "$s"
done
bash "$HERE/net.sh" profile a open
bash "$HERE/net.sh" profile b open
# Server-side view of the same runs (metadata only).
curl -s --noproxy '*' -H 'Authorization: Bearer dev-only-token' $W/admin/telemetry >"$OUT/telemetry.json"
python3 "$HERE/summarise.py" "$OUT"
