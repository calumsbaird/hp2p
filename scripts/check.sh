#!/usr/bin/env bash
# The checks to run before merging, on your own machine. CI runs only a cheap subset; this is
# the gate.
#
#   scripts/check.sh              quick (about a minute warm): Rust library tests, the Worker
#                                 tests against a local wrangler dev, the download server, and
#                                 the site build when site/ or worker/public changed
#   scripts/check.sh nat [words]  the NAT suite (test/nat, needs sudo); words pick tests by name
#   scripts/check.sh all          both
#
# Run `scripts/check.sh setup` once on a fresh machine (Debian/Ubuntu): it installs what the
# NAT suite needs. Logs go to target/check/.
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=$PWD
LOG=$ROOT/target/check
mkdir -p "$LOG"
NDC_ROOT=${NDC_ROOT:-$HOME/.cache/hp2p-ndc}
BASE=${CHECK_BASE:-origin/main}

step() { printf '\n== %s\n' "$*"; }
took() { printf '   %s in %ss\n' "$1" "$(( SECONDS - $2 ))"; }

setup() {
  step "setup"
  sudo apt-get update -q
  sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -q iproute2 iptables conntrack coturn
  sudo systemctl disable --now coturn 2>/dev/null || true
  rustup target add wasm32-unknown-unknown
  command -v wasm-bindgen >/dev/null && wasm-bindgen --version | grep -q 0.2.130 \
    || cargo install --locked wasm-bindgen-cli --version 0.2.130
  (cd worker && npm ci)
  mkdir -p "$NDC_ROOT"
  [ -d "$NDC_ROOT/node_modules/node-datachannel" ] \
    || (cd "$NDC_ROOT" && { [ -f package.json ] || npm init -y >/dev/null; } && npm install node-datachannel)
}

# Starts a wrangler dev in the background, in a process group of its own so that stopping it
# stops workerd too (killing npm alone leaves workerd holding the port).
PIDS=()
cleanup() {
  for p in "${PIDS[@]}"; do kill -- "-$p" 2>/dev/null || true; done
  for p in "${PIDS[@]}"; do while kill -0 -- "-$p" 2>/dev/null; do sleep 0.2; done; done
}
trap cleanup EXIT
serve() { # name port npm-script
  (cd worker && exec setsid npm run -s "$3") >"$LOG/$1.log" 2>&1 &
  PIDS+=($!)
  for _ in $(seq 120); do
    curl -s -o /dev/null "http://127.0.0.1:$2/" && return 0
    sleep 0.5
  done
  echo "$1 didn't start; see $LOG/$1.log"; return 1
}

quick() {
  local t
  [ -d worker/node_modules ] || (cd worker && npm ci)

  step "Rust library tests"; t=$SECONDS
  cargo test --locked -q -p hp2p --lib
  took "Rust" $t

  step "Worker tests (wrangler dev, telemetry on)"; t=$SECONDS
  serve worker 8787 dev:test
  serve reader 8790 reader:test
  (cd worker && node test/worker.test.mjs)
  cleanup; PIDS=()
  took "Worker" $t

  step "Download server and install.sh"; t=$SECONDS
  node dist/test.mjs
  took "dist" $t

  # worker/public/pkg is the wasm build, not the site: scripts/build-web.sh owns it.
  local site=(site worker/public INTENT.md ROADMAP.md ':!worker/public/pkg')
  if ! git diff --quiet "$BASE" -- "${site[@]}" 2>/dev/null \
     || [ -n "$(git status --porcelain -- "${site[@]}")" ]; then
    step "Site build matches worker/public"; t=$SECONDS
    (cd site && { [ -d node_modules ] || npm ci; } && npm run -s build)
    git diff --exit-code --stat -- worker/public ':!worker/public/pkg' \
      || { echo "worker/public changed: commit the rebuilt site"; exit 1; }
    took "site" $t
  else
    step "Site: no change since $BASE, skipped"
  fi
}

nat() {
  local t=$SECONDS
  step "NAT suite ${*:-(every test)}"
  cargo build --release --locked -q --bin hp2p-node
  # build-web.sh also rewrites the committed web package; put it back if it was clean.
  local clean=; git diff --quiet -- worker/public/pkg && clean=1
  scripts/build-web.sh --node >/dev/null
  [ -z "$clean" ] || git checkout -q -- worker/public/pkg
  sudo env "PATH=$PATH" NDC_ROOT="$NDC_ROOT" python3 test/nat/nat.py "$@"
  took "NAT" $t
}

case "${1:-quick}" in
  setup) setup ;;
  quick) quick ;;
  nat) shift; nat "$@" ;;
  all) quick; nat ;;
  *) sed -n '2,13p' "$0"; exit 2 ;;
esac
printf '\nAll checks passed.\n'
