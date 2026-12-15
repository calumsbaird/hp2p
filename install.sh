#!/bin/sh
# Installs the latest hp2p build for Linux (x86_64 or aarch64, any distribution: the binary is
# static, so there's nothing else to install).
#
#   curl -fsSL https://dl.hp2p.csbaird.com/hp2p/install.sh | sh
#   curl -fsSL https://dl.hp2p.csbaird.com/hp2p/install.sh | sh -s -- pair
#   curl -fsSL https://dl.hp2p.csbaird.com/hp2p/install.sh | sh -s -- pair 42-maple-otter
#
# With `pair`, it also starts the daemon and shows a code (QR code, link and commands) for
# another device; with `pair CODE`, it joins the device that is showing that code.
#
# Set HP2P_INSTALL_DIR to choose where it goes (default ~/.local/bin), HP2P_VERSION to pick the
# build of one commit by its first 12 characters (default: the latest), HP2P_WORKER to use
# another Worker, and HP2P_NO_REPORTS=1 to send no error or connection reports. HP2P_DIST sets
# where builds are downloaded from.
set -eu

repo="calumsbaird/hp2p"
dist="${HP2P_DIST:-https://dl.hp2p.csbaird.com/hp2p}"
dir="${HP2P_INSTALL_DIR:-$HOME/.local/bin}"
worker="${HP2P_WORKER:-https://hp2p.csbaird.com}"

fail() { echo "hp2p: $*" >&2; exit 1; }

[ "$(uname -s)" = "Linux" ] || fail "only Linux binaries are published; on another system open $worker in a browser, or build from source: cargo install --git https://github.com/$repo hp2p --bin hp2p"
case "$(uname -m)" in
  x86_64 | amd64) arch=x86_64 ;;
  aarch64 | arm64 | armv8*) arch=aarch64 ;;
  *) fail "no binary for $(uname -m) yet; open $worker in a browser instead, or build from source: cargo install --git https://github.com/$repo hp2p --bin hp2p" ;;
esac
command -v curl >/dev/null || fail "needs curl"
command -v tar >/dev/null || fail "needs tar"

name="hp2p-$arch-linux.tar.gz"
base="$dist/${HP2P_VERSION:-latest}"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
echo "Downloading $base/$name"
curl -fsSL -o "$tmp/$name" "$base/$name"
curl -fsSL -o "$tmp/$name.sha256" "$base/$name.sha256"
if command -v sha256sum >/dev/null; then
  (cd "$tmp" && sha256sum -c "$name.sha256" >/dev/null) || fail "checksum mismatch"
elif command -v shasum >/dev/null; then
  (cd "$tmp" && shasum -a 256 -c "$name.sha256" >/dev/null) || fail "checksum mismatch"
else
  fail "needs sha256sum to check the download"
fi
tar -C "$tmp" -xzf "$tmp/$name"
mkdir -p "$dir"
install -m 0755 "$tmp/hp2p" "$dir/hp2p"
bin="$dir/hp2p"
echo "Installed $("$bin" --version) to $bin"
case ":$PATH:" in *":$dir:"*) cmd=hp2p ;; *) cmd="$bin"; echo "Add $dir to your PATH to run it as hp2p." ;; esac

# hp2p already running here: restart it on the build just installed (an old daemon may use
# Worker routes that are gone). A stale socket with nothing behind it starts nothing.
state="${HP2P_HOME:-${XDG_DATA_HOME:-$HOME/.local/share}/hp2p}"
if [ -S "$state/hp2p.sock" ] && [ "${1:-}" != "pair" ]; then
  "$bin" ping >/dev/null 2>&1 || true
fi

flags=""
if [ -n "${HP2P_NO_REPORTS:-}" ] && [ "${HP2P_NO_REPORTS}" != 0 ]; then flags="--no-reports"; fi

if [ "${1:-}" = "pair" ]; then
  # Start the daemon on this Worker (one already running is fine), then pair.
  "$bin" up --worker "$worker" $flags >/dev/null 2>&1 || "$bin" up >/dev/null
  shift
  exec "$bin" pair "$@" </dev/null
fi

echo
echo "Next:"
echo "  Start it:                        $cmd"
echo "  Pair a phone, browser or machine: $cmd pair"
echo "  Join a device showing a code:    $cmd pair CODE"
echo "  Start it at login:               $cmd install-service"
echo "  Check the connection:            $cmd doctor"
