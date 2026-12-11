#!/bin/sh
# Installs the latest hp2p-node release for Linux (x86_64 or aarch64).
#   curl -fsSL https://raw.githubusercontent.com/calumsbaird/hp2p/main/install.sh | sh
# Set HP2P_INSTALL_DIR to choose where it goes (default ~/.local/bin),
# and HP2P_VERSION to pick a release tag such as v0.1.0 (default: latest).
set -eu

repo="calumsbaird/hp2p"
dir="${HP2P_INSTALL_DIR:-$HOME/.local/bin}"

[ "$(uname -s)" = "Linux" ] || { echo "hp2p-node: only Linux binaries are published; build from source elsewhere" >&2; exit 1; }
case "$(uname -m)" in
  x86_64 | amd64) arch=x86_64 ;;
  aarch64 | arm64) arch=aarch64 ;;
  *) echo "hp2p-node: no binary for $(uname -m); try: cargo install --git https://github.com/$repo hp2p --bin hp2p-node" >&2; exit 1 ;;
esac

name="hp2p-node-$arch-linux.tar.gz"
if [ -n "${HP2P_VERSION:-}" ]; then
  base="https://github.com/$repo/releases/download/$HP2P_VERSION"
else
  base="https://github.com/$repo/releases/latest/download"
fi

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
echo "Downloading $base/$name"
curl -fsSL -o "$tmp/$name" "$base/$name"
curl -fsSL -o "$tmp/$name.sha256" "$base/$name.sha256"
(cd "$tmp" && sha256sum -c "$name.sha256" >/dev/null) || { echo "hp2p-node: checksum mismatch" >&2; exit 1; }
tar -C "$tmp" -xzf "$tmp/$name"
mkdir -p "$dir"
install -m 0755 "$tmp/hp2p-node" "$dir/hp2p-node"
echo "Installed $("$dir/hp2p-node" --version) to $dir/hp2p-node"
case ":$PATH:" in *":$dir:"*) ;; *) echo "Add $dir to your PATH to run it as hp2p-node." ;; esac
