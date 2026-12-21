#!/usr/bin/env bash
set -euo pipefail

# Install a release build of mcproxy from GitHub releases (linux/darwin, amd64/arm64).
# Usage: curl -fsSL …/install.sh | bash

REPO="${MCPROXY_REPO:-aayushhzz/mcproxy}"
VERSION="${MCPROXY_VERSION:-latest}"
INSTALL_DIR="${INSTALL_DIR:-$HOME/.local/bin}"

os="$(uname -s | tr '[:upper:]' '[:lower:]')"
arch="$(uname -m)"
case "$arch" in
  x86_64) arch="x86_64" ;;
  arm64|aarch64) arch="aarch64" ;;
  *)
    echo "unsupported arch: $arch" >&2
    exit 1
    ;;
esac

tmpdir="$(mktemp -d)"
trap 'rm -rf "$tmpdir"' EXIT

if [ "$VERSION" = "latest" ]; then
  url="https://github.com/${REPO}/releases/latest/download/mcproxy-${os}-${arch}.tar.gz"
else
  url="https://github.com/${REPO}/releases/download/v${VERSION}/mcproxy-${os}-${arch}.tar.gz"
fi

echo "downloading $url"
curl -fsSL "$url" -o "$tmpdir/mcproxy.tgz"
tar -xzf "$tmpdir/mcproxy.tgz" -C "$tmpdir"
mkdir -p "$INSTALL_DIR"
install -m 0755 "$tmpdir/mcproxy" "$INSTALL_DIR/mcproxy"
echo "installed $INSTALL_DIR/mcproxy"