#!/bin/sh
# Install agent-safe for the current user. It does not need administrator rights.
#
#   ./install.sh                  install the scanner, and put "agent-safe" on the PATH
#   ./install.sh --scanner-only   install the scanner only (for a pull request check)
#
# The scanner must match the SHA-256 below, or nothing is installed.
# To upgrade it: read its security advisories, choose a release that is at least 14 days old,
# change VERSION and all hashes here and in checker/scanner.sha256, run the tests, and write the change in CHANGELOG.md.
set -eu
VERSION=1.10.1
case "$(uname -s)-$(uname -m)" in
  Linux-x86_64)               ASSET=linux_x64    SUM=c174b42d7aa60caf58c0c3e555c0e4bed01fe6b0d99a412bce777b5af4ce913e ;;
  Linux-aarch64|Linux-arm64)  ASSET=linux_arm64  SUM=62a63199f9f61a6b5e5a6f58f048493db20fbc8c770014f4d903a4d97886e1bf ;;
  Darwin-arm64)               ASSET=darwin_arm64 SUM=ca91eb3b006f15478411f235b5e2712fb15cea74f6701ebadc2364efe0af1403 ;;
  Darwin-x86_64)              ASSET=darwin_x64   SUM=1ae2e3885d161918d8ad2e911e205e73f0d9ffba52c85b38126586c52d355ef4 ;;
  *) echo "STOP: this system is not supported. On Windows, use WSL2." >&2; exit 2 ;;
esac
here=$(cd "$(dirname "$0")" && pwd -P)
for need in git curl tar python3; do
  command -v "$need" >/dev/null || { echo "STOP: install $need first." >&2; exit 2; }
done
python3 -c 'import sys; sys.exit(sys.version_info < (3, 12))' || { echo "STOP: install Python 3.12 or newer first." >&2; exit 2; }

DEST="${AGENT_SAFE_HOME:-$HOME/.local/share/agent-safe}/bin"
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
FILE="betterleaks_${VERSION}_${ASSET}.tar.gz"
curl -sSfL -o "$TMP/$FILE" "https://github.com/betterleaks/betterleaks/releases/download/v$VERSION/$FILE"
if command -v sha256sum >/dev/null; then GOT=$(sha256sum "$TMP/$FILE"); else GOT=$(shasum -a 256 "$TMP/$FILE"); fi
[ "${GOT%% *}" = "$SUM" ] || { echo "STOP: the scanner does not have the correct hash. Nothing was installed." >&2; exit 2; }
tar xzf "$TMP/$FILE" -C "$TMP" betterleaks
mkdir -p "$DEST"
install -m 755 "$TMP/betterleaks" "$DEST/betterleaks"
echo "Installed the scanner Betterleaks $VERSION in $DEST"
[ "${1:-}" != "--scanner-only" ] || exit 0

mkdir -p "$HOME/.local/bin"
for name in agent-safe agent-safe-sync; do
  LINK="$HOME/.local/bin/$name"
  if [ -e "$LINK" ] && [ ! -L "$LINK" ]; then echo "STOP: $LINK exists, and it is not a link. Move it first." >&2; exit 2; fi
  ln -sfn "$here/$name" "$LINK"
  echo "Installed the command $name in $HOME/.local/bin"
done
case ":$PATH:" in *":$HOME/.local/bin:"*) ;; *) echo "Add this line to ~/.bashrc or ~/.zshrc, then open a new terminal:"; echo '  export PATH="$HOME/.local/bin:$PATH"' ;; esac
PATH="$HOME/.local/bin:$PATH" "$here/agent-safe" doctor
