#!/usr/bin/env sh
# TechSoe Sentinel - 1-Line macOS & Linux Installer
# Usage: curl -fsSL https://raw.githubusercontent.com/alpaenf/techsoe-sentinel/main/scripts/install.sh | sh

set -eu

REPO="alpaenf/techsoe-sentinel"
INSTALL_ROOT="${HOME}/.techsoe-sentinel"
BIN_DIR="${INSTALL_ROOT}/bin"

OS="$(uname -s)"
ARCH="$(uname -m)"

case "${OS}" in
  Linux)
    case "${ARCH}" in
      x86_64|amd64) TARGET="x86_64-unknown-linux-gnu" ;;
      aarch64|arm64) TARGET="aarch64-unknown-linux-gnu" ;;
      *) echo "Unsupported Linux architecture: ${ARCH}" >&2; exit 1 ;;
    esac
    ;;
  Darwin)
    case "${ARCH}" in
      x86_64) TARGET="x86_64-apple-darwin" ;;
      arm64) TARGET="aarch64-apple-darwin" ;;
      *) echo "Unsupported macOS architecture: ${ARCH}" >&2; exit 1 ;;
    esac
    ;;
  *)
    echo "Unsupported OS: ${OS}. For Windows, use install.ps1." >&2
    exit 1
    ;;
esac

echo ""
echo "  TECHSOE SENTINEL - Installer (${TARGET})"
echo "  A Security Product by TechSoe (https://techsoe.com)"
echo ""

echo "[1/4] Checking latest release..."
TAG="$(curl -fsSL "https://api.github.com/repos/${REPO}/releases/latest" | grep '"tag_name"' | head -n 1 | sed -E 's/.*"([^"]+)".*/\1/')"
if [ -z "${TAG}" ]; then
  echo "Failed to resolve latest release tag from GitHub." >&2
  exit 1
fi

ARCHIVE="techsoe-sentinel-${TAG}-${TARGET}.tar.gz"
URL="https://github.com/${REPO}/releases/download/${TAG}/${ARCHIVE}"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

echo "[2/4] Downloading ${ARCHIVE}..."
curl -fsSL "${URL}" -o "${TMP_DIR}/${ARCHIVE}"

echo "[3/4] Extracting to ${INSTALL_ROOT}..."
mkdir -p "${BIN_DIR}"
tar -xzf "${TMP_DIR}/${ARCHIVE}" -C "${TMP_DIR}"

STAGE_DIR="$(find "${TMP_DIR}" -maxdepth 1 -type d -name "techsoe-sentinel-*" | head -n 1)"
cp "${STAGE_DIR}/techsoe-sentinel" "${BIN_DIR}/techsoe-sentinel"
chmod +x "${BIN_DIR}/techsoe-sentinel"

for folder in rules integrations agents; do
  if [ -d "${STAGE_DIR}/${folder}" ]; then
    rm -rf "${INSTALL_ROOT:?}/${folder}"
    cp -R "${STAGE_DIR}/${folder}" "${INSTALL_ROOT}/${folder}"
  fi
done

echo "[4/4] Linking binary..."
if [ -d "${HOME}/.local/bin" ] || mkdir -p "${HOME}/.local/bin" 2>/dev/null; then
  ln -sf "${BIN_DIR}/techsoe-sentinel" "${HOME}/.local/bin/techsoe-sentinel"
fi

echo ""
echo "  TechSoe Sentinel ${TAG} installed to ${BIN_DIR}/techsoe-sentinel!"
case ":${PATH}:" in
  *":${BIN_DIR}:"*|*":${HOME}/.local/bin:"*)
    echo "  Try running right now:"
    echo "    techsoe-sentinel --version"
    echo "    techsoe-sentinel scan . --dashboard --open"
    ;;
  *)
    echo "  Add to your shell PATH (~/.bashrc or ~/.zshrc):"
    echo "    export PATH=\"${BIN_DIR}:\$PATH\""
    ;;
esac
echo ""
