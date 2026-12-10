#!/usr/bin/env bash
# Agentify — One-Line Remote Bootstrap Wrapper (Ubuntu / Debian)
# Downloads the repository to a clean temporary directory and delegates to scripts/install.sh,
# which ALWAYS enforces explicit human consent via /dev/tty before modifying the server.

set -euo pipefail

REPO_URL="${AGENTIFY_REPO_URL:-https://github.com/Andiansyah23/agentify.git}"
REPO_REF="${AGENTIFY_REF:-main}"
TMP_DIR=""

cleanup() {
  if [[ -n "${TMP_DIR}" && -d "${TMP_DIR}" ]]; then
    rm -rf "${TMP_DIR}"
  fi
}
trap cleanup EXIT

if [[ "${REPO_URL}" != https://* ]]; then
  echo "[ERROR] AGENTIFY_REPO_URL harus menggunakan HTTPS demi keamanan transport." >&2
  exit 2
fi

command -v git >/dev/null 2>&1 || {
  echo "[ERROR] git diperlukan untuk bootstrap. Pasang dengan: sudo apt-get update && sudo apt-get install -y git" >&2
  exit 1
}

TMP_DIR="$(mktemp -d /tmp/agentify.XXXXXX)"
echo "[agentify] Mengunduh ${REPO_URL} (ref: ${REPO_REF}) ke ${TMP_DIR}..."
git clone --depth 1 --branch "${REPO_REF}" "${REPO_URL}" "${TMP_DIR}/repo"

echo "[agentify] Menjalankan scripts/install.sh (persetujuan manusia tetap wajib)..."
exec bash "${TMP_DIR}/repo/scripts/install.sh" "$@"
