#!/usr/bin/env bash
# Ethical Server-Agent — Interactive Uninstaller (preserves audit logs & backups by default)

set -euo pipefail

APP_USER="server-agent"
INSTALL_DIR="/opt/ethical-server-agent"
CONFIG_DIR="/etc/ethical-server-agent"
STATE_DIR="/var/lib/ethical-server-agent"
LOG_DIR="/var/log/ethical-server-agent"
BACKUP_DIR="/var/backups/ethical-server-agent"

if [[ "${EUID}" -ne 0 ]]; then
  echo "[ERROR] Jalankan uninstaller dengan sudo: sudo bash scripts/uninstall.sh" >&2
  exit 1
fi

confirm() {
  local prompt="$1"
  local reply=""
  printf "%s [y/N]: " "${prompt}"
  IFS= read -r reply || true
  [[ "${reply}" == "y" || "${reply}" == "Y" ]]
}

echo "Ethical Server-Agent Uninstaller"
echo "Audit logs (${LOG_DIR}) dan backups (${BACKUP_DIR}) dipertahankan secara default."

if confirm "Hapus kode aplikasi (${INSTALL_DIR}) dan symlink /usr/local/bin/server-agent-approve?"; then
  rm -rf "${INSTALL_DIR}"
  rm -f /usr/local/bin/server-agent-approve
  echo "[OK] Kode aplikasi dihapus."
fi

if confirm "Hapus konfigurasi policy (${CONFIG_DIR}) dan antrean state (${STATE_DIR})?"; then
  rm -rf "${CONFIG_DIR}" "${STATE_DIR}"
  echo "[OK] Policy & state dihapus."
fi

if id -u "${APP_USER}" >/dev/null 2>&1; then
  if confirm "Hapus user '${APP_USER}' (termasuk ~/.ssh/authorized_keys miliknya)?"; then
    userdel -r "${APP_USER}" 2>/dev/null || userdel "${APP_USER}"
    echo "[OK] User '${APP_USER}' dihapus."
  fi
fi

echo "Selesai. Audit log tetap tersimpan di ${LOG_DIR} dan backup di ${BACKUP_DIR}."
