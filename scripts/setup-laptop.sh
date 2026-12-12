#!/usr/bin/env bash
# Agentify One-Line Laptop Setup (macOS / Linux)
# Configures SSH key, ~/.ssh/config, and MCP client configs (Codex CLI, Antigravity, OpenCode)
# with backups and zero manual JSON/TOML editing.

set -euo pipefail

SERVER_HOST="${AGENTIFY_SERVER_HOST:-}"
SERVER_NAME="${AGENTIFY_NAME:-}"
EXPLICIT_ALIAS="${AGENTIFY_ALIAS:-}"
ALIAS=""
REMOTE_USER="agentify"
CLIENTS="${AGENTIFY_CLIENTS:-auto}"
HOME_DIR="${HOME}"
USE_EXISTING_KEY=0
NEW_KEY=0
DRY_RUN="${AGENTIFY_DRY_RUN:-0}"
SKIP_PING="${AGENTIFY_SKIP_PING:-0}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --server)
      SERVER_HOST="$2"
      shift 2
      ;;
    --name)
      SERVER_NAME="$2"
      shift 2
      ;;
    --alias)
      EXPLICIT_ALIAS="$2"
      shift 2
      ;;
    --clients)
      CLIENTS="$2"
      shift 2
      ;;
    --home-dir)
      HOME_DIR="$2"
      shift 2
      ;;
    --use-existing-key)
      USE_EXISTING_KEY=1
      shift
      ;;
    --new-key)
      NEW_KEY=1
      shift
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    --skip-ping)
      SKIP_PING=1
      shift
      ;;
    -h|--help)
      cat <<'EOF'
Agentify Laptop Setup (macOS / Linux)

Usage:
  bash scripts/setup-laptop.sh [--server <ip_or_host>] [--name <label>] [--clients auto|all|codex,antigravity,opencode] [--dry-run]
EOF
      exit 0
      ;;
    *)
      echo "[ERROR] Unknown option: $1" >&2
      exit 2
      ;;
  esac
done

echo ""
echo "========================================================================"
echo "  AGENTIFY — SETUP OTOMATIS LAPTOP (MACOS / LINUX)"
echo "========================================================================"

if [[ -z "${SERVER_HOST}" && -r /dev/tty ]]; then
  printf "Masukkan IP / Domain / Tailscale IP server Ubuntu/Debian kamu: " > /dev/tty
  IFS= read -r SERVER_HOST < /dev/tty
fi
[[ -n "${SERVER_HOST}" ]] || { echo "[ERROR] --server wajib diisi." >&2; exit 2; }

if [[ -z "${SERVER_NAME}" && -z "${EXPLICIT_ALIAS}" && "${DRY_RUN}" -eq 0 && -r /dev/tty ]]; then
  printf "Nama label server (kosongkan untuk default 'agentify', contoh: prod / vps2 / staging): " > /dev/tty
  IFS= read -r SERVER_NAME < /dev/tty || true
fi

if [[ -n "${SERVER_NAME}" ]]; then
  CLEAN_NAME="$(printf '%s' "${SERVER_NAME}" | tr '[:upper:]' '[:lower:]' | sed -E 's/[^a-z0-9_-]+/-/g; s/^-+//; s/-+$//')"
  [[ -n "${CLEAN_NAME}" ]] || { echo "[ERROR] --name tidak valid. Gunakan huruf/angka (contoh: prod, vps2, staging)." >&2; exit 2; }
  if [[ "${CLEAN_NAME}" == agentify-* ]]; then
    MCP_NAME="${CLEAN_NAME}"
  else
    MCP_NAME="agentify-${CLEAN_NAME}"
  fi
  ALIAS="${EXPLICIT_ALIAS:-${MCP_NAME}}"
else
  MCP_NAME="agentify"
  ALIAS="${EXPLICIT_ALIAS:-agentify-server}"
fi

command -v python3 >/dev/null 2>&1 || { echo "[ERROR] python3 diperlukan di laptop untuk menulis config JSON/TOML dengan aman." >&2; exit 1; }

SSH_DIR="${HOME_DIR}/.ssh"
DEDICATED_KEY="${SSH_DIR}/id_ed25519_agentify"
SELECTED_KEY="${DEDICATED_KEY}"

EXISTING_KEY=""
for cand in "${DEDICATED_KEY}" "${SSH_DIR}/id_ed25519" "${SSH_DIR}/id_rsa"; do
  if [[ -f "${cand}" ]]; then
    EXISTING_KEY="${cand}"
    break
  fi
done

if [[ "${NEW_KEY}" -eq 1 ]]; then
  SELECTED_KEY="${DEDICATED_KEY}"
elif [[ "${USE_EXISTING_KEY}" -eq 1 ]]; then
  [[ -n "${EXISTING_KEY}" ]] || { echo "[ERROR] Tidak ditemukan SSH key di ${SSH_DIR}." >&2; exit 1; }
  SELECTED_KEY="${EXISTING_KEY}"
elif [[ -f "${DEDICATED_KEY}" ]]; then
  SELECTED_KEY="${DEDICATED_KEY}"
  echo "[agentify] Menggunakan key Agentify yang sudah ada: ${SELECTED_KEY}"
elif [[ -n "${EXISTING_KEY}" ]]; then
  if [[ "${DRY_RUN}" -eq 1 || ! -r /dev/tty ]]; then
    SELECTED_KEY="${EXISTING_KEY}"
  else
    echo "Ditemukan SSH key yang sudah ada: ${EXISTING_KEY}"
    printf "Pakai key ini [1] (cocok jika server auto-detect) atau buat key khusus baru [2]? (Default: 1): " > /dev/tty
    IFS= read -r choice < /dev/tty || true
    if [[ "${choice}" == "2" ]]; then
      SELECTED_KEY="${DEDICATED_KEY}"
    else
      SELECTED_KEY="${EXISTING_KEY}"
    fi
  fi
fi

if [[ ! -f "${SELECTED_KEY}" ]]; then
  if [[ "${DRY_RUN}" -eq 1 ]]; then
    echo "[dry-run] Akan membuat SSH key baru: ${SELECTED_KEY}"
  else
    mkdir -p "${SSH_DIR}"
    chmod 700 "${SSH_DIR}"
    ssh-keygen -t ed25519 -f "${SELECTED_KEY}" -N "" -C "agentify" -q
    echo "[agentify] SSH key baru dibuat: ${SELECTED_KEY}"
  fi
fi

PUBKEY_TEXT=""
if [[ -f "${SELECTED_KEY}.pub" ]]; then
  PUBKEY_TEXT="$(tr -d '\r\n' < "${SELECTED_KEY}.pub")"
fi

python3 - "${HOME_DIR}" "${SERVER_HOST}" "${ALIAS}" "${REMOTE_USER}" "${SELECTED_KEY}" "${CLIENTS}" "${DRY_RUN}" "${MCP_NAME}" <<'PYEOF'
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import shutil
import sys

home = Path(sys.argv[1])
server_host = sys.argv[2]
alias = sys.argv[3]
remote_user = sys.argv[4]
key_path = sys.argv[5]
clients_arg = sys.argv[6]
dry_run = sys.argv[7] == "1"
mcp_name = sys.argv[8]


def backup_file(p: Path) -> None:
    if p.exists():
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        bak = Path(f"{p}.bak.{stamp}")
        shutil.copy2(p, bak)
        print(f"[agentify] Backup disimpan: {bak}")


# 1. Update ~/.ssh/config
ssh_cfg = home / ".ssh" / "config"
host_block = (
    f"Host {alias}\n"
    f"    HostName {server_host}\n"
    f"    User {remote_user}\n"
    f'    IdentityFile "{key_path}"\n'
    f"    IdentitiesOnly yes\n"
    f"    ServerAliveInterval 30\n"
)
if dry_run:
    print(f"[dry-run] Akan memperbarui Host '{alias}' di {ssh_cfg}")
else:
    ssh_cfg.parent.mkdir(parents=True, exist_ok=True)
    existing = ssh_cfg.read_text(encoding="utf-8") if ssh_cfg.exists() else ""
    backup_file(ssh_cfg)
    pat = re.compile(rf"(?ms)^Host\s+{re.escape(alias)}\s*\r?\n(?:[ \t]+.*\r?\n?)*")
    if pat.search(existing):
        updated = pat.sub(host_block, existing, count=1)
    else:
        sep = "\n\n" if existing and not existing.endswith("\n") else ("\n" if existing else "")
        updated = existing + sep + host_block
    ssh_cfg.write_text(updated, encoding="utf-8")
    ssh_cfg.chmod(0o600)
    print(f"[agentify] SSH config diperbarui: {ssh_cfg}")

# 2. Determine client targets
codex_dir = home / ".codex"
ag_dir = home / ".gemini" / "antigravity"
oc_dir = home / ".config" / "opencode"

if clients_arg == "all":
    targets = ["codex", "antigravity", "opencode"]
elif clients_arg == "auto":
    targets = []
    if codex_dir.exists():
        targets.append("codex")
    if ag_dir.exists():
        targets.append("antigravity")
    if oc_dir.exists():
        targets.append("opencode")
    if not targets:
        targets = ["codex"]
else:
    targets = [c.strip().lower() for c in clients_arg.split(",") if c.strip()]

for client in targets:
    if client == "codex":
        toml_path = codex_dir / "config.toml"
        block = (
            f"[mcp_servers.{mcp_name}]\n"
            'command = "ssh"\n'
            f'args = ["-T", "-o", "BatchMode=yes", "{alias}"]\n'
        )
        if dry_run:
            print(f"[dry-run] Akan mendaftarkan [mcp_servers.{mcp_name}] di {toml_path}")
        else:
            toml_path.parent.mkdir(parents=True, exist_ok=True)
            existing = toml_path.read_text(encoding="utf-8") if toml_path.exists() else ""
            backup_file(toml_path)
            pat = re.compile(rf"(?ms)^\[mcp_servers\.{re.escape(mcp_name)}\]\s*\r?\n(?:(?!\[).*\r?\n?)*")
            if pat.search(existing):
                updated = pat.sub(block, existing, count=1)
            else:
                sep = "\n\n" if existing and not existing.endswith("\n") else ("\n" if existing else "")
                updated = existing + sep + block
            toml_path.write_text(updated, encoding="utf-8")
            print(f"[agentify] Codex CLI dikonfigurasi ({mcp_name}): {toml_path}")

    elif client == "antigravity":
        ag_path = ag_dir / "mcp_config.json"
        if dry_run:
            print(f"[dry-run] Akan mendaftarkan mcpServers.{mcp_name} di {ag_path}")
        else:
            ag_path.parent.mkdir(parents=True, exist_ok=True)
            data = json.loads(ag_path.read_text(encoding="utf-8")) if ag_path.exists() and ag_path.read_text(encoding="utf-8").strip() else {}
            backup_file(ag_path)
            data.setdefault("mcpServers", {})
            data["mcpServers"][mcp_name] = {
                "command": "ssh",
                "args": ["-T", "-o", "BatchMode=yes", alias],
            }
            ag_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
            print(f"[agentify] Antigravity dikonfigurasi ({mcp_name}): {ag_path}")

    elif client == "opencode":
        oc_path = oc_dir / "opencode.json"
        if dry_run:
            print(f"[dry-run] Akan mendaftarkan mcp.{mcp_name} di {oc_path}")
        else:
            oc_path.parent.mkdir(parents=True, exist_ok=True)
            data = json.loads(oc_path.read_text(encoding="utf-8")) if oc_path.exists() and oc_path.read_text(encoding="utf-8").strip() else {}
            backup_file(oc_path)
            data.setdefault("mcp", {})
            data["mcp"][mcp_name] = {
                "type": "local",
                "command": ["ssh", "-T", "-o", "BatchMode=yes", alias],
                "enabled": True,
            }
            oc_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
            print(f"[agentify] OpenCode dikonfigurasi ({mcp_name}): {oc_path}")
    else:
        print(f"[WARN] Client '{client}' tidak dikenal.", file=sys.stderr)
PYEOF

PING_OK=0
if [[ "${DRY_RUN}" -eq 0 && "${SKIP_PING}" -eq 0 ]]; then
  echo "[agentify] Menguji koneksi SSH MCP ke '${ALIAS}'..."
  if PING_OUT="$(printf '{"jsonrpc":"2.0","id":1,"method":"ping"}\n' | ssh -T -o StrictHostKeyChecking=accept-new -o BatchMode=yes -o ConnectTimeout=8 "${ALIAS}" 2>/dev/null)" && [[ "${PING_OUT}" == *'"result"'* ]]; then
    PING_OK=1
    echo "[OK] Koneksi MCP ke server '${ALIAS}' berhasil!"
  else
    echo "[INFO] Server belum merespons MCP ping (mungkin Agentify belum di-install di server atau key ini belum didaftarkan)."
  fi
fi

echo ""
if [[ "${PING_OK}" -eq 0 && -n "${PUBKEY_TEXT}" ]]; then
  echo "========================================================================"
  echo "  JALANKAN 1 BARIS INI DI SERVER UBUNTU/DEBIAN KAMU:"
  echo "========================================================================"
  echo "curl -fsSL https://raw.githubusercontent.com/Andiansyah23/agentify/main/scripts/bootstrap.sh | sudo bash -s -- --ssh-pubkey \"${PUBKEY_TEXT}\""
  echo "========================================================================"
elif [[ "${PING_OK}" -eq 1 ]]; then
  echo "Semuanya siap! Buka ulang Codex / Antigravity / OpenCode kamu dan mulai gunakan MCP '${MCP_NAME}'."
fi
