#!/usr/bin/env bash
# Agentify — Ethical Ubuntu/Debian MCP Server-Agent Installer
# Runs with explicit human approval, strict privilege separation, and post-install self-check.

set -euo pipefail

APP_USER="agentify"
APP_GROUP="agentify"
INSTALL_DIR="/opt/agentify"
CONFIG_DIR="/etc/agentify"
POLICY_FILE="${CONFIG_DIR}/policy.json"
STATE_DIR="/var/lib/agentify"
LOG_DIR="/var/log/agentify"
BACKUP_DIR="/var/backups/agentify"
WORKSPACE_DIR="/srv/projects"

DRY_RUN=0
ACCEPT_POLICY=0
USE_INVOKER_KEYS=0
SSH_PUBKEY=""
SSH_PUBKEY_FILE=""

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SOURCE_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

usage() {
  cat <<'EOF'
Agentify Installer (Ubuntu / Debian)

Usage:
  sudo bash scripts/install.sh [options]

Options:
  --dry-run                  Show every planned action without modifying the server.
  --workspace <path>         Non-root workspace directory (default: /srv/projects).
  --ssh-pubkey "<key>"       Laptop SSH public key to lock with ForcedCommand.
  --ssh-pubkey-file <path>   File containing laptop SSH public key.
  --use-invoker-ssh-keys     Auto-import SSH keys from invoking user's authorized_keys.
  --accept-ethical-policy    Explicitly accept ethical boundaries in non-interactive mode.
  -h, --help                 Show this help message.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    --workspace)
      WORKSPACE_DIR="$2"
      shift 2
      ;;
    --ssh-pubkey)
      SSH_PUBKEY="$2"
      shift 2
      ;;
    --ssh-pubkey-file)
      SSH_PUBKEY_FILE="$2"
      shift 2
      ;;
    --use-invoker-ssh-keys)
      USE_INVOKER_KEYS=1
      shift
      ;;
    --accept-ethical-policy)
      ACCEPT_POLICY=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "[ERROR] Unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

log() {
  printf '[agentify] %s\n' "$*"
}

die() {
  printf '[ERROR] %s\n' "$*" >&2
  exit 1
}

check_os_and_python() {
  if [[ ! -f /etc/os-release ]]; then
    die "Cannot find /etc/os-release. Agentify supports Ubuntu and Debian Linux only."
  fi
  # shellcheck disable=SC1091
  source /etc/os-release
  local os_id="${ID:-unknown}"
  local os_like="${ID_LIKE:-}"
  if [[ "${os_id}" != "ubuntu" && "${os_id}" != "debian" && "${os_like}" != *"debian"* && "${os_like}" != *"ubuntu"* ]]; then
    die "Unsupported OS '${PRETTY_NAME:-$os_id}'. Supported targets: Ubuntu 20.04+ / Debian 11+."
  fi
  log "Detected OS: ${PRETTY_NAME:-$os_id}"

  if ! command -v python3 >/dev/null 2>&1; then
    die "python3 is required (Python 3.10+). Install with: sudo apt-get update && sudo apt-get install -y python3"
  fi
  python3 -c 'import sys; assert sys.version_info >= (3, 10), f"Python {sys.version} < 3.10"' \
    || die "Python 3.10+ is required."
  log "Detected $(python3 --version)"
}

print_plan() {
  cat <<EOF

========================================================================
  AGENTIFY — INSTALLATION PLAN & ETHICAL SECURITY BOUNDARIES
========================================================================
  1. Create unprivileged Linux user '${APP_USER}' (STRICTLY NO sudo/wheel).
  2. Install read-only Agentify code: ${INSTALL_DIR} (root:${APP_GROUP}, 0750)
  3. Install read-only policy file:   ${POLICY_FILE} (root:${APP_GROUP}, 0640)
  4. Prepare approval queue dir:      ${STATE_DIR} (${APP_USER}:${APP_GROUP}, 0750)
  5. Prepare dual hash-chain logs:    ${LOG_DIR} (root:${APP_GROUP}, 0750)
       - agent-audit.jsonl            (${APP_USER}:${APP_GROUP}, 0640)
       - admin-audit.jsonl            (root:${APP_GROUP}, 0640 - read-only to agent)
  6. Prepare root backup directory:   ${BACKUP_DIR} (root:root, 0700)
  7. Prepare non-root workspace:      ${WORKSPACE_DIR} (${APP_USER}:${APP_GROUP}, 0750)
  8. Install admin CLI symlink:       /usr/local/bin/agentify-approve
  9. Lock agent SSH key with ForcedCommand (no-pty, no-port-forwarding).

  ETHICAL GUARANTEES:
   - Non-root workspace operations & allowlisted commands execute directly.
   - Root commands & root file edits ALWAYS require manual SSH approval:
       sudo agentify-approve inspect <request_id>
       sudo agentify-approve approve <request_id>
   - Tier 0 destructive / credential-theft / self-escalation actions are
     permanently blocked even from entering the approval queue.
========================================================================

EOF
}

require_consent() {
  if [[ "${ACCEPT_POLICY}" -eq 1 ]]; then
    log "Explicit --accept-ethical-policy provided; proceeding."
    return 0
  fi

  if [[ ! -r /dev/tty ]]; then
    die "No interactive TTY available for consent. Re-run interactively or pass --accept-ethical-policy explicitly after reviewing scripts/install.sh."
  fi

  local reply=""
  printf "Ketik 'YES' untuk menyetujui batas etika & melanjutkan instalasi Agentify: " > /dev/tty
  IFS= read -r reply < /dev/tty
  if [[ "${reply}" != "YES" ]]; then
    log "Instalasi dibatalkan oleh pengguna. Tidak ada perubahan pada server."
    exit 0
  fi
}

extract_valid_ssh_keys() {
  local auth_file="$1"
  python3 - "${auth_file}" <<'PYEOF'
import re, sys
path = sys.argv[1]
pat = re.compile(r"(?:^|\s)((?:ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp\d+|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)\s+[A-Za-z0-9+/=]+(?:\s+.*)?)")
try:
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            m = pat.search(s)
            if m:
                print(m.group(1).strip())
except OSError:
    pass
PYEOF
}

collect_inputs() {
  if [[ -n "${SSH_PUBKEY_FILE}" ]]; then
    [[ -f "${SSH_PUBKEY_FILE}" ]] || die "SSH public key file not found: ${SSH_PUBKEY_FILE}"
    SSH_PUBKEY="$(head -n 1 "${SSH_PUBKEY_FILE}" | tr -d '\r\n')"
  fi

  if [[ -z "${SSH_PUBKEY}" ]]; then
    local invoker="${SUDO_USER:-${USER:-root}}"
    local invoker_home=""
    invoker_home="$(getent passwd "${invoker}" | cut -d: -f6 || true)"
    local invoker_auth="${invoker_home}/.ssh/authorized_keys"
    local detected_keys=""
    if [[ -n "${invoker_home}" && -r "${invoker_auth}" ]]; then
      detected_keys="$(extract_valid_ssh_keys "${invoker_auth}")"
    fi

    if [[ -n "${detected_keys}" && "${USE_INVOKER_KEYS}" -eq 1 ]]; then
      SSH_PUBKEY="${detected_keys}"
      log "Menggunakan SSH key yang sudah ada dari '${invoker}' (${invoker_auth})."
    elif [[ -r /dev/tty && "${ACCEPT_POLICY}" -eq 0 ]]; then
      local custom_ws=""
      printf "Direktori workspace non-root [%s]: " "${WORKSPACE_DIR}" > /dev/tty
      IFS= read -r custom_ws < /dev/tty || true
      if [[ -n "${custom_ws}" ]]; then
        WORKSPACE_DIR="${custom_ws}"
      fi

      if [[ -n "${detected_keys}" ]]; then
        local key_count
        key_count="$(printf '%s\n' "${detected_keys}" | wc -l | tr -d ' ')"
        local reuse_reply=""
        printf "Ditemukan %s SSH key dari user '%s' (%s). Pakai key yang sama agar laptop langsung terhubung? [Y/n]: " \
          "${key_count}" "${invoker}" "${invoker_auth}" > /dev/tty
        IFS= read -r reuse_reply < /dev/tty || true
        if [[ -z "${reuse_reply}" || "${reuse_reply}" == "y" || "${reuse_reply}" == "Y" ]]; then
          SSH_PUBKEY="${detected_keys}"
        fi
      fi

      if [[ -z "${SSH_PUBKEY}" ]]; then
        printf "Tempel SSH public key laptop kamu (kosongkan untuk lewati dulu): " > /dev/tty
        IFS= read -r SSH_PUBKEY < /dev/tty || true
      fi
    fi
  elif [[ -r /dev/tty && "${ACCEPT_POLICY}" -eq 0 ]]; then
    local custom_ws=""
    printf "Direktori workspace non-root [%s]: " "${WORKSPACE_DIR}" > /dev/tty
    IFS= read -r custom_ws < /dev/tty || true
    if [[ -n "${custom_ws}" ]]; then
      WORKSPACE_DIR="${custom_ws}"
    fi
  fi
}

install_ssh_key() {
  local keys_block="$1"
  local home_dir
  home_dir="$(getent passwd "${APP_USER}" | cut -d: -f6)"
  local ssh_dir="${home_dir}/.ssh"
  local auth_keys="${ssh_dir}/authorized_keys"

  install -d -m 0700 -o "${APP_USER}" -g "${APP_GROUP}" "${ssh_dir}"
  touch "${auth_keys}"
  chown "${APP_USER}:${APP_GROUP}" "${auth_keys}"
  chmod 0600 "${auth_keys}"

  if [[ -z "${keys_block}" ]]; then
    log "SSH public key belum diisi. Kamu bisa menambahkannya nanti ke ${auth_keys} dengan prefix ForcedCommand."
    return 0
  fi

  local key=""
  while IFS= read -r key; do
    key="$(printf '%s' "${key}" | tr -d '\r')"
    [[ -n "${key}" ]] || continue
    if [[ "${key}" != ssh-* && "${key}" != ecdsa-* && "${key}" != sk-* ]]; then
      die "Format SSH public key tidak valid (harus diawali ssh-ed25519 / ssh-rsa / ecdsa-sha2-*)."
    fi

    local forced_line="command=\"${INSTALL_DIR}/bin/agentify-mcp\",no-pty,no-port-forwarding,no-X11-forwarding,no-agent-forwarding ${key}"
    if grep -Fq "${key}" "${auth_keys}"; then
      log "SSH public key sudah terdaftar di ${auth_keys}."
    else
      printf '%s\n' "${forced_line}" >> "${auth_keys}"
      chown "${APP_USER}:${APP_GROUP}" "${auth_keys}"
      chmod 0600 "${auth_keys}"
      log "SSH public key dikunci dengan ForcedCommand di ${auth_keys}."
    fi
  done <<< "${keys_block}"
}

run_self_check() {
  log "Menjalankan post-install security & MCP self-check..."

  # 1. Confirm agentify is NOT in sudo/wheel/root groups
  if id -nG "${APP_USER}" | grep -Eq '\b(sudo|wheel|root)\b'; then
    die "SECURITY CHECK FAILED: ${APP_USER} must NEVER belong to sudo/wheel/root!"
  fi
  log "  [OK] User '${APP_USER}' tidak memiliki akses sudo/root."

  # 2. Confirm agentify CANNOT modify policy.json or /opt/agentify
  if su -s /bin/sh "${APP_USER}" -c "test -w '${POLICY_FILE}'" 2>/dev/null; then
    die "SECURITY CHECK FAILED: ${POLICY_FILE} must NOT be writable by ${APP_USER}!"
  fi
  if su -s /bin/sh "${APP_USER}" -c "test -w '${INSTALL_DIR}'" 2>/dev/null; then
    die "SECURITY CHECK FAILED: ${INSTALL_DIR} must NOT be writable by ${APP_USER}!"
  fi
  log "  [OK] Policy & kode Agentify read-only terhadap '${APP_USER}'."

  # 3. Live MCP stdio handshake & tools/list smoke test as agentify
  local smoke_out
  smoke_out="$(printf '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}\n{"jsonrpc":"2.0","id":2,"method":"tools/list"}\n' \
    | su -s /bin/sh "${APP_USER}" -c "${INSTALL_DIR}/bin/agentify-mcp")"
  echo "${smoke_out}" | grep -q '"agentify"' || die "MCP initialize smoke test failed!"
  echo "${smoke_out}" | grep -q '"request_root_command"' || die "MCP tools/list smoke test failed!"
  log "  [OK] MCP JSON-RPC stdio handshake & 12 tools aktif."

  # 4. Verify dual hash-chained audit logs
  /usr/local/bin/agentify-approve verify-audit >/dev/null
  log "  [OK] Integritas hash-chain audit log terverifikasi."
}

print_client_configs() {
  local server_ip
  server_ip="$(hostname -I 2>/dev/null | awk '{print $1}')"
  [[ -n "${server_ip}" ]] || server_ip="<SERVER_IP_OR_TAILSCALE_HOST>"

  cat <<EOF

========================================================================
  INSTALASI AGENTIFY SELESAI! LANGKAH KONEKSI OTOMATIS DI LAPTOP
========================================================================
(Laptop kamu TIDAK butuh public IP — koneksi keluar via SSH terenkripsi)

CARA TERCEPAT (1 baris di laptop — otomatis isi ~/.ssh/config + Codex/Antigravity/OpenCode):

  Windows PowerShell:
    \$env:AGENTIFY_SERVER_HOST="${server_ip}"; irm https://raw.githubusercontent.com/Andiansyah23/agentify/main/scripts/setup-laptop.ps1 | iex

  macOS / Linux:
    curl -fsSL https://raw.githubusercontent.com/Andiansyah23/agentify/main/scripts/setup-laptop.sh | bash -s -- --server ${server_ip}

------------------------------------------------------------------------
Atau jika ingin pasang manual:

1) Tambahkan ke ~/.ssh/config di laptop:
Host agentify-server
    HostName ${server_ip}
    User ${APP_USER}
    IdentityFile ~/.ssh/id_ed25519_agentify
    IdentitiesOnly yes
    ServerAliveInterval 30
# Jika server di balik NAT, ganti HostName dengan IP Tailscale, atau tambahkan:
#   ProxyCommand cloudflared access ssh --hostname ssh.domainkamu.com

2) Antigravity / Claude Desktop / Cursor (mcp_config.json / mcp.json):
------------------------------------------------------------------------
{
  "mcpServers": {
    "agentify": {
      "command": "ssh",
      "args": ["-T", "-o", "BatchMode=yes", "agentify-server"]
    }
  }
}

3) Codex CLI (~/.codex/config.toml):
------------------------------------------------------------------------
[mcp_servers.agentify]
command = "ssh"
args = ["-T", "-o", "BatchMode=yes", "agentify-server"]

4) OpenCode (opencode.json):
------------------------------------------------------------------------
{
  "mcp": {
    "agentify": {
      "type": "local",
      "command": ["ssh", "-T", "-o", "BatchMode=yes", "agentify-server"],
      "enabled": true
    }
  }
}

5) Perintah Admin Approval di Server (saat AI meminta akses root):
------------------------------------------------------------------------
  sudo agentify-approve list --status PENDING
  sudo agentify-approve inspect <request_id>
  sudo agentify-approve approve <request_id>
  sudo agentify-approve reject <request_id> --note "alasan"
  sudo agentify-approve verify-audit
========================================================================
EOF
}

main() {
  check_os_and_python
  print_plan

  if [[ "${DRY_RUN}" -eq 1 ]]; then
    log "[DRY-RUN] Tidak ada perubahan yang diterapkan ke sistem."
    exit 0
  fi

  if [[ "${EUID}" -ne 0 ]]; then
    die "Jalankan installer dengan sudo: sudo bash scripts/install.sh"
  fi

  require_consent
  collect_inputs

  # Create dedicated unprivileged user with NO sudo membership
  if ! id -u "${APP_USER}" >/dev/null 2>&1; then
    useradd --system --create-home --home-dir "/home/${APP_USER}" --shell /bin/sh "${APP_USER}"
    log "Created unprivileged user '${APP_USER}'."
  else
    log "User '${APP_USER}' already exists."
  fi

  # Install immutable code under /opt/agentify
  install -d -m 0750 -o root -g "${APP_GROUP}" "${INSTALL_DIR}" "${INSTALL_DIR}/agentify" "${INSTALL_DIR}/bin"
  cp -a "${SOURCE_ROOT}/agentify/." "${INSTALL_DIR}/agentify/"
  cp -a "${SOURCE_ROOT}/bin/agentify-mcp" "${INSTALL_DIR}/bin/agentify-mcp"
  cp -a "${SOURCE_ROOT}/bin/agentify-approve" "${INSTALL_DIR}/bin/agentify-approve"
  chown -R "root:${APP_GROUP}" "${INSTALL_DIR}"
  find "${INSTALL_DIR}" -type d -exec chmod 0750 {} +
  find "${INSTALL_DIR}" -type f -exec chmod 0640 {} +
  chmod 0750 "${INSTALL_DIR}/bin/agentify-mcp" "${INSTALL_DIR}/bin/agentify-approve"
  ln -sf "${INSTALL_DIR}/bin/agentify-approve" /usr/local/bin/agentify-approve

  # Install policy.json (preserve existing policy if already customized)
  install -d -m 0750 -o root -g "${APP_GROUP}" "${CONFIG_DIR}"
  if [[ ! -f "${POLICY_FILE}" ]]; then
    python3 - "${SOURCE_ROOT}/config/policy.ubuntu-debian.example.json" "${POLICY_FILE}" "${WORKSPACE_DIR}" <<'PYEOF'
import json, sys
src, dst, ws = sys.argv[1], sys.argv[2], sys.argv[3]
with open(src, "r", encoding="utf-8") as f:
    data = json.load(f)
data["default_cwd"] = ws
if ws not in data["allowed_read_paths"]:
    data["allowed_read_paths"].insert(0, ws)
if ws not in data["allowed_write_paths"]:
    data["allowed_write_paths"].insert(0, ws)
with open(dst, "w", encoding="utf-8") as f:
    json.dump(data, f, indent=2)
    f.write("\n")
PYEOF
    log "Installed default policy at ${POLICY_FILE} with workspace '${WORKSPACE_DIR}'."
  else
    log "Existing ${POLICY_FILE} preserved."
  fi
  chown "root:${APP_GROUP}" "${POLICY_FILE}"
  chmod 0640 "${POLICY_FILE}"

  # Prepare runtime state, logs, backups, and workspace directories
  install -d -m 0750 -o "${APP_USER}" -g "${APP_GROUP}" "${STATE_DIR}" "${STATE_DIR}/staged"
  install -d -m 0750 -o root -g "${APP_GROUP}" "${LOG_DIR}"
  touch "${LOG_DIR}/agent-audit.jsonl" "${LOG_DIR}/admin-audit.jsonl"
  chown "${APP_USER}:${APP_GROUP}" "${LOG_DIR}/agent-audit.jsonl"
  chmod 0640 "${LOG_DIR}/agent-audit.jsonl"
  chown "root:${APP_GROUP}" "${LOG_DIR}/admin-audit.jsonl"
  chmod 0640 "${LOG_DIR}/admin-audit.jsonl"

  install -d -m 0700 -o root -g root "${BACKUP_DIR}"
  install -d -m 0750 -o "${APP_USER}" -g "${APP_GROUP}" "${WORKSPACE_DIR}"

  # Initialize SQLite database as agentify so WAL ownership starts cleanly
  su -s /bin/sh "${APP_USER}" -c "python3 -c 'import sys; sys.path.insert(0, \"${INSTALL_DIR}\"); from agentify.approvals import ApprovalQueue; ApprovalQueue(\"${STATE_DIR}\")'"

  install_ssh_key "${SSH_PUBKEY}"
  run_self_check
  print_client_configs
}

main
