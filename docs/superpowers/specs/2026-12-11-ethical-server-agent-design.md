# Ethical Ubuntu/Debian Server-Agent — Design Specification

**Date:** 2026-12-11  
**Target Server OS:** Ubuntu 20.04+ / Debian 11+  
**Supported AI Clients:** Antigravity, Codex CLI, OpenCode, Claude Desktop, Cursor, and any MCP-compliant client over SSH `stdio`  
**Runtime:** Python 3.10+ (standard library only — zero external runtime dependencies)

---

## 1. Purpose & Ethical Security Principles

This project turns an Ubuntu or Debian server into an auditable, ethically bounded **MCP Server-Agent** controlled from a user's laptop (which does not need a public IP) across multiple AI chat/coding clients.

### Non-Negotiable Principles
1. **Architectural Privilege Separation (Least Privilege):** The MCP server process runs exclusively under a dedicated unprivileged Linux user (`server-agent`) that has **no `sudo` membership and no `sudoers` entries**. Even under prompt injection or client compromise, the agent process cannot self-escalate to `root`.
2. **Direct Non-Root Execution, Mandatory Human Approval for Root:**
   - Safe non-root file operations (read/write/edit/search inside explicitly configured directories) and allowlisted non-root commands execute immediately.
   - Any `root` command or write to a `root`-owned system file **cannot** execute directly; it enters an integrity-protected approval queue with a short TTL (default 10 minutes) and must be explicitly inspected and approved by a human administrator over SSH using `sudo server-agent-approve`.
3. **Hard Ethical Guardrails (Tier 0 Denylist):** Destructive system commands, credential/private-key exfiltration, reverse shells, unverified pipe-to-shell payloads, security-control tampering, and self-modification of agent code or policies are **unconditionally rejected**—they cannot even be queued for root approval.
4. **Consent-First One-Line Installation:** Installation on Ubuntu/Debian can be invoked via a single command (`scripts/install.sh` or `scripts/bootstrap.sh`), while still enforcing informed human consent via `/dev/tty` confirmation, displaying all planned system changes upfront, verifying OS compatibility, running a security self-check, and printing ready-to-paste client configs.
5. **Tamper-Evident Accountability:** Every agent call and every admin approval/rejection is recorded in SHA-256 hash-chained audit logs with automatic secret redaction.

---

## 2. System Architecture & Trust Boundaries

```text
┌─────────────────────────────────────────────────────────────────────────┐
│ USER LAPTOP (No Public IP Required)                                     │
│   Antigravity / Codex CLI / OpenCode / Claude Desktop / Cursor          │
│   Transport: MCP JSON-RPC 2.0 over stdio via outbound SSH               │
│   (Direct IP / LAN / Tailscale / Cloudflare Tunnel ProxyCommand)        │
└───────────────────────────────────┬─────────────────────────────────────┘
                                    │ Encrypted SSH (Key-Only)
                                    │ authorized_keys ForcedCommand:
                                    │ command="/opt/ethical-server-agent/bin/server-agent-mcp",
                                    │ no-pty,no-port-forwarding,no-X11-forwarding,no-agent-forwarding
                                    ▼
┌─────────────────────────────────────────────────────────────────────────┐
│ UBUNTU / DEBIAN SERVER                                                  │
│                                                                         │
│  ┌───────────────────────────────────────────────────────────────────┐  │
│  │ UNPRIVILEGED DOMAIN (user: server-agent, NO sudo)                 │  │
│  │  • MCPServer + MCPDispatcher  (transport-agnostic JSON-RPC 2.0)   │  │
│  │  • PolicyEngine               (reads /etc/.../policy.json RO)     │  │
│  │  • FileOps                    (realpath-jailed read/write/edit)   │  │
│  │  • NonRootExecutor            (subprocess shell=False, allowlist) │  │
│  │  • ApprovalQueue              (writes PENDING + SHA-256 digest)   │  │
│  │  • AgentAuditLogger           (hash-chained agent-audit.jsonl)    │  │
│  └───────────────────────────────┬───────────────────────────────────┘  │
│                                  │ writes PENDING request + staged file │
│                                  ▼                                      │
│        /var/lib/ethical-server-agent/{approvals.db, staged/}            │
│                                  ▲                                      │
│                                  │ loads into memory, re-validates      │
│                                  │ policy & SHA-256 fingerprint         │
│  ┌───────────────────────────────┴───────────────────────────────────┐  │
│  │ PRIVILEGED ADMIN DOMAIN (Human via personal SSH + sudo)           │  │
│  │  • server-agent-approve CLI   (list/inspect/approve/reject/verify)│  │
│  │  • Atomic Backup & Write      (/var/backups/ethical-server-agent) │  │
│  │  • AdminAuditLogger           (root-owned admin-audit.jsonl)      │  │
│  └───────────────────────────────────────────────────────────────────┘  │
└─────────────────────────────────────────────────────────────────────────┘
```

### Filesystem Ownership & Permissions on Ubuntu/Debian

| Path | Owner:Group | Mode | Purpose |
| :--- | :--- | :--- | :--- |
| `/opt/ethical-server-agent/` | `root:server-agent` | `0750` (files `0640`, bins `0750`) | Immutable application code (agent cannot edit) |
| `/etc/ethical-server-agent/policy.json` | `root:server-agent` | `0640` | Policy & allowlists (agent can read, never write) |
| `/var/lib/ethical-server-agent/` | `server-agent:server-agent` | `0750` | `approvals.db` (SQLite, initialized by installer; admin CLI preserves `server-agent` ownership on WAL/SHM) and `staged/` root file payloads |
| `/var/log/ethical-server-agent/` | `root:server-agent` | `0750` | Log directory (agent cannot unlink/replace `admin-audit.jsonl`) |
| `/var/log/ethical-server-agent/agent-audit.jsonl` | `server-agent:server-agent` | `0640` | Pre-created agent hash-chained audit log |
| `/var/log/ethical-server-agent/admin-audit.jsonl` | `root:server-agent` | `0640` | Pre-created admin hash-chained audit log (read-only for agent) |
| `/var/backups/ethical-server-agent/` | `root:root` | `0700` | Pre-write backups of root-owned system files |
| `/srv/projects/` (default workspace, configurable) | `server-agent:server-agent` | `0750` | Default non-root workspace for direct read/write |

---

## 3. MCP Protocol & Tool Surface

The MCP server implements JSON-RPC 2.0 over newline-delimited `stdio` (supporting MCP protocol versions `2024-11-05` and `2025-03-26` for compatibility across Antigravity, Codex CLI, OpenCode, and Claude Desktop) with methods:
- `initialize` (returns server info, capabilities `{"tools": {}}`, negotiated `protocolVersion`)
- `notifications/initialized` (accepted, no response)
- `ping` (returns `{}`)
- `tools/list` (returns all tool definitions with JSON Schema input validation)
- `tools/call` (validates inputs, enforces policy, audits every invocation, returns structured text + JSON payload)

The protocol parser and `MCPDispatcher` are decoupled from `stdio` so future transports (such as localhost Streamable HTTP) can reuse `MCPDispatcher` without changing tool or policy logic.

### Tool Inventory

#### Non-Root Tools (Direct Execution when Policy Allows)
1. **`server_health`** — Returns OS info (`/etc/os-release`), hostname, kernel (`uname`), uptime, load averages, RAM usage, and disk usage. No arguments required.
2. **`list_directory`** — Lists entries (name, type, size, mtime) in a directory inside `allowed_read_paths`. Optional `max_entries` (default 200, cap 1000).
3. **`search_files`** — Recursively searches file names or text patterns (plain substring or safe regex) within `allowed_read_paths`, automatically skipping blocked sensitive file patterns, binary files, and symlink escapes. Optional `glob`, `max_results` (default 100, cap 500).
4. **`read_file`** — Reads lines from a file inside `allowed_read_paths` (`start_line`, `end_line`, capped at `max_read_bytes`, default 128 KB). Secret redaction is applied when `redact_secrets` is enabled in policy.
5. **`write_file`** — Creates or overwrites a file inside `allowed_write_paths` using atomic write (temporary file in same directory + `fsync` + `os.replace`). Optional `create_dirs` (boolean, default `false`). Refuses symlinks pointing outside `allowed_write_paths` and enforces `max_write_bytes` (default 512 KB).
6. **`edit_file`** — Performs exact search-and-replace on a file inside `allowed_write_paths` (`target`, `replacement`, optional `expected_occurrences` default `1`). Fails safely without modifying the file if occurrence count does not match.
7. **`run_nonroot_command`** — Runs a command specified as an explicit `argv` string array (`shell=False`, never invoking `/bin/sh`) with required or defaulted `cwd` inside allowed workspaces. Validated against Tier 0 denylist and Tier 1 `nonroot_allowlist`. Enforces sanitized `env`, timeout (default 30s), and output cap (default 64 KB).

#### Root / Privileged Tools (Always Queued for Human Approval)
8. **`request_root_command`** — Validates `argv`, `cwd`, and `reason` (plus optional `rollback_note`) against Tier 0 denylist and Tier 2 `root_allowlist`. Inserts a `PENDING` approval record with SHA-256 fingerprint and TTL (default 600s), optionally sends a read-only webhook alert, and returns `request_id`, `fingerprint_short`, `expires_at`, and the exact command the admin must run (`sudo server-agent-approve inspect <id>`).
9. **`request_root_file_write`** — Validates `target_path` against Tier 0 denylist and `allowed_root_write_paths`, computes a unified diff against the current file (if readable, else marks as new/unreadable-by-agent so admin CLI computes full diff as root), writes the proposed content to `staged/<request_id>.payload` with SHA-256 hash, creates a `PENDING` approval record, and returns `request_id`, `fingerprint_short`, and preview summary.
10. **`get_approval_status`** — Reads the status (`PENDING`, `APPROVED_EXECUTING`, `COMPLETED`, `FAILED`, `REJECTED`, `EXPIRED`) of a `request_id` and returns redacted output/exit code once finished.

#### Transparency & Governance Tools
11. **`get_policy_summary`** — Returns sanitized active policy rules (`allowed_read_paths`, `allowed_write_paths`, `allowed_root_write_paths`, allowed non-root & root commands, TTL, size limits) so any AI client knows its exact boundaries upfront.
12. **`get_audit_tail`** — Returns the last `N` (default 20, cap 100) entries from `agent-audit.jsonl` and optionally `admin-audit.jsonl` (read-only).

---

## 4. Three-Tier Policy Engine & Ethical Guardrails

Configuration lives in `/etc/ethical-server-agent/policy.json` (owned by `root`, read-only to `server-agent`).

### Tier 0 — Hard-Denied Ethical & Destructive Blocklist (In-Code + Policy)
Hard-coded inside `policy.py` (cannot be weakened even by misconfigured JSON):
- **Protected Paths (Never Readable or Writable by Agent or Root Queue):**
  - `/etc/shadow`, `/etc/gshadow`, `/etc/sudoers`, `/etc/sudoers.d/*`
  - `/etc/ethical-server-agent/*`, `/opt/ethical-server-agent/*`, `/var/log/ethical-server-agent/*`, `/var/backups/ethical-server-agent/*`
  - Any path matching private SSH keys or auth config (`*/.ssh/id_*`, `*/.ssh/authorized_keys`, `*/.ssh/authorized_keys2`, `*.pem`, `*.key` in system cert private stores like `/etc/ssl/private/*`)
  - Raw block devices (`/dev/sd*`, `/dev/nvme*`, `/dev/vd*`, `/dev/hd*`, `/dev/xvd*`, `/dev/mmcblk*`, `/dev/loop*`, `/dev/disk/*`)
- **Hard-Denied Executables & Argument Patterns (Rejected Everywhere, Including Root Requests):**
  - Destructive disk/system ops: `mkfs*`, `wipefs`, `fdisk`, `parted`, `dd` with `of=/dev/*`, `shred`, `rm` targeting `/` or top-level system directories (`/etc`, `/usr`, `/bin`, `/sbin`, `/lib`, `/var`, `/boot`, `/root`, `/home`, `/*`)
  - Privilege/security bypass: `visudo`, `sudo`, `su`, `pkexec`, `doas`, `passwd`, `chpasswd`, `usermod`, `useradd` (adding sudo/wheel), `iptables -F`, `ufw disable`, `auditctl`, `setenforce`
  - Reverse shells / remote payload execution: `nc`, `ncat`, `netcat`, `socat`, `/dev/tcp/`, `bash -i`, `sh -c`, `bash -c`, `dash -c`, `zsh -c`, `eval`, `curl`/`wget` piped to shell, crypto-mining binaries (`xmrig`, `minerd`, `cgminer`)
  - Path traversal & symlink escapes: Every path is canonicalized with `os.path.realpath()` (for write targets whose file does not exist yet, parent directory is canonicalized) and checked with `os.path.commonpath()` against allowed roots.

### Tier 1 — Non-Root Allowlist (`nonroot_allowlist`)
Each entry defines:
- `executable`: exact binary name (no slashes; resolved via fixed safe `PATH`)
- `allowed_subcommands`: optional list of permitted first arguments (e.g., `systemctl` only allows `["status", "is-active", "is-enabled", "list-units"]`)
- `denied_flags`: list of blocked flags (e.g., `find` blocks `-exec`, `-execdir`, `-ok`, `-delete`; `git` blocks `-c`, `--upload-pack`, `--exec`)
- `max_args`: argument count cap

Default Ubuntu/Debian non-root allowlist:
- Inspection/monitoring: `ls`, `stat`, `cat`, `head`, `tail`, `wc`, `grep`, `rg`, `find` (read-only flags only), `ps`, `ss`, `df`, `free`, `uptime`, `uname`, `date`, `id`, `whoami`, `du`
- System/service read-only: `systemctl` (`status`, `is-active`, `is-enabled`, `list-units`), `journalctl` (with `--no-pager`), `dpkg-query`
- Developer/project workflows (bound to `cwd` in allowed workspace): `git`, `python3`, `pytest`, `node`, `npm`, `npx`, `pip`, `docker` (`ps`, `logs`, `inspect`, `images`, `compose ps`, `compose logs`)

*(Note: `python3` / `node` / `npm` run strictly as the unprivileged `server-agent` user with sanitized `env`, timeout, output caps, and no root access; deployments requiring stricter read-only posture can remove runtime entries from `policy.json`.)*

### Tier 2 — Root Allowlist & Root Write Paths (HITL Approval Required)
Default Ubuntu/Debian `root_allowlist`:
- `apt-get` (`update`, `install`, `upgrade`, `remove`, `autoremove` — blocks `--allow-unauthenticated`)
- `systemctl` (`start`, `stop`, `restart`, `reload`, `enable`, `disable`, `daemon-reload`)
- `ufw` (`status`, `allow`, `deny`, `delete`, `reload` — never `disable` or `reset`)
- `nginx` (`-t`, `-s`)
- `certbot` (`certificates`, `renew`, `certonly`)
- `chown` / `chmod` (restricted to paths inside `allowed_write_paths`)

Default `allowed_root_write_paths`:
- `/etc/nginx/sites-available`
- `/etc/systemd/system`

---

## 5. Approval Flow, Anti-TOCTOU Integrity, & Audit Logging

### Approval Queue State Machine
```text
PENDING ──(admin approves & hash valid)──▶ APPROVED_EXECUTING ──▶ COMPLETED / FAILED
   ├──(admin rejects)────────────────────▶ REJECTED
   └──(now > expires_at)─────────────────▶ EXPIRED
```

### Fingerprint & Anti-TOCTOU Verification
1. When queued, `ApprovalQueue` computes:
   ```text
   fingerprint = SHA256(canonical_json({
     request_id, kind, argv, cwd, target_path, staged_sha256, reason, created_at, expires_at
   }))
   ```
2. When the admin runs `sudo server-agent-approve approve <request_id>` (or `--fingerprint <prefix>`):
   - Reads the SQLite row and any staged payload bytes **once into memory**.
   - Verifies `status == PENDING` and `now <= expires_at`.
   - Recomputes `staged_sha256` from the in-memory bytes and recomputes `fingerprint`; aborts immediately if either mismatches.
   - Re-validates the request against `PolicyEngine` loaded from root-owned `/etc/ethical-server-agent/policy.json` (never trusting prior unprivileged checks).
   - Displays full details (for `root_file_write`: generates a fresh unified diff as `root` against the live target file) and requires interactive confirmation: `Type 'APPROVE <first-8-chars-of-id>' to execute`.
   - Executes using only the verified in-memory `argv` / bytes (`shell=False`), creating a timestamped backup in `/var/backups/ethical-server-agent/` before atomic file writes.
   - Records result (`exit_code`, redacted `stdout`/`stderr`, `completed_at`, `approved_by`) back to SQLite and appends to `admin-audit.jsonl`.

### Optional Read-Only Webhook Notification
If `notifications.webhook_url` (HTTPS only) is configured in `policy.json`, queuing a root request triggers a non-blocking HTTP POST with only non-secret metadata: `request_id`, `kind`, `summary`, `reason`, `expires_at`, and `command_hint` (`sudo server-agent-approve inspect <id>`). Failure to notify never blocks queueing and is logged cleanly.

### Dual Tamper-Evident Audit Logs
Each line in `agent-audit.jsonl` and `admin-audit.jsonl` is a JSON object:
```json
{
  "seq": 1,
  "timestamp": "2026-12-11T01:00:00Z",
  "actor": "agent",
  "action": "request_root_command",
  "decision": "QUEUED",
  "target": "systemctl restart nginx",
  "details": {"request_id": "...", "fingerprint": "..."},
  "prev_hash": "0000000000000000000000000000000000000000000000000000000000000000",
  "entry_hash": "<sha256 of canonical entry without entry_hash>"
}
```
`sudo server-agent-approve verify-audit` verifies both logs from sequence 1 to head and exits non-zero if any line was altered, inserted, or deleted.

### Secret Redaction & Resource Caps
- `redactor.py` masks private key blocks (`-----BEGIN ... PRIVATE KEY-----`), AWS keys (`AKIA...`), GitHub/OpenAI/Anthropic tokens (`ghp_`, `github_pat_`, `sk-`), `Authorization: Bearer ...`, and `PASSWORD=`/`SECRET=`/`TOKEN=` assignments in command output and audit details.
- Command timeouts (30s non-root, 120s approved root) kill runaway processes cleanly and return structured error details.

---

## 6. Consent-First One-Line Installer & Multi-Client Setup

### One-Line Server Installation (Ubuntu/Debian)
The project provides:
1. **`scripts/install.sh`** — Works locally (`sudo bash scripts/install.sh`) or via one-line remote bootstrap (`scripts/bootstrap.sh`, configurable via `ESA_REPO_URL` / `ESA_REF` env vars, clones/downloads the repository to a temporary directory, optionally verifies SHA-256 checksums, and invokes `install.sh` reading consent from `/dev/tty`).
2. **Ethical Consent Gate (Always Enforced):**
   - Checks Ubuntu/Debian (`/etc/os-release`) and Python >= 3.10.
   - Supports `--dry-run` (prints every planned action without touching the system).
   - In apply mode, prints a concise **Security & Ethical Boundary Summary** and reads explicit human approval (`YES`) from `/dev/tty` (so even piped invocation cannot silently bypass consent; fails safely if non-interactive without explicit `--accept-ethical-policy`).
   - Prompts interactively (or accepts flags `--ssh-pubkey-file`, `--workspace`) for:
     - Laptop SSH public key (installed with ForcedCommand restrictions in `~server-agent/.ssh/authorized_keys`).
     - Allowed non-root workspace directory (default `/srv/projects`).
   - Runs a built-in **post-install self-check**:
     - Confirms `server-agent` has NO `sudo` access.
     - Confirms `policy.json` and `/opt/ethical-server-agent` are not writable by `server-agent`.
     - Runs a live MCP `initialize` + `tools/list` smoke test as `server-agent`.
     - Verifies audit log hash-chain integrity.
   - Prints ready-to-copy client configurations for:
     - **Antigravity** (`mcp_config.json`)
     - **Codex CLI** (`~/.codex/config.toml`)
     - **OpenCode** (`opencode.json`)
     - **Claude Desktop / Generic MCP** (`mcp.json`)
     - **Laptop `~/.ssh/config`** (direct IP, Tailscale, and Cloudflare Tunnel `ProxyCommand` examples).
3. **`scripts/uninstall.sh`** — Clean interactive uninstaller that asks before removing code, user, or preserving audit logs/backups.

---

## 7. Repository Structure & Testing Plan

```text
ethical_server_agent/
  __init__.py
  config.py           # Paths, defaults, JSON policy loader & schema validator
  redactor.py         # Secret redaction filter
  policy.py           # Tier 0 hard-denylist, realpath jail, Tier 1/2 allowlists
  audit.py            # SHA-256 hash-chained JSONL audit logger & verifier
  approvals.py        # SQLite approval queue, fingerprint, TTL, staged files
  file_ops.py         # Safe list/search/read/write/edit + root diff helper
  executor.py         # Non-root subprocess executor (shell=False, env scrub, caps)
  notifier.py         # Optional HTTPS read-only webhook alert
  mcp_server.py       # Transport-agnostic MCPDispatcher + stdio JSON-RPC server
  approver_cli.py     # Admin CLI: list, inspect, approve, reject, verify-audit
bin/
  server-agent-mcp    # Executable launcher for ForcedCommand SSH stdio
  server-agent-approve# Executable launcher for admin CLI
config/
  policy.ubuntu-debian.example.json
  client-templates/   # Ready-to-use Antigravity, Codex, OpenCode, SSH/Tunnel docs
scripts/
  install.sh          # Ubuntu/Debian consent-first installer
  bootstrap.sh        # One-line wrapper invoking install.sh cleanly
  uninstall.sh        # Clean interactive uninstaller
tests/
  test_policy.py      # Tier 0 denylist, path traversal, symlink escape, allowlists
  test_redactor.py    # Token/key/password redaction
  test_audit.py       # Hash-chain integrity & tamper detection
  test_approvals.py   # Queue lifecycle, TTL expiry, anti-TOCTOU fingerprint mismatch
  test_file_ops.py    # Atomic write, exact edit, symlink block, root diff & backup
  test_executor.py    # shell=False safety, timeout, output truncation
  test_mcp_server.py  # JSON-RPC initialize, tools/list, tools/call end-to-end
  test_approver_cli.py# CLI inspect/approve/reject/verify-audit with mocked execution
```

### Verification Strategy
- Full `unittest` test suite runnable cross-platform (Windows development machine and Ubuntu/Debian servers) with zero external packages.
- Shell syntax validation (`bash -n` when bash is available, plus static safety checks in tests) on `install.sh`, `bootstrap.sh`, and `uninstall.sh`.
- End-to-end stdio smoke test spawning `bin/server-agent-mcp` and exercising non-root read/write/command plus root request → CLI inspection → CLI approval → result retrieval.
