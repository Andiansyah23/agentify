# Agentify — Ethical Ubuntu/Debian MCP Server-Agent

**Agentify** adalah script **MCP Server-Agent** berbasis Python 3 murni (*zero external runtime dependencies*) untuk server **Ubuntu 20.04+ / Debian 11+** yang dapat dikontrol langsung dari laptop kamu (tanpa public IP!) melalui **Antigravity, Codex CLI, OpenCode, Claude Desktop, Cursor**, dan MCP client lainnya.

## Prinsip Etika & Keamanan Utama

1. **Pemisahan Hak Akses Arsitektural (*Least Privilege*)**
   - Proses MCP berjalan sebagai user non-root `server-agent` yang **tidak memiliki akses `sudo` sama sekali** (bukan anggota grup `sudo`/`wheel`, tidak ada `NOPASSWD`).
   - Kode aplikasi (`/opt/ethical-server-agent`) dan policy (`/etc/ethical-server-agent/policy.json`) dimiliki `root` dan **read-only** terhadap agent.
2. **Non-Root Langsung Eksekusi, Root Wajib Izin Manusia (HITL)**
   - **Non-Root (Otomatis)**: Membaca, mencari, menulis, mengedit file di dalam folder workspace izin (mis. `/srv/projects`) serta menjalankan perintah non-root di `nonroot_allowlist` (`shell=False`, *realpath*-jailed) langsung dieksekusi.
   - **Root (Wajib Approval SSH)**: Perintah root (`systemctl restart`, `apt-get`, `ufw allow`, dll.) maupun perubahan file sistem milik root (`/etc/nginx/sites-available/...`, `/etc/systemd/system/...`) **tidak pernah dieksekusi langsung**. Request masuk antrean SQLite dengan **SHA-256 fingerprint anti-TOCTOU**, *unified diff preview*, dan TTL kedaluwarsa (default 10 menit). Admin menyetujui secara manual via `sudo server-agent-approve`.
3. **Tier 0 Ethical Hard-Denylist (Ditolak Mutlak)**
   - Perintah destruktif (`rm -rf /`, `mkfs*`, `dd of=/dev/*`), pencurian/modifikasi kredensial (`/etc/shadow`, `/etc/sudoers*`, `~/.ssh/id_*`, `authorized_keys`), modifikasi diri sendiri (`/opt/ethical-server-agent`, `/etc/ethical-server-agent`), reverse shell, dan mematikan firewall/audit diblokir mutlak—bahkan tidak boleh masuk antrean approval root.
4. **Jalur Aman & Audit Anti-Manipulasi**
   - Terhubung lewat **SSH key-only + ForcedCommand** (`no-pty,no-port-forwarding,no-X11-forwarding,no-agent-forwarding`), kompatibel langsung dengan **Tailscale** maupun **Cloudflare Tunnel**.
   - Semua aksi dicatat dalam dua log JSONL berantai hash SHA-256 (`agent-audit.jsonl` & `admin-audit.jsonl`) dengan redaksi rahasia otomatis.

---

## Instalasi Satu Baris di Server Ubuntu / Debian

### Opsi 1 — One-Line Remote Install di Server Ubuntu / Debian
```bash
curl -fsSL https://raw.githubusercontent.com/Andiansyah23/agentify/main/scripts/bootstrap.sh | sudo bash
```
> **Catatan Etika:** `bootstrap.sh` tetap memaksa konfirmasi manusia langsung lewat `/dev/tty` (`Ketik 'YES'`) sebelum mengubah apa pun di server. Kamu juga bisa meninjau dulu isi script atau menjalankan simulasi tanpa mengubah sistem:
```bash
curl -fsSL https://raw.githubusercontent.com/Andiansyah23/agentify/main/scripts/bootstrap.sh | bash -s -- --dry-run
```

### Opsi 2 — Dari Clone Lokal di Server
```bash
git clone https://github.com/Andiansyah23/agentify.git
cd agentify
bash scripts/install.sh --dry-run
sudo bash scripts/install.sh
```

---

## Menghubungkan Laptop (Tanpa Public IP) ke Server

Lihat panduan lengkap SSH, Tailscale, dan Cloudflare Tunnel di [`config/client-templates/ssh-and-tunnels.md`](config/client-templates/ssh-and-tunnels.md) serta template siap pakai:
- **Antigravity**: [`config/client-templates/antigravity-mcp.json`](config/client-templates/antigravity-mcp.json)
- **Codex CLI**: [`config/client-templates/codex-config.toml`](config/client-templates/codex-config.toml)
- **OpenCode**: [`config/client-templates/opencode.json`](config/client-templates/opencode.json)
- **Claude Desktop**: [`config/client-templates/claude-desktop-mcp.json`](config/client-templates/claude-desktop-mcp.json)

---

## Alur Harian (Admin Approval untuk Aksi Root)

Saat Antigravity / Codex / OpenCode mengajukan aksi root, agent akan memberi `request_id`. Di terminal SSH server kamu:

```bash
# 1. Lihat antrean request root yang menunggu izin
sudo server-agent-approve list --status PENDING

# 2. Inspeksi detail perintah atau unified diff file sistem + fingerprint SHA-256
sudo server-agent-approve inspect <request_id>

# 3. Setujui (memverifikasi ulang policy & hash anti-TOCTOU, membuat backup otomatis untuk file root)
sudo server-agent-approve approve <request_id>

# Atau tolak:
sudo server-agent-approve reject <request_id> --note "Tidak diperlukan"

# 4. Verifikasi integritas seluruh audit log hash-chain
sudo server-agent-approve verify-audit
```

---

## Menjalankan Unit & E2E Tests

Dapat dijalankan langsung di Windows maupun Ubuntu/Debian tanpa dependensi eksternal:
```bash
python -m unittest discover -s tests -v
```

## Uninstall Bersih
```bash
sudo bash scripts/uninstall.sh
```
(Secara default mempertahankan audit log di `/var/log/ethical-server-agent` dan backup di `/var/backups/ethical-server-agent`.)
