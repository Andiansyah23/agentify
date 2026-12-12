# Agentify — Ethical Ubuntu/Debian MCP Server-Agent

**Agentify** adalah **MCP Server-Agent** berbasis Python 3 murni (*zero external runtime dependencies*) untuk server **Ubuntu 20.04+ / Debian 11+** yang dapat dikontrol langsung dari laptop kamu (tanpa public IP!) melalui **Antigravity, Codex CLI, OpenCode, Claude Desktop, Cursor**, dan MCP client lainnya.

## Prinsip Etika & Keamanan Utama

1. **Pemisahan Hak Akses Arsitektural (*Least Privilege*)**
   - Proses MCP berjalan sebagai user non-root `agentify` yang **tidak memiliki akses `sudo` sama sekali** (bukan anggota grup `sudo`/`wheel`, tidak ada `NOPASSWD`).
   - Kode aplikasi (`/opt/agentify`) dan policy (`/etc/agentify/policy.json`) dimiliki `root` dan **read-only** terhadap agent.
2. **Non-Root Langsung Eksekusi, Root Wajib Izin Manusia (HITL)**
   - **Non-Root (Otomatis)**: Membaca, mencari, menulis, mengedit file di dalam folder workspace izin (mis. `/srv/projects`) serta menjalankan perintah non-root di `nonroot_allowlist` (`shell=False`, *realpath*-jailed) langsung dieksekusi.
   - **Root (Wajib Approval SSH)**: Perintah root (`systemctl restart`, `apt-get`, `ufw allow`, dll.) maupun perubahan file sistem milik root (`/etc/nginx/sites-available/...`, `/etc/systemd/system/...`) **tidak pernah dieksekusi langsung**. Request masuk antrean SQLite dengan **SHA-256 fingerprint anti-TOCTOU**, *unified diff preview*, dan TTL kedaluwarsa (default 10 menit). Admin menyetujui secara manual via `sudo agentify-approve`.
3. **Tier 0 Ethical Hard-Denylist (Ditolak Mutlak)**
   - Perintah destruktif (`rm -rf /`, `mkfs*`, `dd of=/dev/*`), pencurian/modifikasi kredensial (`/etc/shadow`, `/etc/sudoers*`, `~/.ssh/id_*`, `authorized_keys`), modifikasi diri sendiri (`/opt/agentify`, `/etc/agentify`), reverse shell, dan mematikan firewall/audit diblokir mutlak—bahkan tidak boleh masuk antrean approval root.
4. **Jalur Aman & Audit Anti-Manipulasi**
   - Terhubung lewat **SSH key-only + ForcedCommand** (`no-pty,no-port-forwarding,no-X11-forwarding,no-agent-forwarding`), kompatibel langsung dengan **Tailscale** maupun **Cloudflare Tunnel**.
   - Semua aksi dicatat dalam dua log JSONL berantai hash SHA-256 (`agent-audit.jsonl` & `admin-audit.jsonl`) dengan redaksi rahasia otomatis.

---

## Setup Super Minimal (1 Baris di Server + 1 Baris di Laptop)

Laptop kamu **tidak perlu public IP** dan tidak perlu edit file config secara manual.

### Langkah 1 — Di Server Ubuntu / Debian (1 Baris)
```bash
curl -fsSL https://raw.githubusercontent.com/Andiansyah23/agentify/main/scripts/bootstrap.sh | sudo bash
```
- Jika kamu login ke server memakai SSH key, installer **otomatis mendeteksi SSH key kamu** (cukup tekan `Enter` untuk mengizinkan key tersebut dipakai `agentify` dengan `ForcedCommand`).
- Tetap memaksa persetujuan etika eksplisit (`Ketik 'YES'`) via `/dev/tty` sebelum mengubah apa pun di server.
- Ingin simulasi dulu tanpa mengubah sistem?
  ```bash
  curl -fsSL https://raw.githubusercontent.com/Andiansyah23/agentify/main/scripts/bootstrap.sh | bash -s -- --dry-run
  ```

### Langkah 2 — Di Laptop (1 Baris Otomatis: SSH Key + `~/.ssh/config` + Codex / Antigravity / OpenCode)

**Windows (PowerShell):**
```powershell
irm https://raw.githubusercontent.com/Andiansyah23/agentify/main/scripts/setup-laptop.ps1 | iex
```

**macOS / Linux:**
```bash
curl -fsSL https://raw.githubusercontent.com/Andiansyah23/agentify/main/scripts/setup-laptop.sh | bash
```
Script laptop otomatis membuat/memakai SSH key, memperbarui `~/.ssh/config`, membuat backup lalu mendaftarkan MCP `agentify` ke **Codex CLI**, **Antigravity**, dan **OpenCode**, serta menguji koneksi `ping` ke server. *(Jika kamu login ke server pakai password dan belum punya SSH key, script laptop otomatis mencetak perintah 1-baris server dengan `--ssh-pubkey` yang sudah terisi — tinggal copy-paste ke server!)*

### Alternatif — Dari Clone Lokal di Server
```bash
git clone https://github.com/Andiansyah23/agentify.git
cd agentify
bash scripts/install.sh --dry-run
sudo bash scripts/install.sh
```

---

## Menghubungkan ke Banyak Server (Multi-Server)

Satu laptop (Codex / Antigravity / OpenCode) bisa mengontrol **banyak server Ubuntu/Debian sekaligus** cukup dengan memberi label nama saat setup laptop:

1. **Di setiap server baru**, jalankan installer seperti biasa (`curl -fsSL https://raw.githubusercontent.com/Andiansyah23/agentify/main/scripts/bootstrap.sh | sudo bash`). Kamu boleh memakai **SSH public key yang sama** (`~/.ssh/id_ed25519_agentify.pub`) di semua server.
2. **Di laptop**, jalankan ulang script setup laptop dan isi label server (mis. `prod`, `staging`, `vps2`):
   - **Windows PowerShell:**
     ```powershell
     irm https://raw.githubusercontent.com/Andiansyah23/agentify/main/scripts/setup-laptop.ps1 | iex
     ```
     *(Saat ditanya nama label, isi mis. `prod` — atau isi otomatis lewat `$env:AGENTIFY_NAME="prod"`)*
   - **macOS / Linux:**
     ```bash
     curl -fsSL https://raw.githubusercontent.com/Andiansyah23/agentify/main/scripts/setup-laptop.sh | bash -s -- --server <IP_SERVER_2> --name prod
     ```
   Setiap server akan ditambahkan tanpa menimpa server sebelumnya (mis. `agentify` dan `agentify-prod`).

---

## Cara Update Agentify (Server & Client)

- **Update di Server (Aman, Non-Destruktif):**
  Jalankan ulang perintah instalasi di server:
  ```bash
  curl -fsSL https://raw.githubusercontent.com/Andiansyah23/agentify/main/scripts/bootstrap.sh | sudo bash
  ```
  Installer otomatis memperbarui kode di `/opt/agentify`, **sementara `policy.json`, SSH keys, antrean SQLite, dan audit log tetap dipertahankan**.
- **Update di Laptop / Client:**
  - Jika hanya ada perbaikan script client (`setup-laptop`), jalankan ulang `irm .../setup-laptop.ps1 | iex` (atau `setup-laptop.sh`) dan masukkan label yang sama untuk memperbarui entri tersebut.
  - Jika yang diperbarui hanya kode server (tool/policy di `/opt/agentify`), kamu **tidak perlu mengubah apa pun di laptop** — cukup buka sesi baru di Codex / Antigravity / OpenCode.

---

## Menghubungkan Laptop Tanpa Public IP (Manual / Tailscale / Cloudflare Tunnel)

Lihat panduan lengkap SSH, Tailscale, dan Cloudflare Tunnel di [`config/client-templates/ssh-and-tunnels.md`](config/client-templates/ssh-and-tunnels.md) serta template siap pakai:
- **Antigravity**: [`config/client-templates/antigravity-mcp.json`](config/client-templates/antigravity-mcp.json)
- **Codex CLI**: [`config/client-templates/codex-config.toml`](config/client-templates/codex-config.toml)
- **OpenCode**: [`config/client-templates/opencode.json`](config/client-templates/opencode.json)
- **Claude Desktop**: [`config/client-templates/claude-desktop-mcp.json`](config/client-templates/claude-desktop-mcp.json)

---

## Alur Harian (Admin Approval untuk Aksi Root)

Saat Antigravity / Codex / OpenCode mengajukan aksi root, Agentify akan memberi `request_id`. Di terminal SSH server kamu:

```bash
# 1. Lihat antrean request root yang menunggu izin
sudo agentify-approve list --status PENDING

# 2. Inspeksi detail perintah atau unified diff file sistem + fingerprint SHA-256
sudo agentify-approve inspect <request_id>

# 3. Setujui (memverifikasi ulang policy & hash anti-TOCTOU, membuat backup otomatis untuk file root)
sudo agentify-approve approve <request_id>

# Atau tolak:
sudo agentify-approve reject <request_id> --note "Tidak diperlukan"

# 4. Verifikasi integritas seluruh audit log hash-chain
sudo agentify-approve verify-audit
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
(Secara default mempertahankan audit log di `/var/log/agentify` dan backup di `/var/backups/agentify`.)
