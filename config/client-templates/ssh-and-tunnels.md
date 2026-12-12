# SSH & Tunneling Guide untuk Agentify (Laptop Tanpa Public IP)

Laptop kamu **tidak pernah membutuhkan public IP** karena koneksi selalu dimulai keluar (*outbound*) dari laptop ke server Ubuntu/Debian.

## Cara Tercepat (Otomatis 1 Baris di Laptop)
- **Windows PowerShell:** `irm https://raw.githubusercontent.com/Andiansyah23/agentify/main/scripts/setup-laptop.ps1 | iex`
- **macOS / Linux:** `curl -fsSL https://raw.githubusercontent.com/Andiansyah23/agentify/main/scripts/setup-laptop.sh | bash`

Jika ingin setup manual, ikuti langkah berikut:

## 1. Buat SSH Key Khusus Agentify di Laptop
```bash
ssh-keygen -t ed25519 -f ~/.ssh/id_ed25519_agentify -C "agentify"
cat ~/.ssh/id_ed25519_agentify.pub
```
Tempel hasil `.pub` tersebut saat menjalankan installer Agentify di server.

## 2. Opsi A — Server Punya Public IP atau Satu LAN
Tambahkan ke `~/.ssh/config` di laptop:
```sshconfig
Host agentify-server
    HostName <SERVER_IP_OR_DOMAIN>
    User agentify
    IdentityFile ~/.ssh/id_ed25519_agentify
    IdentitiesOnly yes
    ServerAliveInterval 30
```

## 3. Opsi B — Server Juga Di Balik NAT (Pakai Tailscale — Paling Mudah & Aman)
1. Pasang Tailscale di server Ubuntu/Debian dan di laptop kamu.
2. Ambil Tailscale IP (`100.x.y.z`) atau MagicDNS server.
3. Isi `HostName` di `~/.ssh/config` dengan IP Tailscale tersebut:
```sshconfig
Host agentify-server
    HostName 100.x.y.z
    User agentify
    IdentityFile ~/.ssh/id_ed25519_agentify
    IdentitiesOnly yes
    ServerAliveInterval 30
```

## 4. Opsi C — Server Di Balik NAT (Pakai Cloudflare Tunnel)
1. Jalankan `cloudflared` tunnel di server yang mengarah ke `ssh://localhost:22` untuk hostname mis. `ssh.domainkamu.com`.
2. Pasang `cloudflared` di laptop, lalu tambahkan ke `~/.ssh/config`:
```sshconfig
Host agentify-server
    HostName ssh.domainkamu.com
    User agentify
    IdentityFile ~/.ssh/id_ed25519_agentify
    IdentitiesOnly yes
    ProxyCommand cloudflared access ssh --hostname %h
```

## 5. Tes Koneksi Sebelum Masuk ke Antigravity / Codex / OpenCode
```bash
printf '{"jsonrpc":"2.0","id":1,"method":"ping"}\n' | ssh -T -o BatchMode=yes agentify-server
```
Output yang benar:
```json
{"jsonrpc": "2.0", "id": 1, "result": {}}
```
Jika kamu mencoba menjalankan shell biasa (`ssh agentify-server`), koneksi tetap terkunci hanya pada protokol MCP (ForcedCommand `no-pty,no-port-forwarding`).
