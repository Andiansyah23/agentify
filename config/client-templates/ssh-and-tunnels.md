# SSH & Tunneling Guide (Laptop Tanpa Public IP)

Laptop kamu **tidak pernah membutuhkan public IP** karena koneksi selalu dimulai keluar (*outbound*) dari laptop ke server Ubuntu/Debian.

## 1. Buat SSH Key Khusus Agent di Laptop
```bash
ssh-keygen -t ed25519 -f ~/.ssh/id_ed25519_server_agent -C "ethical-server-agent"
cat ~/.ssh/id_ed25519_server_agent.pub
```
Tempel hasil `.pub` tersebut saat menjalankan `scripts/install.sh` di server.

## 2. Opsi A — Server Punya Public IP atau Satu LAN
Tambahkan ke `~/.ssh/config` di laptop:
```sshconfig
Host my-ubuntu-agent
    HostName <SERVER_IP_OR_DOMAIN>
    User server-agent
    IdentityFile ~/.ssh/id_ed25519_server_agent
    IdentitiesOnly yes
    ServerAliveInterval 30
```

## 3. Opsi B — Server Juga Di Balik NAT (Pakai Tailscale — Paling Mudah & Aman)
1. Pasang Tailscale di server Ubuntu/Debian dan di laptop kamu.
2. Ambil Tailscale IP (`100.x.y.z`) atau MagicDNS server.
3. Isi `HostName` di `~/.ssh/config` dengan IP Tailscale tersebut:
```sshconfig
Host my-ubuntu-agent
    HostName 100.x.y.z
    User server-agent
    IdentityFile ~/.ssh/id_ed25519_server_agent
    IdentitiesOnly yes
    ServerAliveInterval 30
```

## 4. Opsi C — Server Di Balik NAT (Pakai Cloudflare Tunnel)
1. Jalankan `cloudflared` tunnel di server yang mengarah ke `ssh://localhost:22` untuk hostname mis. `ssh.domainkamu.com`.
2. Pasang `cloudflared` di laptop, lalu tambahkan ke `~/.ssh/config`:
```sshconfig
Host my-ubuntu-agent
    HostName ssh.domainkamu.com
    User server-agent
    IdentityFile ~/.ssh/id_ed25519_server_agent
    IdentitiesOnly yes
    ProxyCommand cloudflared access ssh --hostname %h
```

## 5. Tes Koneksi Sebelum Masuk ke Antigravity / Codex / OpenCode
```bash
printf '{"jsonrpc":"2.0","id":1,"method":"ping"}\n' | ssh -T -o BatchMode=yes my-ubuntu-agent
```
Output yang benar:
```json
{"jsonrpc": "2.0", "id": 1, "result": {}}
```
Jika kamu mencoba menjalankan shell biasa (`ssh my-ubuntu-agent`), koneksi akan tetap terkunci hanya pada protokol MCP (ForcedCommand `no-pty,no-port-forwarding`).
