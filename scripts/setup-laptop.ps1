<#
.SYNOPSIS
    Agentify One-Line Laptop Setup (Windows PowerShell 5.1+ / 7+)
.DESCRIPTION
    Configures SSH key, ~/.ssh/config, and MCP client configs (Codex CLI, Antigravity, OpenCode)
    with backups and zero manual JSON/TOML editing.
#>
param(
    [string]$ServerHost = "",
    [string]$ServerName = "",
    [string]$Alias = "",
    [string]$RemoteUser = "agentify",
    [string]$Clients = "",
    [string]$HomeDir = "",
    [switch]$UseExistingKey,
    [switch]$NewKey,
    [switch]$DryRun,
    [switch]$SkipPing
)

$ErrorActionPreference = "Stop"

if (-not $ServerHost) { $ServerHost = $env:AGENTIFY_SERVER_HOST }
if (-not $ServerName) { $ServerName = $env:AGENTIFY_NAME }
$explicitAlias = if ($Alias) { $Alias } else { $env:AGENTIFY_ALIAS }
if (-not $Clients) { $Clients = if ($env:AGENTIFY_CLIENTS) { $env:AGENTIFY_CLIENTS } else { "auto" } }
if (-not $HomeDir) { $HomeDir = $HOME }
if ($env:AGENTIFY_DRY_RUN -eq "1") { $DryRun = $true }
if ($env:AGENTIFY_SKIP_PING -eq "1") { $SkipPing = $true }

function Read-TextOrEmpty {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return "" }
    $content = Get-Content -LiteralPath $Path -Raw
    if ($null -eq $content) { return "" }
    return [string]$content
}

function Write-Utf8NoBom {
    param([string]$Path, [string]$Content)
    $parent = Split-Path -Parent $Path
    if ($parent -and -not (Test-Path $parent)) {
        New-Item -ItemType Directory -Path $parent -Force | Out-Null
    }
    $enc = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($Path, $Content, $enc)
}

function Backup-IfExists {
    param([string]$Path)
    if (Test-Path $Path) {
        $stamp = (Get-Date).ToUniversalTime().ToString("yyyyMMddTHHmmssZ")
        $bak = "$Path.bak.$stamp"
        Copy-Item -Path $Path -Destination $bak -Force
        Write-Host "[agentify] Backup disimpan: $bak"
    }
}

Write-Host ""
Write-Host "========================================================================"
Write-Host "  AGENTIFY - SETUP OTOMATIS LAPTOP (WINDOWS)"
Write-Host "========================================================================"

if (-not $ServerHost) {
    $ServerHost = (Read-Host "Masukkan IP / Domain / Tailscale IP server Ubuntu/Debian kamu").Trim()
}
if (-not $ServerHost) {
    throw "ServerHost wajib diisi (IP, domain, atau Tailscale IP server)."
}

if (-not $ServerName -and -not $explicitAlias -and -not $DryRun -and -not [Console]::IsInputRedirected) {
    $ServerName = (Read-Host "Nama label server (kosongkan untuk default 'agentify', contoh: prod / vps2 / staging)").Trim()
}

if ($ServerName) {
    $cleanName = ($ServerName.ToLowerInvariant() -replace '[^a-z0-9_-]', '-').Trim('-')
    if (-not $cleanName) {
        throw "ServerName tidak valid. Gunakan huruf/angka (contoh: prod, vps2, staging)."
    }
    $McpName = if ($cleanName.StartsWith("agentify-")) { $cleanName } else { "agentify-$cleanName" }
    $Alias = if ($explicitAlias) { $explicitAlias } else { $McpName }
} else {
    $McpName = "agentify"
    $Alias = if ($explicitAlias) { $explicitAlias } else { "agentify-server" }
}

$sshDir = Join-Path $HomeDir ".ssh"
$dedicatedKey = Join-Path $sshDir "id_ed25519_agentify"
$existingCandidates = @(
    @(
        $dedicatedKey,
        (Join-Path $sshDir "id_ed25519"),
        (Join-Path $sshDir "id_rsa")
    ) | Where-Object { Test-Path $_ }
)

$selectedKey = $dedicatedKey
$createdNewKey = $false

if ($NewKey) {
    $selectedKey = $dedicatedKey
} elseif ($UseExistingKey) {
    if ($existingCandidates.Count -gt 0) {
        $selectedKey = $existingCandidates[0]
    } else {
        throw "Tidak ditemukan SSH key yang sudah ada di $sshDir."
    }
} elseif (Test-Path $dedicatedKey) {
    $selectedKey = $dedicatedKey
    Write-Host "[agentify] Menggunakan key Agentify yang sudah ada: $selectedKey"
} elseif ($existingCandidates.Count -gt 0) {
    $firstExisting = $existingCandidates[0]
    if ($DryRun) {
        $selectedKey = $firstExisting
        Write-Host "[dry-run] Akan memakai key yang sudah ada: $selectedKey"
    } else {
        Write-Host "Ditemukan SSH key yang sudah ada: $firstExisting"
        $choice = (Read-Host "Pakai key ini [1] (cocok jika server auto-detect) atau buat key khusus baru [2]? (Default: 1)").Trim()
        if ($choice -eq "2") {
            $selectedKey = $dedicatedKey
        } else {
            $selectedKey = $firstExisting
        }
    }
}

if (-not (Test-Path $selectedKey)) {
    if ($DryRun) {
        Write-Host "[dry-run] Akan membuat SSH key baru: $selectedKey"
    } else {
        if (-not (Test-Path $sshDir)) {
            New-Item -ItemType Directory -Path $sshDir -Force | Out-Null
        }
        cmd.exe /c "ssh-keygen -t ed25519 -f `"$selectedKey`" -N `"`" -C agentify -q"
        if ($LASTEXITCODE -ne 0 -or -not (Test-Path $selectedKey)) {
            throw "Gagal membuat SSH key menggunakan ssh-keygen."
        }
        $createdNewKey = $true
        Write-Host "[agentify] SSH key baru dibuat: $selectedKey"
    }
}

$pubKeyText = (Read-TextOrEmpty "$selectedKey.pub").Trim()

# Normalize identity path for ~/.ssh/config
$identityCfgPath = $selectedKey.Replace("\", "/")
$sshConfigPath = Join-Path $sshDir "config"
$hostBlock = @"
Host $Alias
    HostName $ServerHost
    User $RemoteUser
    IdentityFile "$identityCfgPath"
    IdentitiesOnly yes
    ServerAliveInterval 30
"@

if ($DryRun) {
    Write-Host "[dry-run] Akan menulis/memperbarui Host '$Alias' di $sshConfigPath"
} else {
    $existingSshCfg = Read-TextOrEmpty $sshConfigPath
    Backup-IfExists $sshConfigPath
    $pattern = "(?ms)^Host\s+" + [regex]::Escape($Alias) + "\s*\r?\n(?:[ \t]+.*\r?\n?)*"
    if ($existingSshCfg -match $pattern) {
        $updatedSshCfg = [regex]::Replace($existingSshCfg, $pattern, ($hostBlock.TrimEnd() + "`n"))
    } else {
        $sep = if ($existingSshCfg -and -not $existingSshCfg.EndsWith("`n")) { "`n`n" } elseif ($existingSshCfg) { "`n" } else { "" }
        $updatedSshCfg = $existingSshCfg + $sep + $hostBlock.TrimEnd() + "`n"
    }
    Write-Utf8NoBom -Path $sshConfigPath -Content $updatedSshCfg
    Write-Host "[agentify] SSH config diperbarui: $sshConfigPath (Host $Alias -> $ServerHost)"
}

# Resolve target AI clients
$codexDir = Join-Path $HomeDir ".codex"
$antigravityDir = Join-Path (Join-Path $HomeDir ".gemini") "antigravity"
$opencodeDir = Join-Path (Join-Path $HomeDir ".config") "opencode"

$targetList = @()
if ($Clients -eq "all") {
    $targetList = @("codex", "antigravity", "opencode")
} elseif ($Clients -eq "auto") {
    if (Test-Path $codexDir) { $targetList += "codex" }
    if (Test-Path $antigravityDir) { $targetList += "antigravity" }
    if (Test-Path $opencodeDir) { $targetList += "opencode" }
    if ($targetList.Count -eq 0) { $targetList = @("codex") }
} else {
    $targetList = $Clients.Split(",") | ForEach-Object { $_.Trim().ToLowerInvariant() } | Where-Object { $_ }
}

foreach ($client in $targetList) {
    switch ($client) {
        "codex" {
            $codexToml = Join-Path $codexDir "config.toml"
            $tomlBlock = @"
[mcp_servers.$McpName]
command = "ssh"
args = ["-T", "-o", "BatchMode=yes", "$Alias"]
"@
            if ($DryRun) {
                Write-Host "[dry-run] Akan mendaftarkan [mcp_servers.$McpName] di $codexToml"
            } else {
                $existingToml = Read-TextOrEmpty $codexToml
                Backup-IfExists $codexToml
                $tomlPat = "(?ms)^\[mcp_servers\." + [regex]::Escape($McpName) + "\]\s*\r?\n(?:(?!\[).*\r?\n?)*"
                if ($existingToml -match $tomlPat) {
                    $newToml = [regex]::Replace($existingToml, $tomlPat, ($tomlBlock.TrimEnd() + "`n"))
                } else {
                    $sep = if ($existingToml -and -not $existingToml.EndsWith("`n")) { "`n`n" } elseif ($existingToml) { "`n" } else { "" }
                    $newToml = $existingToml + $sep + $tomlBlock.TrimEnd() + "`n"
                }
                Write-Utf8NoBom -Path $codexToml -Content $newToml
                Write-Host "[agentify] Codex CLI dikonfigurasi ($McpName): $codexToml"
            }
        }
        "antigravity" {
            $agJsonPath = Join-Path $antigravityDir "mcp_config.json"
            if ($DryRun) {
                Write-Host "[dry-run] Akan mendaftarkan mcpServers.$McpName di $agJsonPath"
            } else {
                $obj = @{}
                if (Test-Path $agJsonPath) {
                    Backup-IfExists $agJsonPath
                    $raw = (Read-TextOrEmpty $agJsonPath).Trim()
                    if ($raw) {
                        $parsed = $raw | ConvertFrom-Json
                        $parsed.PSObject.Properties | ForEach-Object { $obj[$_.Name] = $_.Value }
                    }
                }
                if (-not $obj.ContainsKey("mcpServers") -or -not $obj["mcpServers"]) {
                    $obj["mcpServers"] = New-Object PSObject
                }
                $entry = [PSCustomObject]@{
                    command = "ssh"
                    args = @("-T", "-o", "BatchMode=yes", $Alias)
                }
                $obj["mcpServers"] | Add-Member -MemberType NoteProperty -Name $McpName -Value $entry -Force
                $jsonOut = ([PSCustomObject]$obj | ConvertTo-Json -Depth 16) + "`n"
                Write-Utf8NoBom -Path $agJsonPath -Content $jsonOut
                Write-Host "[agentify] Antigravity dikonfigurasi ($McpName): $agJsonPath"
            }
        }
        "opencode" {
            $ocJsonPath = Join-Path $opencodeDir "opencode.json"
            if ($DryRun) {
                Write-Host "[dry-run] Akan mendaftarkan mcp.$McpName di $ocJsonPath"
            } else {
                $obj = @{}
                if (Test-Path $ocJsonPath) {
                    Backup-IfExists $ocJsonPath
                    $raw = (Read-TextOrEmpty $ocJsonPath).Trim()
                    if ($raw) {
                        $parsed = $raw | ConvertFrom-Json
                        $parsed.PSObject.Properties | ForEach-Object { $obj[$_.Name] = $_.Value }
                    }
                }
                if (-not $obj.ContainsKey("mcp") -or -not $obj["mcp"]) {
                    $obj["mcp"] = New-Object PSObject
                }
                $entry = [PSCustomObject]@{
                    type = "local"
                    command = @("ssh", "-T", "-o", "BatchMode=yes", $Alias)
                    enabled = $true
                }
                $obj["mcp"] | Add-Member -MemberType NoteProperty -Name $McpName -Value $entry -Force
                $jsonOut = ([PSCustomObject]$obj | ConvertTo-Json -Depth 16) + "`n"
                Write-Utf8NoBom -Path $ocJsonPath -Content $jsonOut
                Write-Host "[agentify] OpenCode dikonfigurasi ($McpName): $ocJsonPath"
            }
        }
        default {
            Write-Warning "Client '$client' tidak dikenal (pilihan: codex, antigravity, opencode)."
        }
    }
}

$pingOk = $false
if (-not $DryRun -and -not $SkipPing) {
    Write-Host "[agentify] Menguji koneksi SSH MCP ke '$Alias'..."
    try {
        $pingReq = '{"jsonrpc":"2.0","id":1,"method":"ping"}'
        $pingOut = $pingReq | ssh -T -o StrictHostKeyChecking=accept-new -o BatchMode=yes -o ConnectTimeout=8 $Alias 2>$null
        if ($LASTEXITCODE -eq 0 -and ($pingOut -match '"result"')) {
            $pingOk = $true
            Write-Host "[OK] Koneksi MCP ke server '$Alias' berhasil!"
        } else {
            Write-Host "[INFO] Server belum merespons MCP ping (mungkin Agentify belum di-install di server atau key ini belum didaftarkan)."
        }
    } catch {
        Write-Host "[INFO] Tidak dapat menguji SSH ping sekarang: $($_.Exception.Message)"
    }
}

Write-Host ""
if (-not $pingOk -and $pubKeyText) {
    Write-Host "========================================================================"
    Write-Host "  JALANKAN 1 BARIS INI DI SERVER UBUNTU/DEBIAN KAMU:"
    Write-Host "========================================================================"
    Write-Host "curl -fsSL https://raw.githubusercontent.com/Andiansyah23/agentify/main/scripts/bootstrap.sh | sudo bash -s -- --ssh-pubkey `"$pubKeyText`""
    Write-Host "========================================================================"
} elseif ($pingOk) {
    Write-Host "Semuanya siap! Buka ulang Codex / Antigravity / OpenCode kamu dan mulai gunakan MCP '$McpName'."
}
