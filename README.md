<div align="center">

# 🔐 Vaultwarden Skill

**Zero-Exposure, Cross-Platform Bitwarden & Vaultwarden Credential Manager for AI Agents**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.9+](https://img.shields.io/badge/Python-3.9%2B%20(stdlib%20only)-3776AB?logo=python&logoColor=white)](scripts/vault.py)
[![Platforms](https://img.shields.io/badge/OS-Windows%20%7C%20macOS%20%7C%20Linux%20(GUI%20%26%20Headless)-2ea44f)](#platform--backend-matrix)
[![Backends](https://img.shields.io/badge/Backends-rbw%20%2B%20bw-175DDC?logo=bitwarden&logoColor=white)](#platform--backend-matrix)
[![Agent Skills](https://img.shields.io/badge/Standard-Agent%20Skills%20(SKILL.md)-7c3aed)](SKILL.md)

**English** | [简体中文](README.zh-CN.md)

</div>

---

Give your AI coding agent (Claude Code, Kettu, Cursor, Codex, OpenClaw, Antigravity, etc.) **seamless, automated access** to your **Bitwarden** or **self-hosted Vaultwarden** vault — **without ever leaking a single plaintext password into the LLM context window, API telemetry, or chat logs.**

---

## 📦 Installation

### ⚡ Fastest Way: Copy One Sentence to Your AI Agent

Paste this single sentence into **Claude Code, Kettu, Cursor, Codex, OpenClaw, or Antigravity** — your agent will install the skill, automatically install the right CLI backend (`rbw` or standalone `bw`, no Node.js or `sudo` needed), and verify everything with `doctor`:

```text
Install the Vaultwarden skill from https://github.com/LastNever/vaultwarden-skill, run `vault.py install-cli` to set up the right backend CLI for my OS, verify with `vault.py doctor`, and then give me the exact `setup` command to run in my own terminal.
```

> **Security note**: Your AI handles the entire installation and verification. Only the final `setup` command (where you enter your Vaultwarden master password / API key) runs in **your own terminal** so secrets never touch chat.

### Alternative: Manual CLI Install

```bash
# 1. Install the skill via Agent Skills CLI (or clone manually)
npx skills add LastNever/vaultwarden-skill -g -y

# 2. Auto-install the CLI backend (no manual brew/npm/sudo hunting needed!)
#    - Linux / macOS: installs `rbw` via package manager, or falls back to standalone `bw`
#    - Windows: downloads standalone `bw.exe` into %APPDATA%\vaultwarden-skill\bin (no Node.js / admin needed)
python3 scripts/vault.py install-cli
```

<details>
<summary>Manual backend installation commands (optional, if you prefer managing CLIs yourself)</summary>

- **Linux (`rbw`)**:
  ```bash
  sudo apt install rbw        # Debian / Ubuntu (testing/forky)
  sudo pacman -S rbw          # Arch Linux
  sudo dnf install rbw        # Fedora / EPEL
  apk add rbw                 # Alpine
  cargo install --locked rbw  # Any Linux / macOS via Cargo
  ```
- **macOS (`rbw`)**:
  ```bash
  brew install rbw
  ```
- **Windows Native (`bw`)**:
  ```powershell
  npm install -g @bitwarden/cli
  # or: winget install Bitwarden.CLI / scoop install bitwarden-cli
  ```

</details>

---

## 🚨 Why MCP Is the Wrong Architecture for Bitwarden / Vaultwarden

Many developers reach for a Bitwarden MCP server first — and quickly hit two fundamental problems:

### 1. Security Flaw: MCP Tool Results Leak Plaintext Secrets Directly Into the LLM

By design, an MCP tool (`get_password`, `get_login`, etc.) returns its result as a JSON tool response **directly into the LLM's context window**:

```mermaid
flowchart LR
    subgraph BAD["❌ Typical Bitwarden MCP Server"]
        direction LR
        V1[("Vaultwarden / Bitwarden")] -->|"plaintext password"| M1["MCP Server"]
        M1 -->|"tool result (PLAINTEXT!)"| L1["LLM Context & Cloud API"]
        L1 -->|"persisted in transcripts"| LOG1["Chat History & Logs"]
    end

    subgraph GOOD["✅ Vaultwarden Skill (Zero-Exposure In-Place Injection)"]
        direction LR
        V2[("Vaultwarden / Bitwarden")] -->|"metadata only (sanitized)"| A2["AI Agent / LLM"]
        A2 -->|"vault.py inject 'entry' -- cmd"| S2["vault.py (Local Subprocess)"]
        V2 -.->|"secret stays in local RAM"| S2
        S2 -->|"env var / stdin only"| C2["Target CLI (curl / docker / ssh)"]
        C2 -->|"auto-[REDACTED] stdout"| A2
    end
```

Even if an MCP server's prompt warns the model *"please don't repeat this password"*, **the damage is already done**:
- The plaintext password has already been transmitted to the model provider's inference API.
- It is stored in local session transcripts, audit logs, and potentially prompt caches.
- Most MCP servers also require storing your Master Password and API Secret in **plaintext files on disk** (`*_FILE`).

### 2. Compatibility Flaw: Most Bitwarden MCP Servers Don't Work With Vaultwarden Anyway

| MCP Server Category | Examples | Works with Self-Hosted Vaultwarden? | Reads Personal Vault Passwords? |
| :--- | :--- | :---: | :---: |
| **Bitwarden Public API MCPs** | `WYRE-AI`, `mrfentmen` | ❌ No (enterprise org API) | ❌ No (admin metadata only: members/groups/events) |
| **Bitwarden Secrets Manager (`bws`) MCPs** | `mguttmann/the-real-bitwarden` | ❌ No (**Vaultwarden does not support `bws`**) | ❌ No (separate enterprise product) |
| **Local `bw`-based MCPs** | `@foreverworks/mcp-bitwarden` | ⚠️ Partial (needs plaintext password files) | ⚠️ Yes — **but returns plaintext passwords to the LLM!** |
| **This Skill (`vaultwarden-skill`)** | `LastNever/vaultwarden-skill` | ✅ **Full native support** (`rbw` + `bw`) | ✅ **Zero-exposure in-place injection only** |

> **Core philosophy**: An AI agent should know **which** credential exists (`search` / `get-meta`) and tell a trusted local helper **where** to inject it (`inject`), while **never seeing the secret bytes itself**.

---

## ✨ Key Features

- **🔒 Strict Zero-Exposure Design**: No `get-password` command exists. Secrets flow exclusively through child-process environment variables (`VAULT_SECRET`) or `--stdin` pipes, with automatic `[REDACTED]` scrubbing on captured stdout/stderr.
- **⚡ Dual-Backend Auto-Selection (`rbw` + `bw`)**:
  - Uses **`rbw`** (Rust Bitwarden CLI with fast in-memory `rbw-agent`) on **Linux (Desktop & Headless), macOS, and WSL**.
  - Automatically uses official **`bw` CLI** on **native Windows** (since upstream [`doy/rbw#100`](https://github.com/doy/rbw/issues/100) relies on POSIX `daemonize`/Unix sockets and does not compile on native Windows) and as a fallback anywhere `rbw` isn't installed.
- **🤖 Fully Automated Headless Login & Unlock**:
  - Includes a zero-dependency **Assuan Pinentry bridge** (`scripts/rbw-pinentry`) built against `doy/rbw`'s exact protocol (`Master Password`, `API key client__id`, `API key client__secret`), with fail-fast lockout protection on `SETERROR`.
  - Uses `--passwordenv` and `BW_CLIENTID`/`BW_CLIENTSECRET` for `bw` so your master password **never appears in `ps` process arguments**.
- **🔑 Native OS Credential Storage Everywhere**:
  - **Windows**: Windows Credential Manager (DPAPI via pure Python `ctypes` → `Advapi32.dll`, zero C#/PowerShell compilation overhead).
  - **macOS**: macOS Keychain via `/usr/bin/security -i` (stdin mode — secrets never hit argv).
  - **Linux Desktop**: Secret Service / GNOME Keyring / KWallet (`secret-tool`).
  - **Linux Headless Server**: GPG-encrypted `pass` (preferred if initialized) or `0600` permission-locked local file, plus ephemeral `VW_*` env vars for CI/containers.
- **🪶 Zero External Python Dependencies**: Pure Python 3.9+ standard library. No `pip install`, no virtualenv required.

---

## 🖥️ Platform & Backend Matrix

| Environment | Default CLI Backend | Default Credential Store | Auto-Unlock Mechanism |
| :--- | :---: | :---: | :--- |
| **Linux Headless Server (SSH/CLI)** | `rbw` *(fallback: `bw`)* | `pass` (GPG) → `file` (`0600`) | Bundled `rbw-pinentry` Assuan bridge |
| **Linux Desktop (GNOME / KDE)** | `rbw` *(fallback: `bw`)* | `secret-tool` (libsecret) | Bundled `rbw-pinentry` Assuan bridge |
| **macOS** | `rbw` *(fallback: `bw`)* | macOS Keychain (`security`) | Bundled `rbw-pinentry` Assuan bridge |
| **Windows (WSL)** | `rbw` *(fallback: `bw`)* | `pass` → `file` (`0600`) | Bundled `rbw-pinentry` Assuan bridge |
| **Windows (Native)** | `bw` *(official CLI)* | Windows Credential Manager (DPAPI) | `bw unlock --passwordenv` |
| **CI / Docker Containers** | `rbw` or `bw` | `VW_*` env vars | Ephemeral env overlay |

---

## 🚀 Guided Setup & Auto-Login

Run the interactive setup wizard **once** in your own terminal (never inside an AI chat):

```bash
python3 scripts/vault.py setup
```

The wizard will:
1. Auto-detect your OS, desktop vs. headless environment, installed CLIs (`rbw`/`bw`), and strongest available credential store.
2. Prompt for your **Server URL** (official `https://vault.bitwarden.com` or your self-hosted Vaultwarden URL), **Email**, optional **Personal API Key** *(Web Vault → Settings → Security → Keys — recommended to bypass interactive CAPTCHA/2FA)*, and **Master Password** (hidden input).
3. Save secrets into your OS native store and non-secret metadata into `~/.config/vaultwarden-skill/config.json` (or `%APPDATA%\vaultwarden-skill\config.json` on Windows).
4. Automatically configure `rbw` (pointing `pinentry` to `scripts/rbw-pinentry`, running `rbw register`, `rbw login`, `rbw unlock`, `rbw sync`) or `bw` (`bw config server`, `bw login --apikey`, `bw unlock`, `bw sync`).

Verify everything is green with:

```bash
python3 scripts/vault.py doctor
```

### Non-Interactive / Headless Server Setup

```bash
export VW_MASTER_PASSWORD="..."
export VW_CLIENT_ID="user.xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
export VW_CLIENT_SECRET="..."

python3 scripts/vault.py setup \
  --non-interactive \
  --server-url "https://vault.example.com" \
  --email "you@example.com" \
  --store pass
```

---

## 🛠️ Usage Examples

### Safe Discovery (Sanitized Metadata Only)

```bash
# Search entries — passwords, TOTP seeds, and notes are NEVER returned
python3 scripts/vault.py search "cloudflare"

# Inspect metadata for a single item
python3 scripts/vault.py get-meta "cloudflare-prod"
```

Example `get-meta` output:
```json
{
  "id": "a1b2c3d4-...",
  "name": "cloudflare-prod",
  "folder": "Infra",
  "username": "ops@example.com",
  "uris": ["https://dash.cloudflare.com"],
  "has_password": true,
  "has_totp": true,
  "has_notes": true,
  "custom_field_names": ["api_token", "account_id"]
}
```

### In-Place Secret Injection (Zero Exposure)

```bash
# 1. Inject password into $VAULT_SECRET (Linux / macOS)
python3 scripts/vault.py inject "my-service-api" \
  --cmd 'curl -fsS -H "Authorization: Bearer $VAULT_SECRET" https://api.example.com/status'

# 2. Inject password into $env:VAULT_SECRET (Windows PowerShell)
python scripts/vault.py inject "my-service-api" \
  --cmd 'curl.exe -fsS -H "Authorization: Bearer $env:VAULT_SECRET" https://api.example.com/status'

# 3. Pipe secret directly to stdin (no shell involved!)
python3 scripts/vault.py inject "ghcr-token" --stdin -- \
  docker login ghcr.io -u myuser --password-stdin

# 4. Inject custom field + username + live TOTP simultaneously
python3 scripts/vault.py inject "corp-vpn" \
  --field password --env-var VPN_PASS \
  --user-env VPN_USER \
  --totp-env VPN_OTP \
  --cmd './connect.sh'

# 5. Inject a custom Bitwarden field
python3 scripts/vault.py inject "cloudflare-prod" \
  --field "field:api_token" \
  --env-var CLOUDFLARE_API_TOKEN \
  --cmd 'wrangler whoami'
```

### Multi-Profile Support

```bash
python3 scripts/vault.py --profile work setup
python3 scripts/vault.py --profile work search "aws"
```

---

## 🧪 Running Tests

```bash
python3 -m unittest discover -s tests -v
```

---

## 📄 License

[MIT](LICENSE)
