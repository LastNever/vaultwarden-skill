---
name: vaultwarden
version: 1.1.1
description: Cross-platform, zero-exposure Bitwarden & self-hosted Vaultwarden credential manager for AI agents (Windows, macOS, Linux desktop & headless servers). Auto-selects rbw on Linux/macOS/WSL and official bw CLI on Windows, auto-unlocks via OS native keyrings/pass/pinentry, and injects secrets in-place without ever exposing plaintext passwords to LLM context or chat logs.
---

# Vaultwarden / Bitwarden Zero-Exposure Skill

Safely search, inspect metadata, and inject credentials from **Bitwarden** or self-hosted **Vaultwarden** across **Windows, macOS, Linux (Desktop & Headless Servers), and WSL** — without ever letting plaintext passwords enter the LLM context window or conversation logs.

## Architecture Overview

- **Unified zero-dependency CLI**: `scripts/vault.py` (pure Python 3 standard library).
- **Dual-backend auto-selection**:
  - **Linux / macOS / WSL**: prefers `rbw` (fast, in-memory `rbw-agent` with bundled headless Assuan pinentry bridge `scripts/rbw-pinentry`), falls back to `bw`.
  - **Windows (native)**: automatically uses official `bw` CLI (`doy/rbw` does not compile on native Windows).
- **Cross-platform auto-unlock credential stores**:
  - Windows: Windows Credential Manager (DPAPI via `Advapi32.dll`, backwards-compatible with legacy `Vaultwarden/Master`)
  - macOS: macOS Keychain (`/usr/bin/security`)
  - Linux Desktop: Secret Service / GNOME Keyring / KWallet (`secret-tool`)
  - Linux Headless: GPG-encrypted `pass`, `chmod 600` credential file, or ephemeral `VW_*` env vars

---

## Mandatory Security Rules (Highest Priority)

1. **NEVER read or echo plaintext secrets into stdout / LLM context**:
   - **FORBIDDEN**: running raw `rbw get <item>`, `bw get password <item>`, `bw get item <item>`, or echoing `$VAULT_SECRET` / `$env:VAULT_SECRET`.
   - Always use `scripts/vault.py search` and `scripts/vault.py get-meta` for discovery — both strictly strip passwords, TOTP seeds, notes content, and custom field values.
2. **In-Place Secret Injection Only**:
   - Every secret (password, TOTP code, notes, custom field) MUST be consumed directly by the target command inside a child process via `scripts/vault.py inject`.
   - When stdout is non-TTY (normal AI agent execution), `vault.py inject` automatically scrubs any accidental echo of the secret with `[REDACTED]`.
3. **Never pass master passwords in CLI arguments or chat**:
   - If the vault is not configured yet, instruct the user to run `python <skill_dir>/scripts/vault.py setup` interactively in their own terminal. Never ask the user to paste passwords or API secrets into chat.

---

## Quick Command Reference

Locate `<SKILL_DIR>` as the directory containing this `SKILL.md` (and `<PY>` as `python3` on Linux/macOS or `python` on Windows).

### 1. Auto-Install Backend CLI & Diagnose Environment

If `doctor` reports that neither `rbw` nor `bw` is installed, run `install-cli` automatically (zero-sudo: installs `rbw` via package manager on Linux/macOS or downloads the official standalone `bw-oss` binary into the skill's managed `bin/` directory on Windows / non-root Linux):

```bash
# Auto-install the right CLI backend for this OS (rbw on Linux/macOS, standalone bw on Windows/fallback)
python3 "<SKILL_DIR>/scripts/vault.py" install-cli

# Full platform / CLI / credential store diagnostic
python3 "<SKILL_DIR>/scripts/vault.py" doctor

# Compact JSON status (backend, server URL, lock state, stored credential check)
python3 "<SKILL_DIR>/scripts/vault.py" status
```

### 2. First-Time Setup (Run by User Interactively)

```bash
python3 "<SKILL_DIR>/scripts/vault.py" setup
```

Supports configuring official Bitwarden or any self-hosted Vaultwarden URL, email, optional Personal API Key (recommended for automated headless login / 2FA), and master password into the OS credential store, then auto-configures `rbw` (including headless `pinentry`) or `bw` and runs initial login/unlock/sync.

### 3. Safe Discovery (Sanitized Metadata Only)

```bash
# Search entries (returns id, name, folder, username, uris only — no secrets)
python3 "<SKILL_DIR>/scripts/vault.py" search "github"
python3 "<SKILL_DIR>/scripts/vault.py" search --folder "Infra" "postgres"

# Inspect one entry's metadata (username, uris, has_password, has_totp, has_notes, custom_field_names)
python3 "<SKILL_DIR>/scripts/vault.py" get-meta "prod-db"
python3 "<SKILL_DIR>/scripts/vault.py" get-meta "prod-db" --folder "Infra" --user "admin"

# Sync latest entries from server
python3 "<SKILL_DIR>/scripts/vault.py" sync
```

### 4. In-Place Secret Injection (Zero Exposure)

**Option A — Environment variable injection (shell command):**

```bash
# Linux / macOS / WSL
python3 "<SKILL_DIR>/scripts/vault.py" inject "my-api-token" \
  --cmd 'curl -fsS -H "Authorization: Bearer $VAULT_SECRET" https://api.example.com/v1/me'

# Windows (PowerShell)
python "<SKILL_DIR>/scripts/vault.py" inject "my-api-token" \
  --cmd 'curl.exe -fsS -H "Authorization: Bearer $env:VAULT_SECRET" https://api.example.com/v1/me'
```

**Option B — Stdin pipe injection (ideal for `docker login`, `gh auth`, etc.):**

```bash
python3 "<SKILL_DIR>/scripts/vault.py" inject "docker-hub" --stdin -- \
  docker login -u myuser --password-stdin
```

**Option C — Multi-field injection (password + username + live TOTP or custom field):**

```bash
# Inject password into MY_PASS, username into MY_USER, live TOTP into MY_OTP
python3 "<SKILL_DIR>/scripts/vault.py" inject "vpn-account" \
  --env-var MY_PASS --user-env MY_USER --totp-env MY_OTP \
  --cmd './connect-vpn.sh'

# Inject a custom field or secure note
python3 "<SKILL_DIR>/scripts/vault.py" inject "cloudflare" --field "field:api_token" \
  --env-var CLOUDFLARE_API_TOKEN --cmd 'wrangler whoami'
```

### 5. Lock / Profiles / Backend Override

```bash
# Lock local vault session
python3 "<SKILL_DIR>/scripts/vault.py" lock

# Use a specific profile or force backend
python3 "<SKILL_DIR>/scripts/vault.py" --profile work --backend rbw status
```

### Windows Legacy Wrapper Compatibility

`scripts/vault.ps1` is kept as a thin PowerShell shim forwarding to `scripts/vault.py` (`status`, `search`, `get-meta`, `sync`, `inject`, `setup`, `unlock`, `lock`).

### 6. Encrypted Relay Setup (Agent on a Remote Machine, No User Terminal)

When the agent runs on a headless/remote machine and the user has no terminal
there, the master password cannot be typed interactively and must never pass
through chat in plaintext. Use the end-to-end encrypted relay instead:

```bash
# 1. Agent: generate one-time keypair + offline input page, send page to user
python3 "<SKILL_DIR>/scripts/relay_setup.py" begin \
  --server-url "https://vault.example.com" --email "you@example.com" \
  --page-out ~/vaultwarden-relay.html

# 2. User: open the page locally, enter master password (+ optional API key),
#    copy the VWRELAY2.* ciphertext blob back through any channel (chat is fine)

# 3. Agent: decrypt locally, run setup, wipe the one-time private key
python3 "<SKILL_DIR>/scripts/relay_setup.py" complete --blob-file blob.txt
```

The page makes no network requests (CSP `default-src 'none'`), encrypts with
hybrid ChaCha20 + HMAC-SHA256 + RSA-OAEP in pure JavaScript (no WebCrypto
dependency, so local files on Android work), and the blob is bound to a
one-time session that expires in 15 minutes.

SSH key items (type 5) are supported via `--field ssh-private`,
`ssh-public`, and `ssh-fingerprint` on `inject`.

Attachments on `bw` backend are listed (sanitized metadata only: `id`,
`fileName`, `size`, `sizeName`) by `get-meta` and injected in-place via
`--field "attachment:<name_or_id>"` (use `--backend bw` on Linux/macOS, since
`rbw` does not natively support attachments).
