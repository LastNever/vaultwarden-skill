#!/usr/bin/env python3
"""Headless Assuan Pinentry bridge for `rbw` (doy/rbw).

Implements the exact Assuan pinentry protocol expected by `rbw-agent`:
  - Sends initial `OK Pleased to meet you` greeting.
  - Handles SETTITLE / SETPROMPT / SETDESC / SETERROR / OPTION commands.
  - On GETPIN, reads the matching secret (Master Password, API key client_id,
    or API key client_secret) directly from the OS secure credential store
    without ever exposing secrets on CLI arguments or stdout logs.
  - Guardrail: if `rbw-agent` sends SETERROR (meaning the previous attempt was
    rejected), immediately cancels instead of retrying bad credentials.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Optional

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from cred_store import detect_platform, get_profile_config, load_secrets


def _sanitize_pinentry_value(value: str) -> str:
    # Assuan `D <data>\n` is line-delimited; strip CR/LF to prevent protocol injection.
    return value.replace("\r", "").replace("\n", "")


def _resolve_secret(prompt: str, desc: str) -> Optional[str]:
    profile_name = os.environ.get("VW_PROFILE") or os.environ.get("RBW_PROFILE") or None
    prof = get_profile_config(profile_name)
    plat = detect_platform()
    secrets = load_secrets(prof["profile"], prof.get("store", "auto"), plat)

    prompt_low = prompt.lower().strip()
    desc_low = desc.lower().strip()

    # Exact prompts from doy/rbw src/bin/rbw-agent/actions.rs:
    #   "API key client__id"
    #   "API key client__secret"
    #   "Master Password"
    if "client__id" in prompt_low or "client_id" in prompt_low or "client id" in prompt_low:
        return secrets.client_id if secrets and secrets.client_id else None

    if "client__secret" in prompt_low or "client_secret" in prompt_low or "client secret" in prompt_low:
        return secrets.client_secret if secrets and secrets.client_secret else None

    if "master password" in prompt_low or "unlock" in desc_low or "password" in prompt_low:
        return secrets.password if secrets and secrets.password else None

    # 2FA / OTP fallback (only if explicitly supplied via transient env var)
    if any(k in prompt_low or k in desc_low for k in ("authenticator", "two-step", "2fa", "code", "yubikey", "email")):
        otp = os.environ.get("VW_2FA_CODE", "").strip()
        return otp or None

    return None


def run_pinentry(stdin=None, stdout=None) -> int:
    inp = stdin or sys.stdin
    out = stdout or sys.stdout

    prompt = ""
    desc = ""
    last_error = ""

    out.write("OK Pleased to meet you\n")
    out.flush()

    for raw_line in inp:
        line = raw_line.strip()
        if not line:
            continue

        parts = line.split(" ", 1)
        cmd = parts[0].upper()
        arg = parts[1] if len(parts) > 1 else ""

        if cmd == "SETPROMPT":
            prompt = arg
            out.write("OK\n")
            out.flush()
        elif cmd == "SETDESC":
            desc = arg
            out.write("OK\n")
            out.flush()
        elif cmd == "SETERROR":
            last_error = arg
            out.write("OK\n")
            out.flush()
        elif cmd in ("SETTITLE", "SETKEYINFO", "SETOK", "SETCANCEL", "SETNOTOK", "OPTION", "RESET"):
            if cmd == "RESET":
                prompt = ""
                desc = ""
                last_error = ""
            out.write("OK\n")
            out.flush()
        elif cmd == "GETPIN":
            if last_error:
                # Do not loop retries on rejected credentials; fail fast to avoid lockouts.
                out.write("ERR 83886179 Stored credential rejected; run vault.py setup\n")
                out.flush()
                continue

            secret = _resolve_secret(prompt, desc)
            if not secret:
                out.write("ERR 83886179 Missing credential for prompt; run vault.py setup\n")
                out.flush()
            else:
                safe_val = _sanitize_pinentry_value(secret)
                out.write(f"D {safe_val}\n")
                out.write("OK\n")
                out.flush()
        elif cmd == "CONFIRM":
            out.write("OK\n")
            out.flush()
        elif cmd == "BYE":
            out.write("OK closing connection\n")
            out.flush()
            break
        else:
            out.write("OK\n")
            out.flush()

    return 0


if __name__ == "__main__":
    raise SystemExit(run_pinentry())
