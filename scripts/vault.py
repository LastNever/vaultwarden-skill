#!/usr/bin/env python3
"""Cross-platform, zero-exposure Vaultwarden / Bitwarden CLI helper for AI Agents.

Architecture:
  - Dual-backend auto-selection:
      * Linux (GUI & Headless / WSL) & macOS: prefers `rbw` (fast, in-memory agent
        with custom headless Assuan pinentry bridge), falls back to official `bw`.
      * Windows (native): automatically uses official `bw` CLI (doy/rbw lacks native
        Windows support: https://github.com/doy/rbw/issues/100).
  - Cross-platform secure credential store:
      Windows DPAPI Credential Manager | macOS Keychain | Linux secret-tool |
      Linux headless `pass` (GPG) | chmod 600 restricted file | CI env overlay.
  - Zero-Exposure Security Model:
      * `search` and `get-meta` return strictly sanitized JSON metadata only.
      * No `get-password` command exists — secrets are ONLY consumed in-place via
        `inject`, passed exclusively through child-process env vars or stdin, with
        automatic stdout/stderr redaction when running under non-TTY (AI agents).
"""

from __future__ import annotations

import argparse
import getpass
import io
import json
import os
import platform
import shutil
import stat
import subprocess
import sys
import urllib.request
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from cred_store import (
    OFFICIAL_BITWARDEN_URL,
    PlatformInfo,
    VaultSecrets,
    detect_platform,
    find_cli,
    get_bin_dir,
    get_config_path,
    get_profile_config,
    get_store,
    load_config,
    load_secrets,
    save_config,
)


def _json_out(data: Any) -> None:
    print(json.dumps(data, ensure_ascii=False, indent=2))


def _normalize_url(url: str) -> str:
    url = (url or "").strip().rstrip("/")
    return url or OFFICIAL_BITWARDEN_URL


def _is_official_url(url: str) -> bool:
    norm = _normalize_url(url).lower()
    return norm in (
        "https://vault.bitwarden.com",
        "https://bitwarden.com",
        "https://api.bitwarden.com",
    )


def _ensure_pinentry_executable() -> Path:
    shim = SCRIPT_DIR / "rbw-pinentry"
    py_script = SCRIPT_DIR / "rbw_pinentry.py"
    if os.name != "nt":
        for p in (shim, py_script):
            if p.exists():
                cur = stat.S_IMODE(p.stat().st_mode)
                if not (cur & stat.S_IXUSR):
                    try:
                        os.chmod(p, cur | 0o700)
                    except OSError:
                        pass
    return shim


def _install_hints(os_name: str) -> Dict[str, str]:
    if os_name == "windows":
        return {
            "bw": "npm install -g @bitwarden/cli  (or: winget install Bitwarden.CLI / scoop install bitwarden-cli)",
            "note": "doy/rbw does not support native Windows (see doy/rbw#100); official `bw` CLI is used natively on Windows, or use `rbw` inside WSL.",
        }
    if os_name == "macos":
        return {
            "rbw": "brew install rbw",
            "bw": "brew install bitwarden-cli  (or: npm install -g @bitwarden/cli)",
        }
    return {
        "rbw": "Debian/Ubuntu: sudo apt install rbw | Arch: sudo pacman -S rbw | Fedora: sudo dnf install rbw | Alpine: apk add rbw | Cargo: cargo install --locked rbw",
        "bw": "npm install -g @bitwarden/cli",
    }


def _resolve_backend(prof: Dict[str, Any], plat: PlatformInfo, override: Optional[str] = None) -> str:
    choice = (override or prof.get("backend") or "auto").lower()
    if choice == "rbw":
        if plat.os_name == "windows":
            raise RuntimeError(
                "Backend `rbw` is not supported on native Windows (see doy/rbw#100). "
                "Use `--backend bw` on Windows, or run inside WSL."
            )
        if not plat.has_rbw:
            raise RuntimeError(f"`rbw` is not installed. Install it via:\n  {_install_hints(plat.os_name)['rbw']}")
        return "rbw"
    if choice == "bw":
        if not plat.has_bw:
            raise RuntimeError(f"`bw` is not installed. Install it via:\n  {_install_hints(plat.os_name)['bw']}")
        return "bw"
    # auto
    if plat.os_name != "windows" and plat.has_rbw:
        return "rbw"
    if plat.has_bw:
        return "bw"
    hints = _install_hints(plat.os_name)
    hint_lines = "\n".join(f"  - {k}: {v}" for k, v in hints.items())
    raise RuntimeError(f"Neither `rbw` nor `bw` CLI was found in PATH.\nInstall one of:\n{hint_lines}")


# ---------------------------------------------------------------------------
# Backend Adapters
# ---------------------------------------------------------------------------


def _sanitize_attachments(raw_attachments: Any) -> List[Dict[str, Any]]:
    result: List[Dict[str, Any]] = []
    for att in raw_attachments or []:
        if not isinstance(att, dict):
            continue
        aid = att.get("id")
        fname = att.get("fileName")
        if not (aid or fname):
            continue
        result.append(
            {
                "id": aid,
                "fileName": fname,
                "size": att.get("size"),
                "sizeName": att.get("sizeName"),
            }
        )
    return result


class VaultBackend:
    name: str = "base"

    def __init__(self, prof: Dict[str, Any], plat: PlatformInfo) -> None:
        self.prof = prof
        self.plat = plat
        self.profile = prof["profile"]
        self.server_url = _normalize_url(prof.get("server_url") or "")

    def configure_and_authenticate(self, secrets: VaultSecrets) -> Dict[str, Any]:
        raise NotImplementedError

    def status(self) -> Dict[str, Any]:
        raise NotImplementedError

    def unlock(self) -> None:
        raise NotImplementedError

    def lock(self) -> None:
        raise NotImplementedError

    def sync(self) -> None:
        raise NotImplementedError

    def search(self, query: str = "", folder: Optional[str] = None, limit: int = 50) -> List[Dict[str, Any]]:
        raise NotImplementedError

    def get_meta(self, query: str, folder: Optional[str] = None, user: Optional[str] = None) -> Dict[str, Any]:
        raise NotImplementedError

    def get_secret_field(
        self, query: str, field: str = "password", folder: Optional[str] = None, user: Optional[str] = None
    ) -> str:
        raise NotImplementedError


class RbwBackend(VaultBackend):
    """Fast Linux / macOS / WSL backend powered by doy/rbw + headless pinentry bridge."""

    name = "rbw"

    def _exe(self) -> str:
        if not self.plat.rbw_path:
            raise RuntimeError("`rbw` executable not found in PATH.")
        return self.plat.rbw_path

    def _env(self, extra: Optional[Dict[str, str]] = None) -> Dict[str, str]:
        env = os.environ.copy()
        env["VW_PROFILE"] = self.profile
        if self.profile != "default":
            env["RBW_PROFILE"] = self.profile
        if extra:
            env.update(extra)
        return env

    def _run(
        self, args: List[str], check: bool = True, extra_env: Optional[Dict[str, str]] = None
    ) -> subprocess.CompletedProcess:
        proc = subprocess.run(
            [self._exe(), *args],
            capture_output=True,
            text=True,
            env=self._env(extra_env),
        )
        if check and proc.returncode != 0:
            err = (proc.stderr or proc.stdout or "").strip()
            raise RuntimeError(f"rbw {' '.join(args[:2])} failed: {err}")
        return proc

    def _read_rbw_config(self) -> Dict[str, Any]:
        proc = self._run(["config", "show"], check=False)
        if proc.returncode == 0 and proc.stdout.strip():
            try:
                return json.loads(proc.stdout)
            except json.JSONDecodeError:
                pass
        return {}

    def _ensure_rbw_configured(self, email: Optional[str] = None) -> None:
        pinentry_path = str(_ensure_pinentry_executable())
        cfg = self._read_rbw_config()

        target_email = email or self.prof.get("email") or ""
        if target_email and cfg.get("email") != target_email:
            self._run(["config", "set", "email", target_email])

        if self.server_url:
            if _is_official_url(self.server_url):
                if cfg.get("base_url"):
                    self._run(["config", "unset", "base_url"], check=False)
            elif cfg.get("base_url") != self.server_url:
                self._run(["config", "set", "base_url", self.server_url])

        if cfg.get("pinentry") != pinentry_path:
            self._run(["config", "set", "pinentry", pinentry_path])

        lock_timeout = str(self.prof.get("lock_timeout", 3600))
        if str(cfg.get("lock_timeout")) != lock_timeout:
            self._run(["config", "set", "lock_timeout", lock_timeout], check=False)

        sync_interval = str(self.prof.get("sync_interval", 3600))
        if str(cfg.get("sync_interval")) != sync_interval:
            self._run(["config", "set", "sync_interval", sync_interval], check=False)

    def configure_and_authenticate(self, secrets: VaultSecrets) -> Dict[str, Any]:
        self._ensure_rbw_configured(email=secrets.email)
        # Restart agent so updated pinentry / server config takes effect immediately
        self._run(["stop-agent"], check=False)

        registered = False
        if secrets.has_api_key():
            self._run(["register"])
            registered = True

        self._run(["login"])
        self._run(["unlock"])
        self._run(["sync"])
        return {
            "backend": self.name,
            "registered_with_api_key": registered,
            "pinentry": str(_ensure_pinentry_executable()),
            "vault_status": "unlocked",
        }

    def status(self) -> Dict[str, Any]:
        cfg = self._read_rbw_config()
        unlocked_proc = self._run(["unlocked"], check=False)
        vault_status = "unlocked" if unlocked_proc.returncode == 0 else "locked"
        return {
            "server_url": cfg.get("base_url") or OFFICIAL_BITWARDEN_URL,
            "email": cfg.get("email") or self.prof.get("email") or "",
            "vault_status": vault_status,
            "pinentry": cfg.get("pinentry") or "",
            "session_active": vault_status == "unlocked",
        }

    def unlock(self) -> None:
        self._ensure_rbw_configured()
        unlocked_proc = self._run(["unlocked"], check=False)
        if unlocked_proc.returncode == 0:
            return
        self._run(["unlock"])

    def lock(self) -> None:
        self._run(["lock"], check=False)

    def sync(self) -> None:
        self.unlock()
        self._run(["sync"])

    def search(self, query: str = "", folder: Optional[str] = None, limit: int = 50) -> List[Dict[str, Any]]:
        self.unlock()
        if query:
            args = ["search", "--raw"]
            if folder:
                args += ["--folder", folder]
            args.append(query)
        else:
            args = ["list", "--raw"]
        proc = self._run(args)
        raw_items = json.loads(proc.stdout) if proc.stdout.strip() else []
        results: List[Dict[str, Any]] = []
        for item in raw_items:
            if not isinstance(item, dict):
                continue
            item_folder = item.get("folder")
            if folder and not query and item_folder != folder:
                continue
            uris_raw = item.get("uris") or []
            uris = [u.get("uri") if isinstance(u, dict) else str(u) for u in uris_raw if u]
            results.append(
                {
                    "id": item.get("id"),
                    "name": item.get("name"),
                    "folder": item_folder,
                    "username": item.get("user"),
                    "uris": uris,
                }
            )
            if len(results) >= limit:
                break
        return results

    def _get_raw_item(self, query: str, folder: Optional[str] = None, user: Optional[str] = None) -> Dict[str, Any]:
        self.unlock()
        args = ["get", "--raw", "--ignorecase"]
        if folder:
            args += ["--folder", folder]
        args.append(query)
        if user:
            args.append(user)
        proc = self._run(args)
        return json.loads(proc.stdout)

    def get_meta(self, query: str, folder: Optional[str] = None, user: Optional[str] = None) -> Dict[str, Any]:
        item = self._get_raw_item(query, folder=folder, user=user)
        data = item.get("data") or {}
        uris_raw = data.get("uris") or []
        uris = [u.get("uri") if isinstance(u, dict) else str(u) for u in uris_raw if u]
        custom_fields = [
            f.get("name") for f in (item.get("fields") or []) if isinstance(f, dict) and f.get("name")
        ]
        # Strictly strip password, totp secret, notes content, history, and custom field values!
        return {
            "id": item.get("id"),
            "name": item.get("name"),
            "folder": item.get("folder"),
            "username": data.get("username"),
            "uris": uris,
            "has_password": bool(data.get("password")),
            "has_totp": bool(data.get("totp")),
            "has_notes": bool(item.get("notes")),
            "custom_field_names": custom_fields,
            "attachments": [],
        }

    def get_secret_field(
        self, query: str, field: str = "password", folder: Optional[str] = None, user: Optional[str] = None
    ) -> str:
        self.unlock()
        field_low = field.lower()
        if field_low.startswith("attachment:"):
            raise RuntimeError("The 'rbw' backend does not support attachments. Re-run with `--backend bw`.")
        if field_low == "totp":
            args = ["code", "--ignorecase"]
            if folder:
                args += ["--folder", folder]
            args.append(query)
            if user:
                args.append(user)
            proc = self._run(args)
            val = proc.stdout.strip()
            if not val:
                raise RuntimeError(f"No TOTP configured for entry '{query}'.")
            return val

        item = self._get_raw_item(query, folder=folder, user=user)
        data = item.get("data") or {}
        if field_low == "password":
            val = data.get("password")
            if not val:
                raise RuntimeError(f"Entry '{query}' has no password.")
            return str(val)
        if field_low == "username":
            val = data.get("username")
            if not val:
                raise RuntimeError(f"Entry '{query}' has no username.")
            return str(val)
        if field_low == "notes":
            val = item.get("notes")
            if not val:
                raise RuntimeError(f"Entry '{query}' has no notes.")
            return str(val)
        if field_low.startswith("field:"):
            target_name = field[6:]
            for f in item.get("fields") or []:
                if isinstance(f, dict) and f.get("name") == target_name:
                    val = f.get("value")
                    if val is not None:
                        return str(val)
            raise RuntimeError(f"Custom field '{target_name}' not found on entry '{query}'.")
        raise ValueError(
            f"Unsupported field '{field}'. Use password|username|totp|notes|ssh-private|ssh-public|ssh-fingerprint|field:<name>|attachment:<name_or_id>."
        )


class BwBackend(VaultBackend):
    """Cross-platform official Bitwarden CLI (`bw`) backend — primary on Windows, fallback elsewhere."""

    name = "bw"

    def __init__(self, prof: Dict[str, Any], plat: PlatformInfo) -> None:
        super().__init__(prof, plat)
        self._session: Optional[str] = os.environ.get("BW_SESSION") or None

    def _exe(self) -> str:
        if not self.plat.bw_path:
            raise RuntimeError("`bw` executable not found in PATH.")
        return self.plat.bw_path

    def _run(
        self,
        args: List[str],
        check: bool = True,
        extra_env: Optional[Dict[str, str]] = None,
        use_session: bool = True,
    ) -> subprocess.CompletedProcess:
        env = os.environ.copy()
        if use_session and self._session:
            env["BW_SESSION"] = self._session
        if extra_env:
            env.update(extra_env)
        proc = subprocess.run(
            [self._exe(), *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            env=env,
        )
        if check and proc.returncode != 0:
            err = (proc.stderr or proc.stdout or "").strip()
            raise RuntimeError(f"bw {' '.join(args[:2])} failed: {err}")
        return proc

    def _bw_status(self) -> Dict[str, Any]:
        proc = self._run(["status"], check=False)
        if proc.stdout.strip():
            try:
                return json.loads(proc.stdout)
            except json.JSONDecodeError:
                pass
        return {"status": "unknown", "serverUrl": None}

    def _ensure_server_config(self) -> Dict[str, Any]:
        st = self._bw_status()
        configured_url = _normalize_url(st.get("serverUrl") or "")
        target_url = _normalize_url(self.prof.get("server_url") or "")
        # Only reconfigure server when explicitly configured in profile and different
        if self.prof.get("server_url") and configured_url.rstrip("/") != target_url.rstrip("/"):
            if st.get("status") != "unauthenticated":
                self._run(["logout"], check=False, use_session=False)
            self._run(["config", "server", target_url], use_session=False)
            st = self._bw_status()
        return st

    def _ensure_unlocked(self, secrets_override: Optional[VaultSecrets] = None) -> str:
        st = self._ensure_server_config()
        if st.get("status") == "unlocked" and self._session:
            return self._session

        secrets = secrets_override or load_secrets(self.profile, self.prof.get("store", "auto"), self.plat)
        if not secrets or not secrets.has_password():
            raise RuntimeError(
                f"No stored credential found for profile '{self.profile}'. "
                "Please run: python scripts/vault.py setup"
            )

        if st.get("status") == "unauthenticated":
            if secrets.has_api_key():
                self._run(
                    ["login", "--apikey"],
                    extra_env={
                        "BW_CLIENTID": secrets.client_id,
                        "BW_CLIENTSECRET": secrets.client_secret,
                    },
                    use_session=False,
                )
            else:
                email = secrets.email or self.prof.get("email")
                if not email:
                    raise RuntimeError("Missing email address for `bw login`. Re-run `setup`.")
                login_args = ["login", email, "--passwordenv", "BW_PASSWORD", "--raw"]
                otp = os.environ.get("VW_2FA_CODE", "").strip()
                method = os.environ.get("VW_2FA_METHOD", "").strip()
                if otp:
                    login_args += ["--method", method or "0", "--code", otp]
                proc = self._run(
                    login_args,
                    extra_env={"BW_PASSWORD": secrets.password},
                    use_session=False,
                )
                session = proc.stdout.strip()
                if session:
                    self._session = session
                    return session

        proc = self._run(
            ["unlock", "--passwordenv", "BW_PASSWORD", "--raw"],
            extra_env={"BW_PASSWORD": secrets.password},
            use_session=False,
        )
        session = proc.stdout.strip()
        if not session:
            raise RuntimeError("`bw unlock` returned an empty session token.")
        self._session = session
        return session

    def configure_and_authenticate(self, secrets: VaultSecrets) -> Dict[str, Any]:
        self._ensure_unlocked(secrets_override=secrets)
        self._run(["sync"])
        return {
            "backend": self.name,
            "authenticated_with_api_key": secrets.has_api_key(),
            "vault_status": "unlocked",
        }

    def status(self) -> Dict[str, Any]:
        st = self._bw_status()
        return {
            "server_url": st.get("serverUrl") or OFFICIAL_BITWARDEN_URL,
            "email": st.get("userEmail") or self.prof.get("email") or "",
            "vault_status": st.get("status") or "unknown",
            "session_active": bool(self._session and st.get("status") == "unlocked"),
        }

    def unlock(self) -> None:
        self._ensure_unlocked()

    def lock(self) -> None:
        self._run(["lock"], check=False)
        self._session = None

    def sync(self) -> None:
        self._ensure_unlocked()
        self._run(["sync"])

    def _folder_map(self) -> Dict[str, str]:
        proc = self._run(["list", "folders"], check=False)
        if proc.returncode != 0 or not proc.stdout.strip():
            return {}
        try:
            folders = json.loads(proc.stdout)
            return {f["id"]: f["name"] for f in folders if isinstance(f, dict) and f.get("id")}
        except json.JSONDecodeError:
            return {}

    def search(self, query: str = "", folder: Optional[str] = None, limit: int = 50) -> List[Dict[str, Any]]:
        self._ensure_unlocked()
        args = ["list", "items"]
        if query:
            args += ["--search", query]
        proc = self._run(args)
        items = json.loads(proc.stdout) if proc.stdout.strip() else []
        fmap = self._folder_map()
        results: List[Dict[str, Any]] = []
        for item in items:
            if not isinstance(item, dict):
                continue
            fname = fmap.get(item.get("folderId") or "")
            if folder and fname != folder:
                continue
            login = item.get("login") or {}
            uris = [u.get("uri") for u in (login.get("uris") or []) if isinstance(u, dict) and u.get("uri")]
            results.append(
                {
                    "id": item.get("id"),
                    "name": item.get("name"),
                    "type": item.get("type"),
                    "folder": fname,
                    "username": login.get("username"),
                    "uris": uris,
                    "has_notes": bool(item.get("notes")),
                    "has_attachments": bool(item.get("attachments")),
                    "revisionDate": item.get("revisionDate"),
                }
            )
            if len(results) >= limit:
                break
        return results

    def _find_item(self, query: str, folder: Optional[str] = None, user: Optional[str] = None) -> Dict[str, Any]:
        self._ensure_unlocked()
        # Try direct `bw get item` first (handles UUIDs and unique exact names)
        if not folder and not user:
            direct = self._run(["get", "item", query], check=False)
            if direct.returncode == 0 and direct.stdout.strip():
                return json.loads(direct.stdout)

        proc = self._run(["list", "items", "--search", query])
        items = json.loads(proc.stdout) if proc.stdout.strip() else []
        fmap = self._folder_map() if folder else {}

        candidates = []
        q_low = query.lower()
        for item in items:
            if not isinstance(item, dict):
                continue
            if folder and fmap.get(item.get("folderId") or "") != folder:
                continue
            login = item.get("login") or {}
            if user and (login.get("username") or "").lower() != user.lower():
                continue
            candidates.append(item)

        if not candidates:
            raise RuntimeError(f"No entry matched '{query}'.")
        exact = [c for c in candidates if (c.get("name") or "").lower() == q_low or c.get("id") == query]
        if len(exact) == 1:
            return exact[0]
        if len(candidates) == 1:
            return candidates[0]
        names = ", ".join(f"{c.get('name')} ({c.get('id')})" for c in candidates[:5])
        raise RuntimeError(f"Multiple entries matched '{query}': {names}. Specify exact ID, --user, or --folder.")

    def get_meta(self, query: str, folder: Optional[str] = None, user: Optional[str] = None) -> Dict[str, Any]:
        item = self._find_item(query, folder=folder, user=user)
        login = item.get("login") or {}
        uris = [u.get("uri") for u in (login.get("uris") or []) if isinstance(u, dict) and u.get("uri")]
        custom_fields = [
            f.get("name") for f in (item.get("fields") or []) if isinstance(f, dict) and f.get("name")
        ]
        fmap = self._folder_map()
        return {
            "id": item.get("id"),
            "name": item.get("name"),
            "folder": fmap.get(item.get("folderId") or ""),
            "username": login.get("username"),
            "uris": uris,
            "has_password": bool(login.get("password")),
            "has_totp": bool(login.get("totp")),
            "has_notes": bool(item.get("notes")),
            "has_ssh_key": bool((item.get("sshKey") or {}).get("privateKey")),
            "custom_field_names": custom_fields,
            "attachments": _sanitize_attachments(item.get("attachments")),
        }

    def get_secret_field(
        self, query: str, field: str = "password", folder: Optional[str] = None, user: Optional[str] = None
    ) -> str:
        item = self._find_item(query, folder=folder, user=user)
        item_id = item.get("id")
        field_low = field.lower()
        if field_low == "totp":
            proc = self._run(["get", "totp", str(item_id)])
            val = proc.stdout.strip()
            if not val:
                raise RuntimeError(f"No TOTP configured for entry '{query}'.")
            return val

        login = item.get("login") or {}
        if field_low in ("ssh-private", "ssh-public", "ssh-fingerprint"):
            ssh_key = item.get("sshKey") or {}
            key_map = {"ssh-private": "privateKey", "ssh-public": "publicKey",
                       "ssh-fingerprint": "keyFingerprint"}
            val = ssh_key.get(key_map[field_low])
            if not val:
                raise RuntimeError(f"Entry '{query}' has no SSH key {field_low}.")
            return str(val)
        if field_low == "password":
            val = login.get("password")
            if not val:
                raise RuntimeError(f"Entry '{query}' has no password.")
            return str(val)
        if field_low == "username":
            val = login.get("username")
            if not val:
                raise RuntimeError(f"Entry '{query}' has no username.")
            return str(val)
        if field_low == "notes":
            val = item.get("notes")
            if not val:
                raise RuntimeError(f"Entry '{query}' has no notes.")
            return str(val)
        if field_low.startswith("attachment:"):
            target = field[11:]
            if not target:
                raise ValueError("Attachment name or id must not be empty. Use attachment:<name_or_id>.")
            attachments = [a for a in (item.get("attachments") or []) if isinstance(a, dict)]
            by_id = [a for a in attachments if a.get("id") == target]
            if len(by_id) == 1:
                matched = by_id[0]
            else:
                by_name = [a for a in attachments if a.get("fileName") == target]
                if len(by_name) == 1:
                    matched = by_name[0]
                elif len(by_name) > 1:
                    ids = ", ".join(str(a.get("id")) for a in by_name)
                    raise RuntimeError(
                        f"Multiple attachments named '{target}' on entry '{query}': {ids}. "
                        "Specify attachment:<id>."
                    )
                else:
                    raise RuntimeError(f"Attachment '{target}' not found on entry '{query}'.")
            att_id = matched.get("id")
            if not att_id:
                raise RuntimeError(f"Attachment '{target}' on entry '{query}' is missing an id.")
            proc = self._run(["get", "attachment", str(att_id), "--itemid", str(item_id), "--raw"])
            return proc.stdout
        if field_low.startswith("field:"):
            target_name = field[6:]
            for f in item.get("fields") or []:
                if isinstance(f, dict) and f.get("name") == target_name:
                    val = f.get("value")
                    if val is not None:
                        return str(val)
            raise RuntimeError(f"Custom field '{target_name}' not found on entry '{query}'.")
        raise ValueError(
            f"Unsupported field '{field}'. Use password|username|totp|notes|ssh-private|ssh-public|ssh-fingerprint|field:<name>|attachment:<name_or_id>."
        )


def _make_backend(prof: Dict[str, Any], plat: PlatformInfo, override: Optional[str] = None) -> VaultBackend:
    bname = _resolve_backend(prof, plat, override)
    if bname == "rbw":
        return RbwBackend(prof, plat)
    return BwBackend(prof, plat)


# ---------------------------------------------------------------------------
# Safe Redaction & In-Place Injection
# ---------------------------------------------------------------------------


def redact_text(text: str, secrets: List[str]) -> str:
    result = text
    for sec in secrets:
        if sec and len(sec) >= 3:
            result = result.replace(sec, "[REDACTED]")
    return result


def run_injected_command(
    cmd_argv: List[str],
    shell_cmd: Optional[str],
    injected_env: Dict[str, str],
    secrets_to_redact: List[str],
    pipe_stdin: Optional[str] = None,
    redact: bool = True,
    shell_override: Optional[str] = None,
) -> int:
    child_env = os.environ.copy()
    child_env.update(injected_env)

    if shell_cmd is not None:
        if shell_override:
            exec_argv = [shell_override, "-c", shell_cmd]
        elif sys.platform == "win32":
            pwsh = shutil.which("pwsh") or shutil.which("powershell") or "powershell"
            exec_argv = [pwsh, "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", shell_cmd]
        else:
            exec_argv = ["/bin/sh", "-c", shell_cmd]
    else:
        exec_argv = cmd_argv

    if not exec_argv:
        raise ValueError("No target command provided. Pass `-- <command...>` or `--cmd \"...\"`.")

    if redact:
        proc = subprocess.run(
            exec_argv,
            env=child_env,
            input=pipe_stdin,
            capture_output=True,
            text=True,
        )
        if proc.stdout:
            sys.stdout.write(redact_text(proc.stdout, secrets_to_redact))
            sys.stdout.flush()
        if proc.stderr:
            sys.stderr.write(redact_text(proc.stderr, secrets_to_redact))
            sys.stderr.flush()
        return proc.returncode

    proc = subprocess.run(
        exec_argv,
        env=child_env,
        input=pipe_stdin,
        text=pipe_stdin is not None,
    )
    return proc.returncode


# ---------------------------------------------------------------------------
# CLI Command Handlers
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# Auto-Install CLI Helpers (zero-sudo standalone bw-oss + native rbw pkg mgr)
# ---------------------------------------------------------------------------

BW_RELEASES_API = "https://api.github.com/repos/bitwarden/clients/releases?per_page=20"


def _select_bw_asset_prefix(os_name: str, machine: str) -> str:
    arch = (machine or "").lower()
    is_arm64 = arch in ("arm64", "aarch64")
    if os_name == "windows":
        return "bw-oss-windows-"
    if os_name == "macos":
        return "bw-oss-macos-arm64-" if is_arm64 else "bw-oss-macos-"
    if os_name == "linux":
        return "bw-oss-linux-arm64-" if is_arm64 else "bw-oss-linux-"
    raise RuntimeError(f"Unsupported OS for standalone bw binary: {os_name}")


def _pick_bw_release_asset(releases: List[Dict[str, Any]], os_name: str, machine: str) -> Tuple[str, str, str]:
    prefix = _select_bw_asset_prefix(os_name, machine)
    for rel in releases:
        tag = str(rel.get("tag_name") or "")
        if not tag.startswith("cli-v"):
            continue
        for asset in rel.get("assets") or []:
            name = str(asset.get("name") or "")
            url = str(asset.get("browser_download_url") or "")
            if name.startswith(prefix) and name.endswith(".zip") and url:
                return tag, name, url
    raise RuntimeError(f"Could not find a matching Bitwarden CLI release asset ({prefix}*.zip).")


def _install_standalone_bw(plat: PlatformInfo, dry_run: bool = False) -> Dict[str, Any]:
    machine = platform.machine()
    prefix = _select_bw_asset_prefix(plat.os_name, machine)
    target_name = "bw.exe" if plat.os_name == "windows" else "bw"
    dest = get_bin_dir() / target_name

    if dry_run:
        return {
            "ok": True,
            "dry_run": True,
            "backend": "bw",
            "method": "github-release-standalone",
            "asset_prefix": prefix,
            "destination": str(dest),
        }

    req = urllib.request.Request(
        BW_RELEASES_API,
        headers={"Accept": "application/vnd.github+json", "User-Agent": "vaultwarden-skill"},
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        releases = json.loads(resp.read().decode("utf-8"))

    tag, asset_name, url = _pick_bw_release_asset(releases, plat.os_name, machine)

    dl_req = urllib.request.Request(url, headers={"User-Agent": "vaultwarden-skill"})
    with urllib.request.urlopen(dl_req, timeout=120) as resp:
        zip_bytes = resp.read()

    dest.parent.mkdir(parents=True, exist_ok=True)
    extracted = False
    with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
        for member in zf.infolist():
            if member.is_dir():
                continue
            if Path(member.filename).name.lower() == target_name.lower():
                data = zf.read(member)
                tmp_dest = dest.with_suffix(dest.suffix + ".tmp")
                tmp_dest.write_bytes(data)
                if os.name != "nt":
                    os.chmod(tmp_dest, 0o755)
                tmp_dest.replace(dest)
                extracted = True
                break

    if not extracted:
        raise RuntimeError(f"Expected binary '{target_name}' not found inside {asset_name}.")

    ver = subprocess.run([str(dest), "--version"], capture_output=True, text=True, timeout=20)
    if ver.returncode != 0:
        raise RuntimeError(f"Downloaded bw failed verification: {(ver.stderr or ver.stdout).strip()}")

    return {
        "ok": True,
        "backend": "bw",
        "method": "github-release-standalone",
        "release": tag,
        "asset": asset_name,
        "path": str(dest),
        "version": ver.stdout.strip(),
    }


def _can_run_passwordless_sudo() -> bool:
    if os.name == "nt":
        return False
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        return True
    if not shutil.which("sudo"):
        return False
    try:
        proc = subprocess.run(["sudo", "-n", "true"], capture_output=True, timeout=3)
        return proc.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def _plan_rbw_install_cmd(plat: PlatformInfo) -> Optional[Tuple[str, List[str]]]:
    if plat.os_name == "windows":
        return None
    if shutil.which("brew"):
        return ("brew", ["brew", "install", "rbw"])
    if plat.os_name == "linux":
        if shutil.which("nix-env"):
            return ("nix-env", ["nix-env", "-iA", "nixpkgs.rbw"])
        if _can_run_passwordless_sudo():
            prefix = [] if (hasattr(os, "geteuid") and os.geteuid() == 0) else ["sudo", "-n"]
            if shutil.which("pacman"):
                return ("pacman", [*prefix, "pacman", "-S", "--noconfirm", "rbw"])
            if shutil.which("dnf"):
                return ("dnf", [*prefix, "dnf", "install", "-y", "rbw"])
            if shutil.which("apk"):
                return ("apk", [*prefix, "apk", "add", "--no-cache", "rbw"])
            if shutil.which("apt-get"):
                return ("apt-get", [*prefix, "sh", "-c", "apt-get update && apt-get install -y rbw"])
    if shutil.which("cargo"):
        return ("cargo", ["cargo", "install", "--locked", "rbw"])
    return None


def cmd_install_cli(args: argparse.Namespace) -> int:
    plat = detect_platform()
    choice = (args.backend or "auto").lower()

    if choice == "rbw" and plat.os_name == "windows":
        raise RuntimeError(
            "`rbw` is not supported on native Windows (see doy/rbw#100). Use `--backend bw` or run inside WSL."
        )

    if not args.force:
        if choice in ("auto", "rbw") and plat.os_name != "windows" and plat.has_rbw:
            _json_out({"ok": True, "already_installed": True, "backend": "rbw", "path": plat.rbw_path})
            return 0
        if choice == "bw" and plat.has_bw:
            _json_out({"ok": True, "already_installed": True, "backend": "bw", "path": plat.bw_path})
            return 0
        if choice == "auto" and plat.os_name == "windows" and plat.has_bw:
            _json_out({"ok": True, "already_installed": True, "backend": "bw", "path": plat.bw_path})
            return 0

    # Windows or explicit bw -> standalone official bw-oss binary (zero admin / zero Node.js)
    if choice == "bw" or plat.os_name == "windows":
        res = _install_standalone_bw(plat, dry_run=args.dry_run)
        _json_out(res)
        return 0

    # Linux / macOS with auto or rbw -> try package manager for rbw first
    plan = _plan_rbw_install_cmd(plat)
    if plan:
        method, cmd = plan
        if args.dry_run:
            _json_out({"ok": True, "dry_run": True, "backend": "rbw", "method": method, "command": cmd})
            return 0
        proc = subprocess.run(cmd, capture_output=True, text=True)
        if proc.returncode == 0:
            rbw_exe = find_cli("rbw")
            _json_out({"ok": True, "backend": "rbw", "method": method, "path": rbw_exe})
            return 0
        if args.no_fallback or choice == "rbw":
            err = (proc.stderr or proc.stdout or "").strip()
            raise RuntimeError(f"Failed to install `rbw` via {method}: {err}")

    if args.no_fallback or choice == "rbw":
        raise RuntimeError(
            "No passwordless package manager or cargo found to install `rbw`. "
            f"Install manually:\n  {_install_hints(plat.os_name)['rbw']}"
        )

    # Zero-sudo fallback on Linux/macOS: standalone official bw-oss binary in managed bin/
    res = _install_standalone_bw(plat, dry_run=args.dry_run)
    res["note"] = "Installed standalone `bw` as zero-sudo fallback because `rbw` could not be auto-installed."
    _json_out(res)
    return 0


def cmd_doctor(args: argparse.Namespace) -> int:
    plat = detect_platform()
    prof = get_profile_config(args.profile)
    secrets = load_secrets(prof["profile"], prof.get("store", "auto"), plat)

    backend_name = None
    backend_error = None
    vault_info: Dict[str, Any] = {}
    try:
        backend = _make_backend(prof, plat, args.backend)
        backend_name = backend.name
        vault_info = backend.status()
    except Exception as exc:
        backend_error = str(exc)

    report = {
        "platform": {
            "os": plat.os_name,
            "is_wsl": plat.is_wsl,
            "is_headless": plat.is_headless,
            "python": sys.version.split()[0],
        },
        "clis": {
            "rbw": plat.rbw_path,
            "bw": plat.bw_path,
            "active_backend": backend_name,
            "recommended_backend": plat.recommended_backend,
            "install_hints": _install_hints(plat.os_name) if not backend_name else None,
        },
        "credential_store": {
            "configured": prof.get("store", "auto"),
            "recommended": plat.recommended_store,
            "available": plat.available_stores,
            "has_master_password": bool(secrets and secrets.has_password()),
            "has_api_key": bool(secrets and secrets.has_api_key()),
        },
        "profile": {
            "name": prof["profile"],
            "config_file": str(get_config_path()),
            "server_url": prof.get("server_url") or vault_info.get("server_url") or OFFICIAL_BITWARDEN_URL,
            "email": prof.get("email") or vault_info.get("email") or "",
        },
        "vault": vault_info,
        "error": backend_error,
    }
    _json_out(report)
    return 0 if not backend_error else 1


def cmd_setup(args: argparse.Namespace) -> int:
    plat = detect_platform()
    cfg = load_config()
    profile_name = args.profile or cfg.get("default_profile") or "default"
    existing_prof = cfg.get("profiles", {}).get(profile_name, {})

    interactive = not args.non_interactive and sys.stdin.isatty()

    if interactive:
        print("=== Vaultwarden / Bitwarden Skill Setup ===")
        print(
            f"Detected OS: {plat.os_name}"
            f"{' (WSL)' if plat.is_wsl else ''}"
            f"{' [headless]' if plat.is_headless else ' [desktop]'}"
        )
        print(f"Detected CLIs: rbw={'yes' if plat.has_rbw else 'no'}, bw={'yes' if plat.has_bw else 'no'}")
        print(f"Available credential stores: {', '.join(plat.available_stores)} (recommended: {plat.recommended_store})")
        print()

    default_url = args.server_url or existing_prof.get("server_url") or OFFICIAL_BITWARDEN_URL
    if args.server_url:
        server_url = _normalize_url(args.server_url)
    elif interactive:
        raw_url = input(f"Server URL [{default_url}]: ").strip()
        server_url = _normalize_url(raw_url or default_url)
    else:
        server_url = _normalize_url(default_url)

    default_email = args.email or os.environ.get("VW_EMAIL") or existing_prof.get("email") or ""
    if args.email:
        email = args.email.strip()
    elif interactive:
        prompt_email = f"Account Email [{default_email}]: " if default_email else "Account Email: "
        email = (input(prompt_email).strip() or default_email).strip()
    else:
        email = default_email.strip()

    if not email:
        raise RuntimeError("Account email is required. Pass --email or enter it interactively.")

    # Master password (never passed via CLI argv)
    password = os.environ.get("VW_MASTER_PASSWORD", "")
    if not password and interactive:
        password = getpass.getpass("Master Password (hidden): ")
    if not password:
        raise RuntimeError(
            "Master password is required. Run interactively or supply VW_MASTER_PASSWORD via environment."
        )

    # Optional Personal API Key (strongly recommended for automated login & rbw register)
    client_id = args.client_id or os.environ.get("VW_CLIENT_ID", "")
    client_secret = os.environ.get("VW_CLIENT_SECRET", "")
    if interactive and not client_id:
        print(
            "\nPersonal API Key (optional, recommended for auto-login & 2FA bypass).\n"
            "Get it from Web Vault -> Settings -> Security -> Keys (leave blank to skip)."
        )
        client_id = input("API Key client_id (e.g. user.xxxx): ").strip()
        if client_id:
            client_secret = getpass.getpass("API Key client_secret (hidden): ").strip()

    backend_choice = args.backend or existing_prof.get("backend") or "auto"
    store_choice = args.store or existing_prof.get("store") or "auto"
    if interactive and not args.store and len(plat.available_stores) > 1:
        raw_store = input(
            f"Credential store ({'/'.join(plat.available_stores)}) [{plat.recommended_store}]: "
        ).strip()
        if raw_store:
            store_choice = raw_store

    store = get_store(store_choice, plat)
    secrets = VaultSecrets(
        email=email,
        password=password,
        client_id=client_id,
        client_secret=client_secret,
    )
    store.write(profile_name, secrets)

    cfg.setdefault("profiles", {})[profile_name] = {
        "server_url": server_url,
        "email": email,
        "backend": backend_choice,
        "store": store.name,
        "lock_timeout": args.lock_timeout,
        "sync_interval": args.sync_interval,
        "use_api_key": secrets.has_api_key(),
    }
    if args.set_default or not cfg.get("default_profile"):
        cfg["default_profile"] = profile_name
    cfg_path = save_config(cfg)

    prof = get_profile_config(profile_name)
    auth_result: Dict[str, Any] = {"skipped": True}
    if not args.skip_verify:
        backend = _make_backend(prof, plat, args.backend)
        auth_result = backend.configure_and_authenticate(secrets)

    _json_out(
        {
            "ok": True,
            "profile": profile_name,
            "config_file": str(cfg_path),
            "server_url": server_url,
            "email": email,
            "store": store.name,
            "has_api_key": secrets.has_api_key(),
            "auth": auth_result,
        }
    )
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    plat = detect_platform()
    prof = get_profile_config(args.profile)
    backend = _make_backend(prof, plat, args.backend)
    secrets = load_secrets(prof["profile"], prof.get("store", "auto"), plat)
    st = backend.status()
    _json_out(
        {
            "profile": prof["profile"],
            "os": plat.os_name,
            "is_headless": plat.is_headless,
            "backend": backend.name,
            "store": prof.get("store") if prof.get("store") != "auto" else plat.recommended_store,
            "server_url": st.get("server_url") or prof.get("server_url") or OFFICIAL_BITWARDEN_URL,
            "vault_status": st.get("vault_status"),
            "session_active": st.get("session_active", False),
            "has_stored_credential": bool(secrets and secrets.has_password()),
            "has_api_key": bool(secrets and secrets.has_api_key()),
        }
    )
    return 0


def cmd_unlock(args: argparse.Namespace) -> int:
    plat = detect_platform()
    prof = get_profile_config(args.profile)
    backend = _make_backend(prof, plat, args.backend)
    backend.unlock()
    _json_out({"ok": True, "backend": backend.name, "status": "unlocked"})
    return 0


def cmd_lock(args: argparse.Namespace) -> int:
    plat = detect_platform()
    prof = get_profile_config(args.profile)
    backend = _make_backend(prof, plat, args.backend)
    backend.lock()
    _json_out({"ok": True, "backend": backend.name, "status": "locked"})
    return 0


def cmd_sync(args: argparse.Namespace) -> int:
    plat = detect_platform()
    prof = get_profile_config(args.profile)
    backend = _make_backend(prof, plat, args.backend)
    backend.sync()
    _json_out({"ok": True, "backend": backend.name, "synced": True})
    return 0


def cmd_search(args: argparse.Namespace) -> int:
    plat = detect_platform()
    prof = get_profile_config(args.profile)
    backend = _make_backend(prof, plat, args.backend)
    items = backend.search(query=args.query or "", folder=args.folder, limit=args.limit)
    _json_out(items)
    return 0


def cmd_get_meta(args: argparse.Namespace) -> int:
    plat = detect_platform()
    prof = get_profile_config(args.profile)
    backend = _make_backend(prof, plat, args.backend)
    meta = backend.get_meta(query=args.query, folder=args.folder, user=args.user)
    _json_out(meta)
    return 0


def cmd_inject(args: argparse.Namespace) -> int:
    plat = detect_platform()
    prof = get_profile_config(args.profile)
    backend = _make_backend(prof, plat, args.backend)

    cmd_argv = list(args.target or [])
    if cmd_argv and cmd_argv[0] == "--":
        cmd_argv = cmd_argv[1:]

    if not args.cmd and not cmd_argv:
        raise ValueError("Provide a target command via `--cmd \"...\"` or `-- <command> [args...]`.")

    secret_val = backend.get_secret_field(args.query, field=args.field, folder=args.folder, user=args.user)
    injected_env: Dict[str, str] = {}
    secrets_to_redact: List[str] = [secret_val]

    pipe_stdin: Optional[str] = None
    if args.stdin:
        pipe_stdin = secret_val + ("\n" if args.stdin_newline else "")
    else:
        injected_env[args.env_var] = secret_val

    if args.user_env:
        uname = backend.get_secret_field(args.query, field="username", folder=args.folder, user=args.user)
        injected_env[args.user_env] = uname

    if args.totp_env:
        totp_code = backend.get_secret_field(args.query, field="totp", folder=args.folder, user=args.user)
        injected_env[args.totp_env] = totp_code
        secrets_to_redact.append(totp_code)

    if args.redact is not None:
        should_redact = args.redact
    else:
        # Redact automatically whenever stdout is captured/non-TTY (the normal AI agent execution mode)
        should_redact = not sys.stdout.isatty()

    return run_injected_command(
        cmd_argv=cmd_argv,
        shell_cmd=args.cmd,
        injected_env=injected_env,
        secrets_to_redact=secrets_to_redact,
        pipe_stdin=pipe_stdin,
        redact=should_redact,
        shell_override=args.shell,
    )


def cmd_reset(args: argparse.Namespace) -> int:
    plat = detect_platform()
    prof = get_profile_config(args.profile)
    profile_name = prof["profile"]
    deleted = False
    try:
        store = get_store(prof.get("store", "auto"), plat)
        deleted = store.delete(profile_name)
    except Exception:
        pass
    cfg = load_config()
    if profile_name in cfg.get("profiles", {}):
        del cfg["profiles"][profile_name]
        save_config(cfg)
    _json_out({"ok": True, "profile": profile_name, "credentials_deleted": deleted})
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="vault.py",
        description="Cross-platform, zero-exposure Vaultwarden / Bitwarden helper for AI Agents.",
    )
    p.add_argument("--profile", default=None, help="Named vault profile (default: config default_profile)")
    p.add_argument(
        "--backend",
        choices=["auto", "rbw", "bw"],
        default=None,
        help="Override CLI backend (auto prefers rbw on Linux/macOS and bw on Windows)",
    )

    sub = p.add_subparsers(dest="action", required=True)

    sp_doc = sub.add_parser("doctor", help="Diagnose OS, CLIs, credential store, and vault readiness")
    sp_doc.set_defaults(func=cmd_doctor)

    sp_inst = sub.add_parser("install-cli", help="Auto-install rbw (Linux/macOS) or standalone bw (Windows/fallback)")
    sp_inst.add_argument("--force", action="store_true", help="Re-install even if CLI is already available")
    sp_inst.add_argument("--dry-run", action="store_true", help="Show planned install method without modifying system")
    sp_inst.add_argument("--no-fallback", action="store_true", help="Do not fall back to standalone bw if rbw install is unavailable")
    sp_inst.set_defaults(func=cmd_install_cli)

    sp_setup = sub.add_parser("setup", help="Interactive or non-interactive setup & auto-login configuration")
    sp_setup.add_argument("--server-url", default=None, help="Bitwarden or self-hosted Vaultwarden URL")
    sp_setup.add_argument("--email", default=None, help="Account email")
    sp_setup.add_argument("--client-id", default=None, help="Personal API Key client_id (secret via VW_CLIENT_SECRET)")
    sp_setup.add_argument(
        "--store",
        choices=["auto", "wincred", "keychain", "secret-tool", "pass", "file"],
        default=None,
        help="Credential store for auto-unlock",
    )
    sp_setup.add_argument("--lock-timeout", type=int, default=3600, help="rbw agent lock timeout in seconds")
    sp_setup.add_argument("--sync-interval", type=int, default=3600, help="rbw background sync interval in seconds")
    sp_setup.add_argument("--non-interactive", action="store_true", help="Read credentials from env vars without prompts")
    sp_setup.add_argument("--skip-verify", action="store_true", help="Save config/credentials without testing login/sync")
    sp_setup.add_argument("--set-default", action="store_true", help="Set this profile as default")
    sp_setup.set_defaults(func=cmd_setup)

    sp_status = sub.add_parser("status", help="Show vault connection, backend, and unlock status")
    sp_status.set_defaults(func=cmd_status)

    sp_unlock = sub.add_parser("unlock", help="Auto-unlock vault using configured credential store")
    sp_unlock.set_defaults(func=cmd_unlock)

    sp_lock = sub.add_parser("lock", help="Lock the vault and clear active session")
    sp_lock.set_defaults(func=cmd_lock)

    sp_sync = sub.add_parser("sync", help="Sync local vault cache with remote server")
    sp_sync.set_defaults(func=cmd_sync)

    sp_search = sub.add_parser("search", help="Search entries (sanitized metadata only, never passwords)")
    sp_search.add_argument("query", nargs="?", default="", help="Search keyword")
    sp_search.add_argument("--folder", default=None, help="Filter by folder name")
    sp_search.add_argument("--limit", type=int, default=50, help="Max results to return")
    sp_search.set_defaults(func=cmd_search)

    sp_meta = sub.add_parser("get-meta", help="Get sanitized metadata for one entry (never passwords)")
    sp_meta.add_argument("query", help="Entry name or UUID")
    sp_meta.add_argument("--folder", default=None, help="Disambiguate by folder")
    sp_meta.add_argument("--user", default=None, help="Disambiguate by username")
    sp_meta.set_defaults(func=cmd_get_meta)

    sp_inj = sub.add_parser("inject", help="Inject secret in-place into child command env or stdin")
    sp_inj.add_argument("query", help="Entry name or UUID")
    sp_inj.add_argument(
        "--field",
        default="password",
        help="Field to inject: password | username | totp | notes | ssh-private | ssh-public | ssh-fingerprint | field:<custom_name> | attachment:<name_or_id>",
    )
    sp_inj.add_argument("--folder", default=None, help="Disambiguate by folder")
    sp_inj.add_argument("--user", default=None, help="Disambiguate by username")
    sp_inj.add_argument("--env-var", default="VAULT_SECRET", help="Target env var name (default: VAULT_SECRET)")
    sp_inj.add_argument("--user-env", default=None, help="Also inject entry username into this env var")
    sp_inj.add_argument("--totp-env", default=None, help="Also inject live TOTP code into this env var")
    sp_inj.add_argument("--stdin", action="store_true", help="Pipe secret to child command stdin instead of env var")
    sp_inj.add_argument("--stdin-newline", action="store_true", help="Append newline when using --stdin")
    sp_inj.add_argument("--cmd", default=None, help="Shell command string to execute with injected secret")
    sp_inj.add_argument("--shell", default=None, help="Override shell executable for --cmd")
    sp_inj.add_argument("--redact", dest="redact", action="store_true", default=None, help="Force output redaction")
    sp_inj.add_argument("--no-redact", dest="redact", action="store_false", help="Disable output redaction (for interactive TTYs)")
    sp_inj.add_argument("target", nargs="*", help="Target command after `--`")
    sp_inj.set_defaults(func=cmd_inject)

    sp_reset = sub.add_parser("reset", help="Delete stored credentials and profile config")
    sp_reset.set_defaults(func=cmd_reset)

    return p


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except KeyboardInterrupt:
        sys.stderr.write("Cancelled.\n")
        return 130
    except Exception as exc:
        sys.stderr.write(f"Error: {exc}\n")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
