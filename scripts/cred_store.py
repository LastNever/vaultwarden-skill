#!/usr/bin/env python3
"""Cross-platform configuration and secure credential storage for vaultwarden-skill.

Pure Python 3 standard library implementation (zero third-party dependencies).
Supports:
  - Windows: Windows Credential Manager (DPAPI via Advapi32.dll)
  - macOS:   macOS Keychain (via /usr/bin/security)
  - Linux:   Secret Service / GNOME Keyring / KWallet (secret-tool),
             GPG-encrypted `pass`, or chmod 600 restricted keyfile (headless)
  - CI/Env:  Ephemeral environment variable overlay
"""

from __future__ import annotations

import json
import os
import platform
import shutil
import stat
import subprocess
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional

APP_NAME = "vaultwarden-skill"
LEGACY_WINCRED_TARGET = "Vaultwarden/Master"
OFFICIAL_BITWARDEN_URL = "https://vault.bitwarden.com"


@dataclass
class PlatformInfo:
    os_name: str  # "windows" | "macos" | "linux" | "other"
    is_wsl: bool
    is_headless: bool
    has_rbw: bool
    has_bw: bool
    rbw_path: Optional[str]
    bw_path: Optional[str]
    available_stores: List[str]
    recommended_backend: str
    recommended_store: str


@dataclass
class VaultSecrets:
    email: str = ""
    password: str = ""
    client_id: str = ""
    client_secret: str = ""

    def has_password(self) -> bool:
        return bool(self.password)

    def has_api_key(self) -> bool:
        return bool(self.client_id and self.client_secret)

    def to_payload(self) -> str:
        return json.dumps(
            {
                "v": 1,
                "email": self.email,
                "password": self.password,
                "client_id": self.client_id,
                "client_secret": self.client_secret,
            },
            ensure_ascii=False,
            separators=(",", ":"),
        )

    @classmethod
    def from_payload(cls, raw: str, fallback_email: str = "") -> "VaultSecrets":
        raw = raw.strip()
        if raw.startswith("{"):
            try:
                data = json.loads(raw)
                if isinstance(data, dict) and "password" in data:
                    return cls(
                        email=str(data.get("email") or fallback_email or ""),
                        password=str(data.get("password") or ""),
                        client_id=str(data.get("client_id") or ""),
                        client_secret=str(data.get("client_secret") or ""),
                    )
            except json.JSONDecodeError:
                pass
        return cls(email=fallback_email, password=raw)


def get_config_dir() -> Path:
    override = os.environ.get("VW_CONFIG_DIR")
    if override:
        return Path(override).expanduser()
    if sys.platform == "win32":
        base = os.environ.get("APPDATA") or str(Path.home() / "AppData" / "Roaming")
        return Path(base) / APP_NAME
    xdg = os.environ.get("XDG_CONFIG_HOME")
    if xdg:
        return Path(xdg).expanduser() / APP_NAME
    return Path.home() / ".config" / APP_NAME


def get_config_path() -> Path:
    return get_config_dir() / "config.json"


def get_bin_dir() -> Path:
    return get_config_dir() / "bin"


def find_cli(name: str) -> Optional[str]:
    """Find a CLI binary in system PATH or vaultwarden-skill's managed bin/ directory."""
    found = shutil.which(name)
    if found:
        return found
    bin_dir = get_bin_dir()
    candidates = [f"{name}.exe", f"{name}.cmd", name] if sys.platform == "win32" else [name]
    for cand in candidates:
        p = bin_dir / cand
        if p.is_file():
            return str(p)
    return None


def _ensure_private_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        try:
            os.chmod(path, 0o700)
        except OSError:
            pass


def _is_wsl() -> bool:
    if not sys.platform.startswith("linux"):
        return False
    if os.environ.get("WSL_DISTRO_NAME") or os.environ.get("WSL_INTEROP"):
        return True
    try:
        version_text = Path("/proc/version").read_text(encoding="utf-8", errors="ignore")
        return "microsoft" in version_text.lower()
    except OSError:
        return False


def _has_active_secret_service() -> bool:
    if not sys.platform.startswith("linux"):
        return False
    if not shutil.which("secret-tool"):
        return False
    if not os.environ.get("DBUS_SESSION_BUS_ADDRESS"):
        return False
    try:
        proc = subprocess.run(
            ["secret-tool", "lookup", "service", "__vw_probe__", "profile", "__probe__"],
            capture_output=True,
            text=True,
            timeout=3,
        )
        # Exit code 0 (found) or 1 (not found) means D-Bus Secret Service responded.
        # Non-zero with D-Bus/cannot autolaunch error means headless/unavailable.
        stderr_low = (proc.stderr or "").lower()
        if any(
            err in stderr_low
            for err in ("cannot autolaunch", "no such interface", "connection refused", "failed to unlock")
        ):
            return False
        return proc.returncode in (0, 1)
    except (OSError, subprocess.SubprocessError):
        return False


def _has_initialized_pass() -> bool:
    if not shutil.which("pass"):
        return False
    store_dir = Path(os.environ.get("PASSWORD_STORE_DIR") or (Path.home() / ".password-store"))
    return (store_dir / ".gpg-id").is_file()


def _is_headless(os_name: str, has_secret_service: bool) -> bool:
    if os_name in ("windows", "macos"):
        return False
    if os_name == "linux":
        has_display = bool(os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"))
        return not (has_display or has_secret_service)
    return True


def detect_platform() -> PlatformInfo:
    if sys.platform == "win32":
        os_name = "windows"
    elif sys.platform == "darwin":
        os_name = "macos"
    elif sys.platform.startswith("linux"):
        os_name = "linux"
    else:
        os_name = "other"

    wsl = _is_wsl()
    rbw_path = None if os_name == "windows" else find_cli("rbw")
    bw_path = find_cli("bw")

    stores: List[str] = []
    has_secret_service = False
    if os_name == "windows":
        stores.append("wincred")
    elif os_name == "macos":
        if shutil.which("security"):
            stores.append("keychain")
    elif os_name == "linux":
        has_secret_service = _has_active_secret_service()
        if has_secret_service:
            stores.append("secret-tool")
        if _has_initialized_pass():
            stores.append("pass")
    stores.append("file")

    headless = _is_headless(os_name, has_secret_service)

    if os_name == "windows":
        rec_backend = "bw"
    elif rbw_path:
        rec_backend = "rbw"
    elif bw_path:
        rec_backend = "bw"
    else:
        rec_backend = "rbw"

    return PlatformInfo(
        os_name=os_name,
        is_wsl=wsl,
        is_headless=headless,
        has_rbw=bool(rbw_path),
        has_bw=bool(bw_path),
        rbw_path=rbw_path,
        bw_path=bw_path,
        available_stores=stores,
        recommended_backend=rec_backend,
        recommended_store=stores[0],
    )


def load_config() -> Dict[str, Any]:
    path = get_config_path()
    if not path.is_file():
        return {"default_profile": "default", "profiles": {}}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            data.setdefault("default_profile", "default")
            data.setdefault("profiles", {})
            return data
    except (OSError, json.JSONDecodeError):
        pass
    return {"default_profile": "default", "profiles": {}}


def save_config(cfg: Dict[str, Any]) -> Path:
    cfg_dir = get_config_dir()
    _ensure_private_dir(cfg_dir)
    path = get_config_path()
    content = json.dumps(cfg, ensure_ascii=False, indent=2) + "\n"
    if os.name != "nt":
        fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, content.encode("utf-8"))
        finally:
            os.close(fd)
    else:
        path.write_text(content, encoding="utf-8")
    return path


def get_profile_config(profile: Optional[str] = None) -> Dict[str, Any]:
    cfg = load_config()
    active_profile = (
        profile
        or os.environ.get("VW_PROFILE")
        or os.environ.get("RBW_PROFILE")
        or cfg.get("default_profile")
        or "default"
    )
    prof = dict(cfg.get("profiles", {}).get(active_profile, {}))
    prof["profile"] = active_profile
    if os.environ.get("VW_SERVER_URL"):
        prof["server_url"] = os.environ["VW_SERVER_URL"]
    if os.environ.get("VW_BACKEND"):
        prof["backend"] = os.environ["VW_BACKEND"]
    if os.environ.get("VW_STORE"):
        prof["store"] = os.environ["VW_STORE"]
    prof.setdefault("backend", "auto")
    prof.setdefault("store", "auto")
    prof.setdefault("lock_timeout", 3600)
    prof.setdefault("sync_interval", 3600)
    return prof


# ---------------------------------------------------------------------------
# Credential Store Implementations
# ---------------------------------------------------------------------------


class CredentialStore:
    name: str = "base"

    def read(self, profile: str) -> Optional[VaultSecrets]:
        raise NotImplementedError

    def write(self, profile: str, secrets: VaultSecrets) -> None:
        raise NotImplementedError

    def delete(self, profile: str) -> bool:
        raise NotImplementedError


class WinCredStore(CredentialStore):
    """Windows Credential Manager (DPAPI-protected) via ctypes Advapi32.dll."""

    name = "wincred"
    CRED_TYPE_GENERIC = 1
    CRED_PERSIST_LOCAL_MACHINE = 2

    def __init__(self) -> None:
        import ctypes
        from ctypes import wintypes

        self.ctypes = ctypes
        self.wintypes = wintypes

        class FILETIME(ctypes.Structure):
            _fields_ = [
                ("dwLowDateTime", wintypes.DWORD),
                ("dwHighDateTime", wintypes.DWORD),
            ]

        class CREDENTIALW(ctypes.Structure):
            _fields_ = [
                ("Flags", wintypes.DWORD),
                ("Type", wintypes.DWORD),
                ("TargetName", wintypes.LPWSTR),
                ("Comment", wintypes.LPWSTR),
                ("LastWritten", FILETIME),
                ("CredentialBlobSize", wintypes.DWORD),
                ("CredentialBlob", ctypes.POINTER(ctypes.c_ubyte)),
                ("Persist", wintypes.DWORD),
                ("AttributeCount", wintypes.DWORD),
                ("Attributes", ctypes.c_void_p),
                ("TargetAlias", wintypes.LPWSTR),
                ("UserName", wintypes.LPWSTR),
            ]

        self.CREDENTIALW = CREDENTIALW
        self.advapi32 = ctypes.WinDLL("Advapi32.dll", use_last_error=True)

        self.advapi32.CredReadW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.DWORD,
            wintypes.DWORD,
            ctypes.POINTER(ctypes.POINTER(CREDENTIALW)),
        ]
        self.advapi32.CredReadW.restype = wintypes.BOOL

        self.advapi32.CredWriteW.argtypes = [ctypes.POINTER(CREDENTIALW), wintypes.DWORD]
        self.advapi32.CredWriteW.restype = wintypes.BOOL

        self.advapi32.CredDeleteW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD]
        self.advapi32.CredDeleteW.restype = wintypes.BOOL

        self.advapi32.CredFree.argtypes = [ctypes.c_void_p]
        self.advapi32.CredFree.restype = None

    def _target(self, profile: str) -> str:
        return f"{APP_NAME}/{profile}"

    def _read_target(self, target: str) -> Optional[VaultSecrets]:
        cred_ptr = self.ctypes.POINTER(self.CREDENTIALW)()
        ok = self.advapi32.CredReadW(target, self.CRED_TYPE_GENERIC, 0, self.ctypes.byref(cred_ptr))
        if not ok:
            return None
        try:
            cred = cred_ptr.contents
            size = int(cred.CredentialBlobSize)
            raw_bytes = bytes(cred.CredentialBlob[:size]) if size > 0 and cred.CredentialBlob else b""
            # Legacy WinCred.cs stored UTF-16LE; decode UTF-16LE first, fallback UTF-8.
            try:
                text = raw_bytes.decode("utf-16-le")
            except UnicodeDecodeError:
                text = raw_bytes.decode("utf-8", errors="replace")
            username = cred.UserName or ""
            return VaultSecrets.from_payload(text, fallback_email=username)
        finally:
            self.advapi32.CredFree(cred_ptr)

    def read(self, profile: str) -> Optional[VaultSecrets]:
        res = self._read_target(self._target(profile))
        if res is not None:
            return res
        # Backwards compatibility with legacy Windows skill target
        if profile == "default":
            return self._read_target(LEGACY_WINCRED_TARGET)
        return None

    def write(self, profile: str, secrets: VaultSecrets) -> None:
        payload_bytes = secrets.to_payload().encode("utf-16-le")
        buf = (self.ctypes.c_ubyte * len(payload_bytes)).from_buffer_copy(payload_bytes)
        cred = self.CREDENTIALW()
        cred.Flags = 0
        cred.Type = self.CRED_TYPE_GENERIC
        cred.TargetName = self._target(profile)
        cred.Comment = "Managed by vaultwarden-skill"
        cred.CredentialBlobSize = len(payload_bytes)
        cred.CredentialBlob = buf
        cred.Persist = self.CRED_PERSIST_LOCAL_MACHINE
        cred.AttributeCount = 0
        cred.Attributes = None
        cred.TargetAlias = None
        cred.UserName = secrets.email or profile
        if not self.advapi32.CredWriteW(self.ctypes.byref(cred), 0):
            err = self.ctypes.get_last_error()
            raise RuntimeError(f"Windows Credential Manager write failed (Win32 error {err}).")

    def delete(self, profile: str) -> bool:
        return bool(self.advapi32.CredDeleteW(self._target(profile), self.CRED_TYPE_GENERIC, 0))


class MacKeychainStore(CredentialStore):
    """macOS Keychain via /usr/bin/security (uses stdin interactive mode on write)."""

    name = "keychain"

    def _service(self, profile: str) -> str:
        return f"{APP_NAME}:{profile}"

    def read(self, profile: str) -> Optional[VaultSecrets]:
        proc = subprocess.run(
            ["security", "find-generic-password", "-s", self._service(profile), "-a", profile, "-w"],
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            return None
        return VaultSecrets.from_payload(proc.stdout.strip())

    def write(self, profile: str, secrets: VaultSecrets) -> None:
        # Use `security -i` so the password payload is sent via stdin, never argv.
        payload = secrets.to_payload()
        escaped_payload = payload.replace("\\", "\\\\").replace('"', '\\"')
        cmd_line = (
            f'add-generic-password -U -s "{self._service(profile)}" '
            f'-a "{profile}" -w "{escaped_payload}"\n'
        )
        proc = subprocess.run(
            ["security", "-i"],
            input=cmd_line,
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"macOS Keychain write failed: {proc.stderr.strip()}")

    def delete(self, profile: str) -> bool:
        proc = subprocess.run(
            ["security", "delete-generic-password", "-s", self._service(profile), "-a", profile],
            capture_output=True,
            text=True,
        )
        return proc.returncode == 0


class SecretToolStore(CredentialStore):
    """Linux Desktop Secret Service (GNOME Keyring / KWallet) via secret-tool."""

    name = "secret-tool"

    def read(self, profile: str) -> Optional[VaultSecrets]:
        proc = subprocess.run(
            ["secret-tool", "lookup", "service", APP_NAME, "profile", profile],
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0 or not proc.stdout.strip():
            return None
        return VaultSecrets.from_payload(proc.stdout.strip())

    def write(self, profile: str, secrets: VaultSecrets) -> None:
        proc = subprocess.run(
            [
                "secret-tool",
                "store",
                f"--label={APP_NAME} ({profile})",
                "service",
                APP_NAME,
                "profile",
                profile,
            ],
            input=secrets.to_payload(),
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"secret-tool store failed: {proc.stderr.strip()}")

    def delete(self, profile: str) -> bool:
        proc = subprocess.run(
            ["secret-tool", "clear", "service", APP_NAME, "profile", profile],
            capture_output=True,
            text=True,
        )
        return proc.returncode == 0


class PassStore(CredentialStore):
    """GPG-encrypted `pass` store — ideal for headless Linux servers."""

    name = "pass"

    def _entry(self, profile: str) -> str:
        return f"{APP_NAME}/{profile}"

    def read(self, profile: str) -> Optional[VaultSecrets]:
        proc = subprocess.run(
            ["pass", "show", self._entry(profile)],
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0 or not proc.stdout.strip():
            return None
        return VaultSecrets.from_payload(proc.stdout.strip())

    def write(self, profile: str, secrets: VaultSecrets) -> None:
        proc = subprocess.run(
            ["pass", "insert", "-m", "-f", self._entry(profile)],
            input=secrets.to_payload() + "\n",
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"pass insert failed: {proc.stderr.strip()}")

    def delete(self, profile: str) -> bool:
        proc = subprocess.run(
            ["pass", "rm", "-f", self._entry(profile)],
            capture_output=True,
            text=True,
        )
        return proc.returncode == 0


class FileStore(CredentialStore):
    """Permission-restricted (0600) local credential file fallback for headless servers."""

    name = "file"

    def _path(self, profile: str) -> Path:
        safe_profile = "".join(c if c.isalnum() or c in "-_" else "_" for c in profile)
        return get_config_dir() / f"credentials-{safe_profile}.json"

    def read(self, profile: str) -> Optional[VaultSecrets]:
        path = self._path(profile)
        if not path.is_file():
            return None
        if os.name != "nt":
            mode = stat.S_IMODE(path.stat().st_mode)
            if mode & 0o077:
                # Automatically tighten loose permissions
                try:
                    os.chmod(path, 0o600)
                except OSError:
                    pass
        try:
            return VaultSecrets.from_payload(path.read_text(encoding="utf-8"))
        except OSError:
            return None

    def write(self, profile: str, secrets: VaultSecrets) -> None:
        cfg_dir = get_config_dir()
        _ensure_private_dir(cfg_dir)
        path = self._path(profile)
        payload = secrets.to_payload() + "\n"
        if os.name != "nt":
            fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            try:
                os.write(fd, payload.encode("utf-8"))
            finally:
                os.close(fd)
        else:
            path.write_text(payload, encoding="utf-8")

    def delete(self, profile: str) -> bool:
        path = self._path(profile)
        if path.is_file():
            path.unlink()
            return True
        return False


def get_store(store_name: str, plat: Optional[PlatformInfo] = None) -> CredentialStore:
    plat = plat or detect_platform()
    chosen = store_name if store_name and store_name != "auto" else plat.recommended_store
    if chosen == "wincred":
        if plat.os_name != "windows":
            raise RuntimeError("wincred store is only available on Windows.")
        return WinCredStore()
    if chosen == "keychain":
        if plat.os_name != "macos":
            raise RuntimeError("keychain store is only available on macOS.")
        return MacKeychainStore()
    if chosen == "secret-tool":
        return SecretToolStore()
    if chosen == "pass":
        return PassStore()
    if chosen == "file":
        return FileStore()
    raise ValueError(f"Unsupported credential store: {chosen}")


def load_secrets(profile: str, store_name: str = "auto", plat: Optional[PlatformInfo] = None) -> Optional[VaultSecrets]:
    """Load secrets from environment overrides first, then configured secure store."""
    env_email = os.environ.get("VW_EMAIL", "")
    env_password = os.environ.get("VW_MASTER_PASSWORD", "")
    env_cid = os.environ.get("VW_CLIENT_ID", "")
    env_csec = os.environ.get("VW_CLIENT_SECRET", "")

    stored: Optional[VaultSecrets] = None
    try:
        store = get_store(store_name, plat)
        stored = store.read(profile)
    except Exception:
        stored = None

    if not stored and not (env_password or (env_cid and env_csec)):
        return None

    base = stored or VaultSecrets()
    return VaultSecrets(
        email=env_email or base.email,
        password=env_password or base.password,
        client_id=env_cid or base.client_id,
        client_secret=env_csec or base.client_secret,
    )
