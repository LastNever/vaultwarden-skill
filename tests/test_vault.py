#!/usr/bin/env python3
"""Unit tests for vaultwarden-skill (cross-platform stores, pinentry, backends, redaction)."""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))

import cred_store
import rbw_pinentry
import vault


class TestCredStore(unittest.TestCase):
    def test_payload_roundtrip_and_legacy_plain_password(self) -> None:
        sec = cred_store.VaultSecrets(
            email="ops@example.com",
            password="s3cr3t!%password",
            client_id="user.1234",
            client_secret="abcd-efgh",
        )
        restored = cred_store.VaultSecrets.from_payload(sec.to_payload())
        self.assertEqual(restored, sec)
        self.assertTrue(restored.has_password())
        self.assertTrue(restored.has_api_key())

        legacy = cred_store.VaultSecrets.from_payload("plain-master-pass", fallback_email="old@example.com")
        self.assertEqual(legacy.email, "old@example.com")
        self.assertEqual(legacy.password, "plain-master-pass")
        self.assertFalse(legacy.has_api_key())

    def test_file_store_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(os.environ, {"VW_CONFIG_DIR": tmp}, clear=False):
                store = cred_store.FileStore()
                sec = cred_store.VaultSecrets(email="a@b.com", password="pw!", client_id="user.1", client_secret="sec1")
                store.write("work", sec)
                got = store.read("work")
                self.assertEqual(got, sec)
                self.assertTrue(store.delete("work"))
                self.assertIsNone(store.read("work"))

    def test_env_overlay(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env = {
                "VW_CONFIG_DIR": tmp,
                "VW_EMAIL": "ci@example.com",
                "VW_MASTER_PASSWORD": "ci-master-password",
                "VW_CLIENT_ID": "user.ci",
                "VW_CLIENT_SECRET": "secret.ci",
            }
            with mock.patch.dict(os.environ, env, clear=False):
                got = cred_store.load_secrets("default", store_name="file")
                self.assertIsNotNone(got)
                assert got is not None
                self.assertEqual(got.email, "ci@example.com")
                self.assertEqual(got.password, "ci-master-password")
                self.assertTrue(got.has_api_key())


class TestRbwPinentry(unittest.TestCase):
    def _run_session(self, lines: list[str], secrets: cred_store.VaultSecrets) -> str:
        inp = io.StringIO("\n".join(lines) + "\n")
        out = io.StringIO()
        with mock.patch.object(rbw_pinentry, "load_secrets", return_value=secrets):
            rc = rbw_pinentry.run_pinentry(stdin=inp, stdout=out)
            self.assertEqual(rc, 0)
        return out.getvalue()

    def test_master_password_and_api_key_prompts(self) -> None:
        sec = cred_store.VaultSecrets(
            email="u@example.com",
            password="My%Master!Pass",
            client_id="user.abc-123",
            client_secret="sec-xyz-789",
        )
        # 1. Master password
        res = self._run_session(
            [
                "SETTITLE rbw",
                "SETPROMPT Master Password",
                "SETDESC Unlock the local database for 'default'",
                "GETPIN",
                "BYE",
            ],
            sec,
        )
        self.assertEqual(
            res.splitlines(),
            [
                "OK Pleased to meet you",
                "OK",
                "OK",
                "OK",
                "D My%Master!Pass",
                "OK",
                "OK closing connection",
            ],
        )

        # 2. API key client__id & client__secret (exact doy/rbw Assuan prompts)
        res_cid = self._run_session(
            ["SETTITLE rbw", "SETPROMPT API key client__id", "SETDESC Log in to vault.example.com", "GETPIN", "BYE"],
            sec,
        )
        self.assertIn("D user.abc-123", res_cid.splitlines())

        res_csec = self._run_session(
            ["SETTITLE rbw", "SETPROMPT API key client__secret", "SETDESC Log in to vault.example.com", "GETPIN", "BYE"],
            sec,
        )
        self.assertIn("D sec-xyz-789", res_csec.splitlines())

    def test_fail_fast_on_seterror(self) -> None:
        sec = cred_store.VaultSecrets(email="u@example.com", password="wrong")
        res = self._run_session(
            [
                "SETTITLE rbw",
                "SETPROMPT Master Password",
                "SETDESC Unlock",
                "SETERROR invalid master password (1/3)",
                "GETPIN",
                "BYE",
            ],
            sec,
        )
        self.assertNotIn("D wrong", res)
        self.assertIn("ERR 83886179", res)


class TestBackendsAndRedaction(unittest.TestCase):
    def test_backend_resolution_matrix(self) -> None:
        linux_both = cred_store.PlatformInfo("linux", False, True, True, True, "/usr/bin/rbw", "/usr/bin/bw", ["file"], "rbw", "file")
        self.assertEqual(vault._resolve_backend({"backend": "auto"}, linux_both), "rbw")

        linux_bw_only = cred_store.PlatformInfo("linux", False, True, False, True, None, "/usr/bin/bw", ["file"], "bw", "file")
        self.assertEqual(vault._resolve_backend({"backend": "auto"}, linux_bw_only), "bw")

        win = cred_store.PlatformInfo("windows", False, False, False, True, None, "C:/bw.cmd", ["wincred", "file"], "bw", "wincred")
        self.assertEqual(vault._resolve_backend({"backend": "auto"}, win), "bw")
        with self.assertRaises(RuntimeError):
            vault._resolve_backend({"backend": "rbw"}, win)

    def test_rbw_get_meta_strips_all_secrets(self) -> None:
        plat = cred_store.PlatformInfo("linux", False, True, True, False, "/usr/bin/rbw", None, ["file"], "rbw", "file")
        backend = vault.RbwBackend({"profile": "default", "server_url": "https://vault.example.com"}, plat)
        sample_raw = {
            "id": "uuid-1",
            "folder": "Infra",
            "name": "prod-db",
            "data": {
                "username": "admin",
                "password": "SUPER_SECRET_PASSWORD",
                "totp": "otpauth://totp/secret",
                "uris": [{"uri": "https://db.internal", "match_type": None}],
            },
            "fields": [{"name": "api_key", "value": "HIDDEN_API_KEY", "type": "hidden"}],
            "notes": "PRIVATE RECOVERY CODES",
            "history": [{"password": "OLD_PASSWORD"}],
        }
        with mock.patch.object(backend, "_get_raw_item", return_value=sample_raw):
            meta = backend.get_meta("prod-db")
            serialized = json.dumps(meta)
            self.assertNotIn("SUPER_SECRET_PASSWORD", serialized)
            self.assertNotIn("HIDDEN_API_KEY", serialized)
            self.assertNotIn("PRIVATE RECOVERY CODES", serialized)
            self.assertNotIn("OLD_PASSWORD", serialized)
            self.assertNotIn("otpauth://", serialized)
            self.assertEqual(meta["username"], "admin")
            self.assertTrue(meta["has_password"])
            self.assertTrue(meta["has_totp"])
            self.assertTrue(meta["has_notes"])
            self.assertEqual(meta["custom_field_names"], ["api_key"])

    def test_inject_redaction_and_stdin(self) -> None:
        secret = "TOP_SECRET_TOKEN_987654"
        out_buf = io.StringIO()
        with mock.patch.object(sys, "stdout", out_buf):
            rc = vault.run_injected_command(
                cmd_argv=[sys.executable, "-c", "import os; print('got=' + os.environ['VAULT_SECRET'])"],
                shell_cmd=None,
                injected_env={"VAULT_SECRET": secret},
                secrets_to_redact=[secret],
                redact=True,
            )
        self.assertEqual(rc, 0)
        self.assertEqual(out_buf.getvalue().strip(), "got=[REDACTED]")
        self.assertNotIn(secret, out_buf.getvalue())

        # Verify --stdin mode delivers exact secret to child process stdin
        out_buf2 = io.StringIO()
        with mock.patch.object(sys, "stdout", out_buf2):
            rc2 = vault.run_injected_command(
                cmd_argv=[sys.executable, "-c", "import sys; s = sys.stdin.read(); print(len(s))"],
                shell_cmd=None,
                injected_env={},
                secrets_to_redact=[secret],
                pipe_stdin=secret,
                redact=True,
            )
        self.assertEqual(rc2, 0)
        self.assertEqual(out_buf2.getvalue().strip(), str(len(secret)))

    def test_inject_arg_parsing_orders(self) -> None:
        parser = vault.build_parser()

        # Flags after positional query (documented usage)
        args = parser.parse_args(
            [
                "inject",
                "my-item",
                "--field",
                "field:api_token",
                "--env-var",
                "CF_TOKEN",
                "--cmd",
                "echo --ok",
            ]
        )
        self.assertEqual(args.query, "my-item")
        self.assertEqual(args.field, "field:api_token")
        self.assertEqual(args.env_var, "CF_TOKEN")
        self.assertEqual(args.cmd, "echo --ok")
        self.assertEqual(args.target, [])

        # Flags before positional query
        args2 = parser.parse_args(
            [
                "inject",
                "--field",
                "notes",
                "--env-var",
                "MY_NOTE",
                "--cmd",
                "echo hi",
                "my-item",
            ]
        )
        self.assertEqual(args2.query, "my-item")
        self.assertEqual(args2.field, "notes")
        self.assertEqual(args2.env_var, "MY_NOTE")
        self.assertEqual(args2.cmd, "echo hi")
        self.assertEqual(args2.target, [])

        # Flags before and after positional query with `--` forwarding target flags verbatim
        args3 = parser.parse_args(
            [
                "inject",
                "--folder",
                "Infra",
                "docker-hub",
                "--field",
                "password",
                "--stdin",
                "--",
                "docker",
                "login",
                "-u",
                "myuser",
                "--password-stdin",
            ]
        )
        self.assertEqual(args3.folder, "Infra")
        self.assertEqual(args3.query, "docker-hub")
        self.assertEqual(args3.field, "password")
        self.assertTrue(args3.stdin)
        self.assertEqual(args3.target, ["docker", "login", "-u", "myuser", "--password-stdin"])

        # Nested `--` inside forwarded command is preserved after the first separator
        args4 = parser.parse_args(
            ["inject", "my-item", "--field", "notes", "--", "env", "--", "sh", "-c", "echo hi"]
        )
        self.assertEqual(args4.query, "my-item")
        self.assertEqual(args4.field, "notes")
        self.assertEqual(args4.target, ["env", "--", "sh", "-c", "echo hi"])

        # Target flags like --help after `--` are not consumed by vault.py
        args5 = parser.parse_args(["inject", "my-item", "--", "-n", "--help"])
        self.assertEqual(args5.query, "my-item")
        self.assertEqual(args5.target, ["-n", "--help"])

    def test_bw_attachments_meta_and_inject(self) -> None:
        plat = cred_store.PlatformInfo("windows", False, False, False, True, None, "C:/bw.cmd", ["wincred"], "bw", "wincred")
        backend = vault.BwBackend({"profile": "default", "server_url": "https://vault.example.com"}, plat)
        sample_item = {
            "id": "item-123",
            "name": "oci-osaka",
            "folderId": None,
            "login": {},
            "fields": [],
            "attachments": [
                {
                    "id": "att-pem",
                    "fileName": "api_key.pem",
                    "size": "1715",
                    "sizeName": "1.74 KB",
                    "url": "https://vault.example.com/secret-signed-url",
                },
                {
                    "id": "att-dup-1",
                    "fileName": "dup.txt",
                    "size": "10",
                    "sizeName": "10 B",
                },
                {
                    "id": "att-dup-2",
                    "fileName": "dup.txt",
                    "size": "12",
                    "sizeName": "12 B",
                },
            ],
        }
        with (
            mock.patch.object(backend, "_find_item", return_value=sample_item),
            mock.patch.object(backend, "_folder_map", return_value={}),
        ):
            meta = backend.get_meta("oci-osaka")
            serialized = json.dumps(meta)
            self.assertNotIn("secret-signed-url", serialized)
            self.assertEqual(len(meta["attachments"]), 3)
            self.assertEqual(meta["attachments"][0]["id"], "att-pem")
            self.assertEqual(meta["attachments"][0]["fileName"], "api_key.pem")
            self.assertEqual(meta["attachments"][0]["size"], "1715")

            with mock.patch.object(
                backend,
                "_run",
                return_value=subprocess.CompletedProcess(args=[], returncode=0, stdout="-----BEGIN TEST-----\n", stderr=""),
            ) as mock_run:
                val = backend.get_secret_field("oci-osaka", field="attachment:api_key.pem")
                self.assertEqual(val, "-----BEGIN TEST-----\n")
                mock_run.assert_called_once_with(
                    ["get", "attachment", "att-pem", "--itemid", "item-123", "--raw"]
                )

            with self.assertRaises(RuntimeError) as ctx:
                backend.get_secret_field("oci-osaka", field="attachment:dup.txt")
            self.assertIn("att-dup-1", str(ctx.exception))
            self.assertIn("att-dup-2", str(ctx.exception))

            with mock.patch.object(
                backend,
                "_run",
                return_value=subprocess.CompletedProcess(args=[], returncode=0, stdout="dup-content", stderr=""),
            ) as mock_run2:
                self.assertEqual(backend.get_secret_field("oci-osaka", field="attachment:att-dup-2"), "dup-content")
                mock_run2.assert_called_once_with(
                    ["get", "attachment", "att-dup-2", "--itemid", "item-123", "--raw"]
                )

            with self.assertRaises(ValueError):
                backend.get_secret_field("oci-osaka", field="attachment:")

            with self.assertRaises(RuntimeError):
                backend.get_secret_field("oci-osaka", field="attachment:missing.pem")

        # rbw backend fails clearly for attachments
        rbw_plat = cred_store.PlatformInfo("linux", False, True, True, False, "/usr/bin/rbw", None, ["file"], "rbw", "file")
        rbw_backend = vault.RbwBackend({"profile": "default", "server_url": "https://vault.example.com"}, rbw_plat)
        with mock.patch.object(rbw_backend, "unlock"):
            with self.assertRaises(RuntimeError) as ctx2:
                rbw_backend.get_secret_field("oci-osaka", field="attachment:api_key.pem")
            self.assertIn("--backend bw", str(ctx2.exception))

    def test_rbw_pinentry_shim_uses_lf_line_endings(self) -> None:
        raw = (SCRIPTS_DIR / "rbw-pinentry").read_bytes()
        self.assertNotIn(b"\r\n", raw, "scripts/rbw-pinentry must use LF line endings for Linux/macOS")


class TestInstallCli(unittest.TestCase):
    def test_bw_asset_selection(self) -> None:
        releases = [
            {"tag_name": "desktop-v2026.11.0", "assets": []},
            {
                "tag_name": "cli-v2026.11.2",
                "assets": [
                    {"name": "bw-oss-windows-2026.11.2.zip", "browser_download_url": "https://ex/win.zip"},
                    {"name": "bw-oss-linux-2026.11.2.zip", "browser_download_url": "https://ex/lin.zip"},
                    {"name": "bw-oss-linux-arm64-2026.11.2.zip", "browser_download_url": "https://ex/lin-arm.zip"},
                    {"name": "bw-oss-macos-arm64-2026.11.2.zip", "browser_download_url": "https://ex/mac-arm.zip"},
                ],
            },
        ]
        self.assertEqual(vault._pick_bw_release_asset(releases, "windows", "AMD64")[1], "bw-oss-windows-2026.11.2.zip")
        self.assertEqual(vault._pick_bw_release_asset(releases, "linux", "x86_64")[1], "bw-oss-linux-2026.11.2.zip")
        self.assertEqual(vault._pick_bw_release_asset(releases, "linux", "aarch64")[1], "bw-oss-linux-arm64-2026.11.2.zip")
        self.assertEqual(vault._pick_bw_release_asset(releases, "macos", "arm64")[1], "bw-oss-macos-arm64-2026.11.2.zip")

    def test_managed_bin_discovery(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(os.environ, {"VW_CONFIG_DIR": tmp}, clear=False):
                bin_dir = cred_store.get_bin_dir()
                bin_dir.mkdir(parents=True, exist_ok=True)
                fake_bin = bin_dir / ("bw.exe" if sys.platform == "win32" else "bw")
                fake_bin.write_text("stub", encoding="utf-8")
                with mock.patch.object(cred_store.shutil, "which", return_value=None):
                    self.assertEqual(cred_store.find_cli("bw"), str(fake_bin))

    def test_install_cli_dry_run_plans(self) -> None:
        win_empty = cred_store.PlatformInfo("windows", False, False, False, False, None, None, ["wincred"], "bw", "wincred")
        out = io.StringIO()
        with mock.patch.object(vault, "detect_platform", return_value=win_empty), mock.patch.object(sys, "stdout", out):
            rc = vault.main(["install-cli", "--dry-run"])
        self.assertEqual(rc, 0)
        res = json.loads(out.getvalue())
        self.assertEqual(res["backend"], "bw")
        self.assertEqual(res["method"], "github-release-standalone")

        linux_empty = cred_store.PlatformInfo("linux", False, True, False, False, None, None, ["file"], "rbw", "file")
        out2 = io.StringIO()
        with (
            mock.patch.object(vault, "detect_platform", return_value=linux_empty),
            mock.patch.object(vault, "_plan_rbw_install_cmd", return_value=None),
            mock.patch.object(sys, "stdout", out2),
        ):
            rc2 = vault.main(["install-cli", "--dry-run"])
        self.assertEqual(rc2, 0)
        res2 = json.loads(out2.getvalue())
        self.assertEqual(res2["backend"], "bw")
        self.assertIn("zero-sudo fallback", res2["note"])


if __name__ == "__main__":
    unittest.main()
