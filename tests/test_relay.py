import hashlib
import os
import secrets
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
from relay_setup import PAGE_TEMPLATE, _mgf1, chacha20_xor, gen_keypair, oaep_decrypt  # noqa: E402


def oaep_encrypt(message: bytes, n: int, e: int) -> bytes:
    """Reference OAEP-SHA256 encryption, mirroring WebCrypto RSA-OAEP."""
    k = (n.bit_length() + 7) // 8
    hlen = 32
    db = hashlib.sha256(b"").digest() + b"\x00" * (k - len(message) - 2 * hlen - 2) + b"\x01" + message
    seed = secrets.token_bytes(hlen)
    masked_db = bytes(a ^ b for a, b in zip(db, _mgf1(seed, k - hlen - 1)))
    masked_seed = bytes(a ^ b for a, b in zip(seed, _mgf1(masked_db, hlen)))
    em = b"\x00" + masked_seed + masked_db
    return pow(int.from_bytes(em, "big"), e, n).to_bytes(k, "big")


class RelayTest(unittest.TestCase):
    def test_oaep_roundtrip(self):
        n, e, d = gen_keypair()
        message = b'{"session":"abc","password":"dummy"}'
        self.assertEqual(oaep_decrypt(oaep_encrypt(message, n, e), n, d), message)

    def test_chacha20_roundtrip_long_payload(self):
        # Regression: RSA-OAEP alone caps payload at 190 bytes; hybrid
        # encryption must handle long passwords + API keys.
        key, nonce = bytes(range(32)), bytes(range(12))
        data = b"x" * 500
        self.assertEqual(chacha20_xor(key, nonce, chacha20_xor(key, nonce, data)), data)
        self.assertIn("VWRELAY2.", PAGE_TEMPLATE)

    def test_page_is_offline_and_theme_aware(self):
        # No network: CSP blocks everything except inline script/style.
        self.assertIn("default-src 'none'", PAGE_TEMPLATE)
        self.assertNotIn("http://", PAGE_TEMPLATE)
        self.assertNotIn("https://", PAGE_TEMPLATE)
        # Dark mode: explicit colors for both schemes (regression: black-on-black).
        self.assertIn("color-scheme:light dark", PAGE_TEMPLATE)
        self.assertIn("prefers-color-scheme:dark", PAGE_TEMPLATE)
        # Regression: crypto.subtle is undefined for local files on Android,
        # so the page must use the pure-JS implementation and surface errors.
        self.assertNotIn("crypto.subtle", PAGE_TEMPLATE)
        self.assertIn("rsaOaepEncrypt", PAGE_TEMPLATE)


if __name__ == "__main__":
    unittest.main()
