"""Automated security unit tests for GITROAST (zero external network required)."""

from __future__ import annotations

import os
import sqlite3
import time
import unittest

from backend.ai_analyzer import sanitize_mermaid_code
from backend.github_fetcher import GitHubFetchError, parse_github_url
import backend.key_vault as kv
import backend.main as app_main


class SecurityRegressionTests(unittest.TestCase):
    def test_cors_no_wildcard(self) -> None:
        origins = app_main._get_allowed_origins()
        self.assertNotIn("*", origins)
        self.assertIn("http://127.0.0.1:8000", origins)

    def test_csp_header_present_and_strict(self) -> None:
        csp = app_main._build_csp_header()
        self.assertIn("default-src 'self'", csp)
        self.assertIn("object-src 'none'", csp)
        self.assertIn("frame-ancestors 'none'", csp)

    def test_rate_limit_and_force_refresh_cooldown(self) -> None:
        key = "test_rl:unit"
        self.assertIsNone(app_main._check_rate_limit(key, 2, 60))
        self.assertIsNone(app_main._check_rate_limit(key, 2, 60))
        retry = app_main._check_rate_limit(key, 2, 60)
        self.assertIsNotNone(retry)
        self.assertGreaterEqual(retry, 1)

        fr_key = "unit:owner/repo:roast"
        self.assertIsNone(app_main._check_force_refresh_cooldown(fr_key, 60))
        fr_retry = app_main._check_force_refresh_cooldown(fr_key, 60)
        self.assertIsNotNone(fr_retry)
        self.assertGreaterEqual(fr_retry, 1)

    def test_error_detail_sanitization_redacts_secrets_and_paths(self) -> None:
        fake_groq = "gsk_UnitTestSecretValue123456"
        os.environ["GROQ_API_KEY"] = fake_groq
        raw = f"Failure using {fake_groq} at {app_main.BASE_DIR}/backend/main.py"
        cleaned = app_main._sanitize_error_detail(raw)
        self.assertNotIn(fake_groq, cleaned)
        self.assertNotIn(str(app_main.BASE_DIR), cleaned)
        self.assertIn("[REDACTED]", cleaned)
        self.assertIn("[app]", cleaned)

    def test_secret_pattern_redaction(self) -> None:
        sample = "Leaked ghp_1234567890abcdefghijklmnop and gsk_abcdefghijklmnop"
        redacted = kv.redact_secret(sample)
        self.assertNotIn("ghp_1234567890", redacted)
        self.assertNotIn("gsk_abcdef", redacted)
        self.assertEqual(redacted.count("[REDACTED]"), 2)

    def test_mermaid_xss_sanitization(self) -> None:
        malicious = (
            '%%{init: {"securityLevel": "loose"}}%%\n'
            'flowchart TD\n'
            'A["<script>alert(1)</script>API"] --> B["Core"]\n'
            'click A "javascript:alert(1)"\n'
            'C["<img src=x onerror=alert(1)>DB"] --> A'
        )
        safe = sanitize_mermaid_code(malicious)
        lower = safe.lower()
        self.assertNotIn("%%{", lower)
        self.assertNotIn("<script", lower)
        self.assertNotIn("click ", lower)
        self.assertNotIn("javascript:", lower)
        self.assertNotIn("onerror=", lower)
        self.assertTrue(safe.startswith("flowchart TD"))

    def test_vault_encryption_and_expiration_cleanup(self) -> None:
        kv.init_vault_db()
        sid = kv.generate_session_id()
        secret = "gsk_VaultExpiryUnitTest987654"
        info = kv.save_session_keys(sid, secret, "")
        self.assertTrue(info["groq_mask"].endswith("7654"))

        raw_bytes = kv.VAULT_DB_PATH.read_bytes()
        self.assertNotIn(secret.encode("utf-8"), raw_bytes)
        self.assertNotIn(sid.encode("utf-8"), raw_bytes)

        # Force expiration and verify automatic purge
        conn = sqlite3.connect(str(kv.VAULT_DB_PATH))
        conn.execute(
            "UPDATE encrypted_keys SET expires_at = ? WHERE session_hash = ?",
            (int(time.time()) - 10, kv._hash_session_id(sid)),
        )
        conn.commit()
        conn.close()

        self.assertEqual(kv.load_session_keys(sid), {})
        self.assertEqual(kv.get_session_mask_info(sid)["groq_mask"], "")

    def test_public_api_docs_disabled_and_404_page_present(self) -> None:
        self.assertIsNone(app_main.app.docs_url)
        self.assertIsNone(app_main.app.redoc_url)
        self.assertIsNone(app_main.app.openapi_url)
        page_404 = app_main.STATIC_DIR / "404.html"
        self.assertTrue(page_404.exists())
        html = page_404.read_text(encoding="utf-8")
        self.assertIn("Wrong turn, developer.", html)
        self.assertIn("Return to GitRoast", html)

    def test_github_url_validation(self) -> None:
        self.assertEqual(parse_github_url("fastapi/fastapi"), ("fastapi", "fastapi"))
        self.assertEqual(
            parse_github_url("https://github.com/psf/requests.git"),
            ("psf", "requests"),
        )
        with self.assertRaises(GitHubFetchError):
            parse_github_url("https://evil.example.com/owner/repo")


if __name__ == "__main__":
    unittest.main()
