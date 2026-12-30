"""Encrypted server-side API key vault backed by Fernet (AES-128-CBC + HMAC-SHA256).

Keys are encrypted at rest in `.key_vault.db` and bound to an opaque HttpOnly session ID
so raw API keys are never stored in browser localStorage or readable by client-side JS.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import sqlite3
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.fernet import Fernet, InvalidToken

BASE_DIR = Path(__file__).resolve().parent.parent
VAULT_DB_PATH = BASE_DIR / ".key_vault.db"
VAULT_KEY_PATH = BASE_DIR / ".vault_key"

SESSION_COOKIE_NAME = "gitroast_sid"
_SESSION_ID_PATTERN = re.compile(r"^[A-Za-z0-9_-]{32,128}$")

# Default credential lifetime: 24 hours (capped between 5 min and 30 days)
DEFAULT_VAULT_TTL_SECONDS = 60 * 60 * 24


def get_vault_ttl_seconds() -> int:
    raw = os.getenv("KEY_VAULT_TTL_SECONDS", "").strip()
    if raw.isdigit():
        return max(300, min(60 * 60 * 24 * 30, int(raw)))
    return DEFAULT_VAULT_TTL_SECONDS


def _get_fernet() -> Fernet:
    """Load VAULT_SECRET_KEY from env, or read/create a local 0600-scoped `.vault_key`."""
    env_key = os.getenv("VAULT_SECRET_KEY", "").strip()
    if env_key:
        try:
            return Fernet(env_key.encode("utf-8"))
        except (ValueError, TypeError):
            # Derive a valid Fernet key deterministically from arbitrary secret passphrase
            import base64

            digest = hashlib.sha256(env_key.encode("utf-8")).digest()
            return Fernet(base64.urlsafe_b64encode(digest))

    if VAULT_KEY_PATH.exists():
        raw_key = VAULT_KEY_PATH.read_bytes().strip()
        if raw_key:
            return Fernet(raw_key)

    new_key = Fernet.generate_key()
    VAULT_KEY_PATH.write_bytes(new_key)
    try:
        os.chmod(VAULT_KEY_PATH, 0o600)
    except OSError:
        # Windows ACLs differ from POSIX mode bits; best-effort restriction
        pass
    return Fernet(new_key)


def _get_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(str(VAULT_DB_PATH), timeout=10.0)
    conn.row_factory = sqlite3.Row
    return conn


def init_vault_db() -> None:
    """Initialize encrypted key vault SQLite table, migrate expires_at if missing, and purge expired rows."""
    now_ts = int(time.time())
    with _get_conn() as conn:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS encrypted_keys (
                session_hash TEXT PRIMARY KEY,
                payload_enc BLOB NOT NULL,
                groq_mask TEXT NOT NULL DEFAULT '',
                github_mask TEXT NOT NULL DEFAULT '',
                updated_at TEXT NOT NULL,
                expires_at INTEGER NOT NULL DEFAULT 0
            )
            """
        )
        # Smooth migration for existing vaults created before expires_at existed
        cols = {
            row["name"]
            for row in conn.execute("PRAGMA table_info(encrypted_keys)").fetchall()
        }
        if "expires_at" not in cols:
            conn.execute(
                "ALTER TABLE encrypted_keys ADD COLUMN expires_at INTEGER NOT NULL DEFAULT 0"
            )
            # Assign finite TTL to legacy rows so none live forever
            conn.execute(
                "UPDATE encrypted_keys SET expires_at = ? WHERE expires_at <= 0",
                (now_ts + get_vault_ttl_seconds(),),
            )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_encrypted_keys_expires ON encrypted_keys (expires_at)"
        )
        conn.execute("DELETE FROM encrypted_keys WHERE expires_at <= ?", (now_ts,))
        conn.commit()
    try:
        os.chmod(VAULT_DB_PATH, 0o600)
    except OSError:
        pass


def purge_expired_keys() -> int:
    """Delete all expired credential entries from the vault and return removed row count."""
    if not VAULT_DB_PATH.exists():
        return 0
    now_ts = int(time.time())
    with _get_conn() as conn:
        cursor = conn.execute(
            "DELETE FROM encrypted_keys WHERE expires_at <= ?",
            (now_ts,),
        )
        conn.commit()
        return int(cursor.rowcount or 0)


def _hash_session_id(session_id: str) -> str:
    """Store only SHA-256 hash of the session token so DB leakage never leaks cookie values."""
    return hashlib.sha256(session_id.encode("utf-8")).hexdigest()


def is_valid_session_id(session_id: str | None) -> bool:
    return bool(session_id and _SESSION_ID_PATTERN.match(session_id))


def generate_session_id() -> str:
    return secrets.token_urlsafe(32)


def mask_secret(secret: str) -> str:
    """Return a non-sensitive masked preview like `gsk_••••••ab12`."""
    cleaned = (secret or "").strip()
    if not cleaned:
        return ""
    if len(cleaned) <= 10:
        return "••••••••"
    # Preserve common prefix (e.g. gsk_, ghp_, github_pat_) when short
    prefix_match = re.match(r"^(gsk_|ghp_|gho_|ghu_|github_pat_)", cleaned)
    prefix = prefix_match.group(1) if prefix_match else cleaned[:4]
    tail = cleaned[-4:]
    return f"{prefix}••••••{tail}"


_SECRET_PATTERNS = (
    re.compile(r"\bgsk_[A-Za-z0-9_-]{12,}\b"),
    re.compile(r"\bghp_[A-Za-z0-9]{16,}\b"),
    re.compile(r"\bgho_[A-Za-z0-9]{16,}\b"),
    re.compile(r"\bghu_[A-Za-z0-9]{16,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{16,}\b"),
)


def redact_secret(text: str, *secrets_to_hide: str | None) -> str:
    """Scrub explicit secrets and common API token patterns from text before returning to clients."""
    output = text or ""
    for secret in secrets_to_hide:
        if secret and len(secret) >= 6:
            output = output.replace(secret, "[REDACTED]")
    for pattern in _SECRET_PATTERNS:
        output = pattern.sub("[REDACTED]", output)
    return output


def save_session_keys(
    session_id: str,
    groq_api_key: str,
    github_token: str,
) -> dict[str, Any]:
    """Encrypt and save API keys for a session. Empty strings clear that specific key."""
    init_vault_db()
    fernet = _get_fernet()
    payload = json.dumps(
        {
            "groq_api_key": (groq_api_key or "").strip(),
            "github_token": (github_token or "").strip(),
        }
    ).encode("utf-8")
    encrypted = fernet.encrypt(payload)
    groq_mask = mask_secret(groq_api_key)
    github_mask = mask_secret(github_token)
    now_ts = int(time.time())
    expires_at = now_ts + get_vault_ttl_seconds()
    now_iso = datetime.now(timezone.utc).isoformat()

    with _get_conn() as conn:
        conn.execute("DELETE FROM encrypted_keys WHERE expires_at <= ?", (now_ts,))
        conn.execute(
            """
            INSERT OR REPLACE INTO encrypted_keys (
                session_hash, payload_enc, groq_mask, github_mask, updated_at, expires_at
            ) VALUES (?, ?, ?, ?, ?, ?)
            """,
            (_hash_session_id(session_id), encrypted, groq_mask, github_mask, now_iso, expires_at),
        )
        conn.commit()

    return {
        "groq_mask": groq_mask,
        "github_mask": github_mask,
        "updated_at": now_iso,
        "expires_at": expires_at,
    }


def load_session_keys(session_id: str | None) -> dict[str, str]:
    """Decrypt and return keys for a valid, non-expired session ID, or empty dict if absent/expired."""
    if not is_valid_session_id(session_id):
        return {}
    assert session_id is not None
    if not VAULT_DB_PATH.exists():
        return {}
    now_ts = int(time.time())
    session_hash = _hash_session_id(session_id)
    with _get_conn() as conn:
        conn.execute("DELETE FROM encrypted_keys WHERE expires_at <= ?", (now_ts,))
        row = conn.execute(
            "SELECT payload_enc, expires_at FROM encrypted_keys WHERE session_hash = ?",
            (session_hash,),
        ).fetchone()
        conn.commit()
    if row is None or int(row["expires_at"] or 0) <= now_ts:
        return {}
    try:
        decrypted = _get_fernet().decrypt(row["payload_enc"])
        data = json.loads(decrypted.decode("utf-8"))
        return {
            "groq_api_key": str(data.get("groq_api_key") or "").strip(),
            "github_token": str(data.get("github_token") or "").strip(),
        }
    except (InvalidToken, ValueError, TypeError):
        # Vault key rotated or corrupted entry — fail closed and remove unreadable row
        delete_session_keys(session_id)
        return {}


def get_session_mask_info(session_id: str | None) -> dict[str, Any]:
    """Return masked previews and timestamps WITHOUT decrypting or returning raw secrets."""
    if not is_valid_session_id(session_id) or not VAULT_DB_PATH.exists():
        return {"groq_mask": "", "github_mask": "", "updated_at": None, "expires_at": None}
    assert session_id is not None
    now_ts = int(time.time())
    with _get_conn() as conn:
        conn.execute("DELETE FROM encrypted_keys WHERE expires_at <= ?", (now_ts,))
        row = conn.execute(
            "SELECT groq_mask, github_mask, updated_at, expires_at FROM encrypted_keys WHERE session_hash = ?",
            (_hash_session_id(session_id),),
        ).fetchone()
        conn.commit()
    if row is None or int(row["expires_at"] or 0) <= now_ts:
        return {"groq_mask": "", "github_mask": "", "updated_at": None, "expires_at": None}
    return {
        "groq_mask": row["groq_mask"] or "",
        "github_mask": row["github_mask"] or "",
        "updated_at": row["updated_at"],
        "expires_at": int(row["expires_at"]),
    }


def delete_session_keys(session_id: str | None) -> None:
    """Remove encrypted keys for a session ID."""
    if not is_valid_session_id(session_id) or not VAULT_DB_PATH.exists():
        return
    assert session_id is not None
    with _get_conn() as conn:
        conn.execute(
            "DELETE FROM encrypted_keys WHERE session_hash = ?",
            (_hash_session_id(session_id),),
        )
        conn.commit()
