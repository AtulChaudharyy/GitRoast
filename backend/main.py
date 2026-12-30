"""FastAPI application for GITROAST with SQLite commit-SHA caching."""

from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from collections import defaultdict, deque
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

import httpx
from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from starlette.exceptions import HTTPException as StarletteHTTPException

BASE_DIR = Path(__file__).resolve().parent.parent
STATIC_DIR = BASE_DIR / "static"
CACHE_DB_PATH = BASE_DIR / "cache.db"

load_dotenv(BASE_DIR / ".env")

from backend.ai_analyzer import (  # noqa: E402
    DEFAULT_FALLBACK_MODEL,
    DEFAULT_PRIMARY_MODEL,
    AIAnalyzerError,
    ReviewMode,
    XRayAnalysis,
    analyze_repo,
    validate_groq_key,
)
from backend.key_vault import (  # noqa: E402
    SESSION_COOKIE_NAME,
    delete_session_keys,
    generate_session_id,
    get_session_mask_info,
    get_vault_ttl_seconds,
    init_vault_db,
    is_valid_session_id,
    load_session_keys,
    redact_secret,
    save_session_keys,
)
from backend.github_fetcher import (  # noqa: E402
    GitHubFetchError,
    RepoMetadata,
    _build_headers,
    fetch_repo_metadata,
    fetch_repo_snapshot,
    parse_github_url,
)


def _get_db_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(str(CACHE_DB_PATH), timeout=10.0)
    conn.row_factory = sqlite3.Row
    return conn


def init_cache_db() -> None:
    """Create SQLite cache table keyed by (repo_full_name, commit_sha, mode)."""
    with _get_db_connection() as conn:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS analysis_cache (
                repo_full_name TEXT NOT NULL,
                commit_sha TEXT NOT NULL,
                mode TEXT NOT NULL,
                repo_metadata_json TEXT NOT NULL,
                analysis_json TEXT NOT NULL,
                stats_json TEXT NOT NULL,
                model_used TEXT NOT NULL,
                tokens_used INTEGER NOT NULL,
                created_at TEXT NOT NULL,
                PRIMARY KEY (repo_full_name, commit_sha, mode)
            )
            """
        )
        conn.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_analysis_cache_created
            ON analysis_cache (created_at DESC)
            """
        )
        conn.commit()


def get_cached_analysis(
    repo_full_name: str,
    commit_sha: str,
    mode: ReviewMode,
) -> dict[str, Any] | None:
    key_repo = repo_full_name.lower()
    with _get_db_connection() as conn:
        row = conn.execute(
            """
            SELECT repo_metadata_json, analysis_json, stats_json, model_used, tokens_used, created_at
            FROM analysis_cache
            WHERE repo_full_name = ? AND commit_sha = ? AND mode = ?
            """,
            (key_repo, commit_sha, mode),
        ).fetchone()
    if row is None:
        return None
    return {
        "metadata": json.loads(row["repo_metadata_json"]),
        "analysis": json.loads(row["analysis_json"]),
        "stats": json.loads(row["stats_json"]),
        "model_used": row["model_used"],
        "original_tokens_used": row["tokens_used"],
        "cached_at": row["created_at"],
    }


def save_cached_analysis(
    metadata: RepoMetadata,
    mode: ReviewMode,
    analysis: XRayAnalysis,
    stats: dict[str, Any],
    model_used: str,
    tokens_used: int,
) -> str:
    now_iso = datetime.now(timezone.utc).isoformat()
    with _get_db_connection() as conn:
        conn.execute(
            """
            INSERT OR REPLACE INTO analysis_cache (
                repo_full_name,
                commit_sha,
                mode,
                repo_metadata_json,
                analysis_json,
                stats_json,
                model_used,
                tokens_used,
                created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                metadata.full_name.lower(),
                metadata.latest_commit_sha,
                mode,
                json.dumps(metadata.to_dict()),
                analysis.model_dump_json(),
                json.dumps(stats),
                model_used,
                tokens_used,
                now_iso,
            ),
        )
        conn.commit()
    return now_iso


def get_cache_count() -> int:
    with _get_db_connection() as conn:
        row = conn.execute("SELECT COUNT(*) AS cnt FROM analysis_cache").fetchone()
    return int(row["cnt"]) if row else 0


def get_recent_cached(limit: int = 8) -> list[dict[str, Any]]:
    with _get_db_connection() as conn:
        rows = conn.execute(
            """
            SELECT repo_full_name, commit_sha, mode, repo_metadata_json, analysis_json, created_at
            FROM analysis_cache
            ORDER BY created_at DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
    items: list[dict[str, Any]] = []
    for row in rows:
        meta = json.loads(row["repo_metadata_json"])
        analysis = json.loads(row["analysis_json"])
        items.append(
            {
                "full_name": meta.get("full_name", row["repo_full_name"]),
                "mode": row["mode"],
                "score": analysis.get("score"),
                "language": meta.get("language", "Unknown"),
                "stars": meta.get("stars", 0),
                "commit_sha": row["commit_sha"][:7],
                "created_at": row["created_at"],
            }
        )
    return items


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_cache_db()
    init_vault_db()
    yield


app = FastAPI(
    title="GITROAST",
    description="Instant architecture maps, brutally honest or recruiter-friendly code reviews, and Good First Issues for any public GitHub repository.",
    version="1.0.0",
    lifespan=lifespan,
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)

def _get_allowed_origins() -> list[str]:
    """Build explicit CORS allowlist (never wildcard '*')."""
    origins: list[str] = [
        "http://127.0.0.1:8000",
        "http://localhost:8000",
    ]
    render_url = os.getenv("RENDER_EXTERNAL_URL", "").strip().rstrip("/")
    if render_url and render_url not in origins:
        origins.append(render_url)
    extra = os.getenv("ALLOWED_ORIGINS", "").strip()
    if extra:
        for item in extra.split(","):
            cleaned = item.strip().rstrip("/")
            if cleaned and cleaned != "*" and cleaned not in origins:
                origins.append(cleaned)
    return origins


# Thread-safe in-memory sliding-window rate limiter & force_refresh cooldown guard
_rate_lock = threading.Lock()
_rate_buckets: dict[str, deque[float]] = defaultdict(deque)
_force_refresh_last: dict[str, float] = {}
_RATE_PRUNE_THRESHOLD = 1024


def _get_client_ip(request: Request) -> str:
    forwarded = (request.headers.get("X-Forwarded-For") or "").strip()
    if forwarded:
        return forwarded.split(",")[0].strip() or "unknown"
    return request.client.host if request.client and request.client.host else "unknown"


def _env_int(name: str, default: int, minimum: int = 1) -> int:
    raw = os.getenv(name, "").strip()
    if raw.isdigit():
        return max(minimum, int(raw))
    return default


def _check_rate_limit(bucket_key: str, limit: int, window_seconds: int) -> int | None:
    """Return retry_after seconds if limit exceeded, otherwise record hit and return None."""
    now = time.monotonic()
    cutoff = now - window_seconds
    with _rate_lock:
        if len(_rate_buckets) > _RATE_PRUNE_THRESHOLD:
            stale_keys = [k for k, dq in _rate_buckets.items() if not dq or dq[-1] <= cutoff]
            for k in stale_keys:
                _rate_buckets.pop(k, None)
        dq = _rate_buckets[bucket_key]
        while dq and dq[0] <= cutoff:
            dq.popleft()
        if len(dq) >= limit:
            retry_after = max(1, int(window_seconds - (now - dq[0])) + 1)
            return retry_after
        dq.append(now)
        return None


def _check_force_refresh_cooldown(key: str, cooldown_seconds: int) -> int | None:
    """Enforce cooldown between forced refreshes of the same (ip, repo, mode)."""
    now = time.monotonic()
    with _rate_lock:
        if len(_force_refresh_last) > _RATE_PRUNE_THRESHOLD:
            stale = [k for k, ts in _force_refresh_last.items() if now - ts > cooldown_seconds]
            for k in stale:
                _force_refresh_last.pop(k, None)
        last_ts = _force_refresh_last.get(key)
        if last_ts is not None:
            elapsed = now - last_ts
            if elapsed < cooldown_seconds:
                return max(1, int(cooldown_seconds - elapsed) + 1)
        _force_refresh_last[key] = now
        return None


app.add_middleware(
    CORSMiddleware,
    allow_origins=_get_allowed_origins(),
    allow_credentials=True,
    allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
    allow_headers=["Content-Type"],
)


def _sanitize_error_detail(detail: str) -> str:
    """Scrub secrets, token patterns, and internal filesystem paths from API error messages."""
    cleaned = redact_secret(
        str(detail or "Unexpected error."),
        os.getenv("GROQ_API_KEY", "").strip() or None,
        os.getenv("GITHUB_TOKEN", "").strip() or None,
    )
    cleaned = cleaned.replace(str(BASE_DIR), "[app]")
    return cleaned[:500]


def _build_csp_header() -> str:
    """Content Security Policy compatible with self-hosted vendor JS + Tailwind CDN + Google Fonts."""
    return "; ".join(
        [
            "default-src 'self'",
            "script-src 'self' 'unsafe-inline' https://cdn.tailwindcss.com",
            "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
            "font-src 'self' https://fonts.gstatic.com data:",
            "img-src 'self' data: https:",
            "connect-src 'self'",
            "object-src 'none'",
            "base-uri 'self'",
            "frame-ancestors 'none'",
            "form-action 'self'",
        ]
    )


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    # Optional strict HTTPS enforcement (behind reverse proxies like Render via X-Forwarded-Proto)
    enforce_https = os.getenv("ENFORCE_HTTPS", "").strip().lower() in {"1", "true", "yes"}
    if enforce_https and not _cookie_is_secure(request) and request.url.hostname not in {"127.0.0.1", "localhost"}:
        https_url = request.url.replace(scheme="https")
        return RedirectResponse(url=str(https_url), status_code=308)

    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    if not request.url.path.startswith("/docs") and not request.url.path.startswith("/openapi.json"):
        response.headers["Content-Security-Policy"] = _build_csp_header()
    if _cookie_is_secure(request):
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    if request.url.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, private"
        response.headers["Pragma"] = "no-cache"
    return response


@app.exception_handler(StarletteHTTPException)
async def custom_http_exception_handler(request: Request, exc: StarletteHTTPException) -> Response:
    if exc.status_code == 404:
        # API paths keep structured JSON 404 responses
        if request.url.path.startswith("/api/"):
            return _error_response(404, "Endpoint not found.", "not_found")
        # All browser/discovery paths (/docs, /redoc, /openapi.json, unknown routes) get custom 404.html
        not_found_path = STATIC_DIR / "404.html"
        if not_found_path.exists():
            return FileResponse(not_found_path, status_code=404)
        return _error_response(404, "Not found.", "not_found")
    return _error_response(exc.status_code, str(exc.detail or "Request failed."), "http_error")


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(_request: Request, _exc: RequestValidationError) -> JSONResponse:
    return _error_response(422, "Invalid request payload.", "validation_error")


@app.exception_handler(Exception)
async def global_exception_handler(_request: Request, _exc: Exception) -> JSONResponse:
    """Catch unhandled errors so stack traces or internals never leak to clients."""
    return _error_response(500, "Internal server error. Please try again.", "internal_error")


class AnalyzeRequest(BaseModel):
    repo_url: str = Field(..., min_length=1, max_length=300, description="GitHub repo URL or owner/repo")
    mode: Literal["roast", "recruiter"] = Field(default="roast")
    force_refresh: bool = Field(default=False)


def _error_response(
    status_code: int,
    detail: str,
    code: str,
    retry_after: int | None = None,
) -> JSONResponse:
    headers: dict[str, str] = {}
    if retry_after is not None:
        headers["Retry-After"] = str(retry_after)
    return JSONResponse(
        status_code=status_code,
        content={
            "detail": _sanitize_error_detail(detail),
            "code": code,
            "retry_after": retry_after,
        },
        headers=headers,
    )


@app.get("/", include_in_schema=False)
@app.get("/analyze", include_in_schema=False)
@app.get("/how-it-works", include_in_schema=False)
@app.get("/about", include_in_schema=False)
@app.get("/privacy", include_in_schema=False)
@app.get("/terms", include_in_schema=False)
async def serve_index() -> FileResponse:
    index_path = STATIC_DIR / "index.html"
    if not index_path.exists():
        raise HTTPException(status_code=404, detail="Frontend index.html not found.")
    return FileResponse(index_path)


@app.get("/favicon.ico", include_in_schema=False)
async def favicon() -> Response:
    return Response(status_code=204)


class VerifyKeysRequest(BaseModel):
    groq_api_key: str = Field(default="", max_length=300)
    github_token: str = Field(default="", max_length=300)
    clear_github: bool = Field(default=False)


def _cookie_is_secure(request: Request) -> bool:
    forwarded_proto = (request.headers.get("X-Forwarded-Proto") or "").lower()
    return request.url.scheme == "https" or forwarded_proto == "https"


@app.get("/api/health")
async def health_check(request: Request) -> dict[str, Any]:
    sid = request.cookies.get(SESSION_COOKIE_NAME)
    mask_info = get_session_mask_info(sid)
    env_groq = os.getenv("GROQ_API_KEY", "").strip()
    env_github = os.getenv("GITHUB_TOKEN", "").strip()
    env_groq_valid = bool(env_groq and env_groq != "gsk_your_groq_api_key_here")

    groq_source = "vault" if mask_info["groq_mask"] else ("env" if env_groq_valid else "none")
    github_source = "vault" if mask_info["github_mask"] else ("env" if env_github else "none")

    # Never expose masked previews (prefix/tail) for server environment credentials
    groq_mask = mask_info["groq_mask"] if groq_source == "vault" else ""
    github_mask = mask_info["github_mask"] if github_source == "vault" else ""

    return {
        "status": "ok",
        "primary_model": os.getenv("GROQ_MODEL", DEFAULT_PRIMARY_MODEL).strip() or DEFAULT_PRIMARY_MODEL,
        "fallback_model": os.getenv("GROQ_FALLBACK_MODEL", DEFAULT_FALLBACK_MODEL).strip() or DEFAULT_FALLBACK_MODEL,
        "groq_key_configured": groq_source != "none",
        "groq_key_source": groq_source,
        "groq_mask": groq_mask,
        "github_token_configured": github_source != "none",
        "github_token_source": github_source,
        "github_mask": github_mask,
        "vault_encrypted": True,
        "vault_ttl_seconds": get_vault_ttl_seconds(),
        "cached_entries": get_cache_count(),
    }


@app.post("/api/keys/verify")
async def verify_and_save_keys(payload: VerifyKeysRequest, request: Request) -> JSONResponse:
    client_ip = _get_client_ip(request)
    verify_limit = _env_int("RATE_LIMIT_VERIFY_PER_MIN", 10)
    retry_after = _check_rate_limit(f"verify:{client_ip}", verify_limit, 60)
    if retry_after is not None:
        return _error_response(
            429,
            f"Too many key verification attempts. Please retry in {retry_after}s.",
            "rate_limit_exceeded",
            retry_after=retry_after,
        )
    global_verify_limit = _env_int("GLOBAL_VERIFY_PER_HOUR", 60)
    global_verify_retry = _check_rate_limit("global:verify", global_verify_limit, 3600)
    if global_verify_retry is not None:
        return _error_response(
            429,
            "Service verification quota reached for this hour. Please try again later.",
            "global_quota_exceeded",
            retry_after=global_verify_retry,
        )

    existing_sid = request.cookies.get(SESSION_COOKIE_NAME)
    stored = load_session_keys(existing_sid)

    submitted_groq = payload.groq_api_key.strip()
    submitted_github = payload.github_token.strip()

    # Keep existing vaulted key if field was left blank (so users can update one key without retyping the other)
    groq_to_save = submitted_groq if submitted_groq else stored.get("groq_api_key", "")
    if payload.clear_github:
        github_to_save = ""
    else:
        github_to_save = submitted_github if submitted_github else stored.get("github_token", "")

    env_groq = os.getenv("GROQ_API_KEY", "").strip()
    env_github = os.getenv("GITHUB_TOKEN", "").strip()
    groq_to_check = groq_to_save or env_groq
    github_to_check = github_to_save or env_github

    groq_valid, groq_message = await validate_groq_key(groq_to_check)
    groq_message = redact_secret(groq_message, groq_to_check, github_to_check)

    github_valid = False
    github_message = "Optional — using public 60 req/hr limit."
    if github_to_check:
        try:
            async with httpx.AsyncClient(headers=_build_headers(github_to_check), timeout=8.0) as client:
                resp = await client.get("https://api.github.com/rate_limit")
            if resp.status_code == 200:
                limit = resp.json().get("rate", {}).get("limit", 5000)
                github_valid = True
                github_message = f"Valid GitHub token ({limit:,} req/hr limit)."
            elif resp.status_code == 401:
                github_valid = False
                github_message = "Invalid GitHub token (HTTP 401)."
            else:
                github_valid = False
                github_message = f"GitHub returned HTTP {resp.status_code}."
        except httpx.HTTPError:
            github_valid = False
            github_message = "Could not reach GitHub to verify token."

    # Only persist valid credentials in the encrypted server-side vault
    sid = existing_sid if is_valid_session_id(existing_sid) else generate_session_id()
    persisted_groq = groq_to_save if groq_valid else stored.get("groq_api_key", "")
    persisted_github = (
        "" if payload.clear_github else (github_to_save if (not submitted_github or github_valid) else stored.get("github_token", ""))
    )

    saved_info: dict[str, Any] = {"groq_mask": "", "github_mask": ""}
    if persisted_groq or persisted_github:
        saved_info = save_session_keys(sid, persisted_groq, persisted_github)

    # Return masked previews ONLY for user-supplied vaulted keys (never server .env secrets)
    groq_mask = saved_info["groq_mask"] if persisted_groq else ""
    github_mask = saved_info["github_mask"] if persisted_github else ""

    response = JSONResponse(
        status_code=200,
        content={
            "saved": bool(persisted_groq or persisted_github),
            "groq_valid": groq_valid,
            "groq_message": groq_message,
            "groq_mask": groq_mask,
            "github_configured": bool(github_to_check),
            "github_valid": github_valid,
            "github_message": github_message,
            "github_mask": github_mask,
            "vault_encrypted": True,
        },
    )
    if persisted_groq or persisted_github:
        response.set_cookie(
            key=SESSION_COOKIE_NAME,
            value=sid,
            httponly=True,
            samesite="strict",
            secure=_cookie_is_secure(request),
            max_age=get_vault_ttl_seconds(),
            path="/",
        )
    return response


@app.delete("/api/keys")
async def clear_saved_keys(request: Request) -> JSONResponse:
    sid = request.cookies.get(SESSION_COOKIE_NAME)
    delete_session_keys(sid)
    response = JSONResponse(
        status_code=200,
        content={"cleared": True, "message": "Encrypted session keys removed."},
    )
    response.delete_cookie(key=SESSION_COOKIE_NAME, path="/", samesite="strict")
    return response


@app.get("/api/recent")
async def recent_scans() -> dict[str, Any]:
    return {"items": get_recent_cached(limit=6)}


@app.post("/api/analyze")
async def analyze_repository(payload: AnalyzeRequest, request: Request) -> JSONResponse:
    started = time.perf_counter()
    client_ip = _get_client_ip(request)

    # Application-level rate limit per client IP
    analyze_limit = _env_int("RATE_LIMIT_ANALYZE_PER_MIN", 12)
    retry_after = _check_rate_limit(f"analyze:{client_ip}", analyze_limit, 60)
    if retry_after is not None:
        return _error_response(
            429,
            f"Rate limit exceeded ({analyze_limit} scans/minute). Please retry in {retry_after}s.",
            "rate_limit_exceeded",
            retry_after=retry_after,
        )

    # Global hourly API quota protecting shared server credentials from distributed bursts
    global_analyze_limit = _env_int("GLOBAL_ANALYZE_PER_HOUR", 120)
    global_retry = _check_rate_limit("global:analyze", global_analyze_limit, 3600)
    if global_retry is not None:
        return _error_response(
            429,
            "Global hourly analysis quota reached. Cached repositories remain available.",
            "global_quota_exceeded",
            retry_after=global_retry,
        )

    sid = request.cookies.get(SESSION_COOKIE_NAME)
    vault_keys = load_session_keys(sid)
    session_groq = vault_keys.get("groq_api_key") or None
    session_github = vault_keys.get("github_token") or None

    # Validate URL format immediately before opening network connections
    try:
        owner, repo = parse_github_url(payload.repo_url)
    except GitHubFetchError as exc:
        return _error_response(exc.status_code, exc.message, "invalid_url")

    # Protect forced refreshes (cache bypass) from exhausting API quota
    if payload.force_refresh:
        hourly_cap = _env_int("FORCE_REFRESH_PER_HOUR", 3)
        hourly_retry = _check_rate_limit(f"force_refresh:{client_ip}", hourly_cap, 3600)
        if hourly_retry is not None:
            return _error_response(
                429,
                f"Force refresh limit reached ({hourly_cap}/hour). Cached results remain available.",
                "force_refresh_limited",
                retry_after=hourly_retry,
            )
        cooldown_secs = _env_int("FORCE_REFRESH_COOLDOWN_SECONDS", 300, minimum=10)
        cooldown_retry = _check_force_refresh_cooldown(
            f"{client_ip}:{owner.lower()}/{repo.lower()}:{payload.mode}",
            cooldown_secs,
        )
        if cooldown_retry is not None:
            return _error_response(
                429,
                f"This repository was refreshed recently. Please wait {cooldown_retry}s before forcing another refresh.",
                "force_refresh_cooldown",
                retry_after=cooldown_retry,
            )

    async with httpx.AsyncClient(
        headers=_build_headers(session_github),
        timeout=15.0,
        follow_redirects=True,
    ) as client:
        try:
            metadata = await fetch_repo_metadata(payload.repo_url, client=client)
        except GitHubFetchError as exc:
            code = (
                "repo_not_found"
                if exc.status_code == 404
                else "github_rate_limit"
                if exc.status_code == 403
                else "github_error"
            )
            return _error_response(exc.status_code, exc.message, code, exc.retry_after)

        # Check SQLite cache keyed by (owner/repo, latest_commit_sha, mode)
        if not payload.force_refresh:
            cached = get_cached_analysis(metadata.full_name, metadata.latest_commit_sha, payload.mode)
            if cached is not None:
                elapsed_ms = int((time.perf_counter() - started) * 1000)
                # Refresh live repo counters (stars/forks/open_issues) while serving cached AI result
                merged_meta = {**cached["metadata"], **metadata.to_dict()}
                return JSONResponse(
                    status_code=200,
                    content={
                        "mode": payload.mode,
                        "cached": True,
                        "cached_at": cached["cached_at"],
                        "tokens_used": 0,
                        "original_tokens_used": cached["original_tokens_used"],
                        "latency_ms": elapsed_ms,
                        "model_used": cached["model_used"],
                        "metadata": merged_meta,
                        "stats": cached["stats"],
                        "analysis": cached["analysis"],
                    },
                )

        # Cache miss: fetch filtered tree, README, and core config/entry files
        try:
            snapshot = await fetch_repo_snapshot(metadata, client=client)
        except GitHubFetchError as exc:
            code = "github_rate_limit" if exc.status_code == 403 else "github_error"
            return _error_response(exc.status_code, exc.message, code, exc.retry_after)

    # Analyze with Groq strict structured outputs
    try:
        analysis, model_used, tokens_used = await analyze_repo(
            snapshot,
            mode=payload.mode,
            api_key_override=session_groq,
        )
    except AIAnalyzerError as exc:
        safe_detail = redact_secret(exc.message, session_groq, session_github)
        code = "groq_rate_limit" if exc.status_code == 429 else "groq_error"
        return _error_response(exc.status_code, safe_detail, code, exc.retry_after)

    stats = {
        "tree_paths_sent": len(snapshot.tree_paths),
        "total_clean_files": snapshot.total_tree_entries,
        "tree_truncated": snapshot.tree_truncated,
        "readme_included": bool(snapshot.readme_text.strip()),
        "core_files_read": list(snapshot.core_files.keys()),
    }

    saved_at = save_cached_analysis(
        metadata=metadata,
        mode=payload.mode,
        analysis=analysis,
        stats=stats,
        model_used=model_used,
        tokens_used=tokens_used,
    )

    elapsed_ms = int((time.perf_counter() - started) * 1000)
    return JSONResponse(
        status_code=200,
        content={
            "mode": payload.mode,
            "cached": False,
            "cached_at": saved_at,
            "tokens_used": tokens_used,
            "original_tokens_used": tokens_used,
            "latency_ms": elapsed_ms,
            "model_used": model_used,
            "metadata": metadata.to_dict(),
            "stats": stats,
            "analysis": analysis.model_dump(),
        },
    )


if STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
