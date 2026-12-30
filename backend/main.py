"""FastAPI application for GITROAST with SQLite commit-SHA caching."""

from __future__ import annotations

import json
import os
import sqlite3
import time
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

import httpx
from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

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
    init_vault_db,
    is_valid_session_id,
    load_session_keys,
    mask_secret,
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
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
    allow_headers=["*"],
)


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    if request.url.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, private"
        response.headers["Pragma"] = "no-cache"
    return response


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
            "detail": detail,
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

    groq_mask = mask_info["groq_mask"] or (mask_secret(env_groq) if env_groq_valid else "")
    github_mask = mask_info["github_mask"] or (mask_secret(env_github) if env_github else "")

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
        "cached_entries": get_cache_count(),
    }


@app.post("/api/keys/verify")
async def verify_and_save_keys(payload: VerifyKeysRequest, request: Request) -> JSONResponse:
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

    saved_info = {"groq_mask": "", "github_mask": ""}
    if persisted_groq or persisted_github:
        saved_info = save_session_keys(sid, persisted_groq, persisted_github)

    groq_mask = saved_info["groq_mask"] or (mask_secret(env_groq) if (env_groq and env_groq != "gsk_your_groq_api_key_here") else "")
    github_mask = saved_info["github_mask"] or mask_secret(env_github)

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
            max_age=60 * 60 * 24 * 30,  # 30 days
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
    sid = request.cookies.get(SESSION_COOKIE_NAME)
    vault_keys = load_session_keys(sid)
    session_groq = vault_keys.get("groq_api_key") or None
    session_github = vault_keys.get("github_token") or None

    # Validate URL format immediately before opening network connections
    try:
        parse_github_url(payload.repo_url)
    except GitHubFetchError as exc:
        return _error_response(exc.status_code, exc.message, "invalid_url")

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
