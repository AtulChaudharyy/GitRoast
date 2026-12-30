"""Async GitHub REST API client with noise filtering and token-budget trimming."""

from __future__ import annotations

import asyncio
import os
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

import httpx

GITHUB_API_BASE = "https://api.github.com"

NOISE_DIRS = frozenset(
    {
        "node_modules",
        ".git",
        "dist",
        "build",
        "__pycache__",
        ".venv",
        "venv",
        ".env",
        "env",
        ".next",
        ".nuxt",
        ".svelte-kit",
        "coverage",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".tox",
        ".nox",
        "target",
        "vendor",
        ".idea",
        ".vscode",
        ".cache",
        ".gradle",
        "out",
        "obj",
        "bin",
    }
)

LOCKFILES = frozenset(
    {
        "package-lock.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "poetry.lock",
        "pipfile.lock",
        "cargo.lock",
        "composer.lock",
        "gemfile.lock",
        "go.sum",
        "uv.lock",
        "bun.lockb",
        "bun.lock",
        "shrinkwrap.yaml",
    }
)

NOISE_EXTENSIONS = frozenset(
    {
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".svg",
        ".ico",
        ".webp",
        ".bmp",
        ".tiff",
        ".avif",
        ".mp4",
        ".mp3",
        ".wav",
        ".ogg",
        ".webm",
        ".mov",
        ".avi",
        ".pdf",
        ".doc",
        ".docx",
        ".xls",
        ".xlsx",
        ".ppt",
        ".pptx",
        ".zip",
        ".tar",
        ".gz",
        ".bz2",
        ".xz",
        ".7z",
        ".rar",
        ".woff",
        ".woff2",
        ".ttf",
        ".eot",
        ".otf",
        ".pyc",
        ".pyo",
        ".pyd",
        ".so",
        ".dll",
        ".dylib",
        ".exe",
        ".bin",
        ".class",
        ".jar",
        ".war",
        ".o",
        ".a",
        ".lib",
        ".sqlite",
        ".sqlite3",
        ".db",
        ".parquet",
        ".feather",
        ".pkl",
        ".pickle",
        ".h5",
        ".pt",
        ".pth",
        ".onnx",
        ".safetensors",
        ".wasm",
        ".map",
        ".snap",
    }
)

# Priority order for core entry/config files (lowercased full path or filename)
PRIORITY_EXACT_PATHS = (
    "package.json",
    "pyproject.toml",
    "requirements.txt",
    "main.py",
    "app.py",
    "manage.py",
    "index.ts",
    "index.js",
    "src/main.py",
    "src/app.py",
    "src/index.ts",
    "src/index.js",
    "backend/main.py",
    "server.py",
    "server.ts",
    "server.js",
    "dockerfile",
    "go.mod",
    "cargo.toml",
    "src/main.rs",
    "cmd/main.go",
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
    "setup.py",
    "setup.cfg",
    "gemfile",
    "composer.json",
    "next.config.js",
    "next.config.mjs",
    "next.config.ts",
    "vite.config.ts",
    "vite.config.js",
)

PRIORITY_FILENAMES = (
    "package.json",
    "pyproject.toml",
    "requirements.txt",
    "main.py",
    "app.py",
    "manage.py",
    "index.ts",
    "index.js",
    "server.py",
    "server.ts",
    "server.js",
    "dockerfile",
    "go.mod",
    "cargo.toml",
    "main.go",
    "main.rs",
    "__init__.py",
)

README_CANDIDATES = ("readme.md", "readme.mdx", "readme.rst", "readme.txt", "readme")

MAX_TREE_PATHS = 120
MAX_README_CHARS = 2500
MAX_CORE_FILES = 3
MAX_FILE_LINES = 100
MAX_FILE_CHARS = 2600

OWNER_REPO_SEGMENT = re.compile(r"^[A-Za-z0-9._-]+$")


class GitHubFetchError(Exception):
    """Structured error raised during GitHub URL parsing or REST API calls."""

    def __init__(
        self,
        message: str,
        status_code: int = 502,
        retry_after: int | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.retry_after = retry_after


@dataclass
class RepoMetadata:
    owner: str
    repo: str
    full_name: str
    html_url: str
    description: str
    default_branch: str
    latest_commit_sha: str
    stars: int
    forks: int
    open_issues: int
    language: str
    topics: list[str] = field(default_factory=list)
    license_name: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "owner": self.owner,
            "repo": self.repo,
            "full_name": self.full_name,
            "html_url": self.html_url,
            "description": self.description,
            "default_branch": self.default_branch,
            "latest_commit_sha": self.latest_commit_sha,
            "stars": self.stars,
            "forks": self.forks,
            "open_issues": self.open_issues,
            "language": self.language,
            "topics": self.topics,
            "license_name": self.license_name,
        }


@dataclass
class RepoSnapshot:
    metadata: RepoMetadata
    tree_paths: list[str]
    total_tree_entries: int
    tree_truncated: bool
    readme_text: str
    core_files: dict[str, str]


def parse_github_url(raw_input: str) -> tuple[str, str]:
    """Parse a GitHub repository URL or 'owner/repo' shorthand."""
    cleaned = (raw_input or "").strip()
    if not cleaned:
        raise GitHubFetchError(
            "Please enter a GitHub repository URL or owner/repo shorthand.",
            status_code=400,
        )

    # Support shorthand like "fastapi/fastapi" or "fastapi/fastapi.git"
    if "://" not in cleaned and not cleaned.lower().startswith("github.com/"):
        parts = [p for p in cleaned.strip("/").split("/") if p]
        if len(parts) != 2:
            raise GitHubFetchError(
                "Invalid repository format. Use 'https://github.com/owner/repo' or 'owner/repo'.",
                status_code=400,
            )
        owner, repo = parts[0], parts[1]
    else:
        if "://" not in cleaned:
            cleaned = f"https://{cleaned}"
        parsed = urlparse(cleaned)
        host = (parsed.hostname or "").lower()
        if host not in {"github.com", "www.github.com"}:
            raise GitHubFetchError(
                "Only public github.com repositories are supported.",
                status_code=400,
            )
        parts = [p for p in parsed.path.strip("/").split("/") if p]
        if len(parts) < 2:
            raise GitHubFetchError(
                "Incomplete GitHub URL. Include both owner and repository name.",
                status_code=400,
            )
        owner, repo = parts[0], parts[1]

    if repo.endswith(".git"):
        repo = repo[:-4]

    if (
        not owner
        or not repo
        or owner in {".", ".."}
        or repo in {".", ".."}
        or not OWNER_REPO_SEGMENT.match(owner)
        or not OWNER_REPO_SEGMENT.match(repo)
    ):
        raise GitHubFetchError(
            "Invalid GitHub owner or repository name.",
            status_code=400,
        )

    return owner, repo


def _build_headers(github_token: str | None = None) -> dict[str, str]:
    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "GITROAST/1.0",
    }
    token = (github_token if github_token is not None else "").strip() or os.getenv("GITHUB_TOKEN", "").strip()
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def _raise_for_github_status(response: httpx.Response, owner: str, repo: str) -> None:
    if response.status_code < 400:
        return

    status = response.status_code
    if status == 404:
        raise GitHubFetchError(
            f"Repository '{owner}/{repo}' was not found or is private. "
            "Check the URL and make sure the repository is public.",
            status_code=404,
        )

    if status in (403, 429):
        remaining = response.headers.get("X-RateLimit-Remaining")
        reset_raw = response.headers.get("X-RateLimit-Reset")
        retry_after_header = response.headers.get("Retry-After")
        retry_after: int | None = None
        reset_note = ""

        if retry_after_header and retry_after_header.isdigit():
            retry_after = int(retry_after_header)
            reset_note = f" Try again in ~{retry_after}s."
        elif reset_raw and reset_raw.isdigit():
            reset_ts = int(reset_raw)
            now_ts = int(datetime.now(timezone.utc).timestamp())
            wait_secs = max(1, reset_ts - now_ts)
            retry_after = wait_secs
            mins = max(1, round(wait_secs / 60))
            reset_note = f" Rate limit resets in ~{mins} minute(s)."

        if remaining == "0" or status == 429 or "rate limit" in response.text.lower():
            raise GitHubFetchError(
                "GitHub API rate limit exceeded."
                + reset_note
                + " Add a GITHUB_TOKEN to your .env file to raise the limit from 60 to 5,000 requests/hour.",
                status_code=403,
                retry_after=retry_after,
            )

        raise GitHubFetchError(
            f"GitHub denied access to '{owner}/{repo}' (HTTP {status}).",
            status_code=403,
        )

    if status == 401:
        raise GitHubFetchError(
            "GitHub rejected the configured GITHUB_TOKEN (HTTP 401). "
            "Verify your token or leave GITHUB_TOKEN blank for public repos.",
            status_code=401,
        )

    if status == 409:
        raise GitHubFetchError(
            f"Repository '{owner}/{repo}' appears to be empty (no commits yet).",
            status_code=400,
        )

    raise GitHubFetchError(
        f"GitHub API returned unexpected error HTTP {status} for '{owner}/{repo}'.",
        status_code=502,
    )


def _is_noise_path(path: str) -> bool:
    """Return True if a file path belongs to build output, deps, lockfiles, or binary assets."""
    normalized = path.replace("\\", "/")
    parts = normalized.split("/")
    lower_parts = [p.lower() for p in parts]

    for segment in lower_parts[:-1]:
        if segment in NOISE_DIRS:
            return True

    filename = lower_parts[-1]
    if filename in LOCKFILES:
        return True
    if filename.endswith((".min.js", ".min.css", ".min.mjs", ".d.ts.map")):
        return True
    if filename == ".ds_store" or filename == "thumbs.db":
        return True

    _, ext = os.path.splitext(filename)
    if ext in NOISE_EXTENSIONS:
        return True

    return False


def _select_tree_paths(raw_tree: list[dict[str, Any]]) -> tuple[list[str], int, bool]:
    """Filter noise paths and keep the ~120 most architecturally informative paths."""
    blobs: list[str] = []
    for entry in raw_tree:
        if entry.get("type") != "blob":
            continue
        path = entry.get("path")
        if not isinstance(path, str) or not path:
            continue
        if _is_noise_path(path):
            continue
        blobs.append(path)

    total_clean = len(blobs)
    if total_clean <= MAX_TREE_PATHS:
        return sorted(blobs), total_clean, False

    def path_rank(path: str) -> tuple[int, int, int, str]:
        lower = path.lower()
        parts = lower.split("/")
        depth = len(parts) - 1
        # Demote tests/docs/examples/fixtures so core source files win the 120-path budget
        top = parts[0]
        is_demoted = 1 if top in {"tests", "test", "__tests__", "docs", "doc", "examples", "example", "fixtures", "benchmarks", "scripts", ".github"} else 0
        # Promote root config files and priority entrypoints
        is_priority = 0 if (lower in PRIORITY_EXACT_PATHS or parts[-1] in PRIORITY_FILENAMES or parts[-1] in README_CANDIDATES) else 1
        return (is_demoted, is_priority, depth, lower)

    selected = sorted(blobs, key=path_rank)[:MAX_TREE_PATHS]
    selected.sort()
    return selected, total_clean, True


def _pick_readme_path(all_clean_paths: list[str]) -> str | None:
    """Find the best root-level README file path, if present."""
    root_files = {p.lower(): p for p in all_clean_paths if "/" not in p}
    for candidate in README_CANDIDATES:
        if candidate in root_files:
            return root_files[candidate]
    return None


def _pick_core_file_paths(all_clean_paths: list[str], readme_path: str | None) -> list[str]:
    """Select up to 3 core config/entry files using exact path priority, then shallow filename match."""
    lower_map = {p.lower(): p for p in all_clean_paths}
    chosen: list[str] = []
    seen: set[str] = set()
    if readme_path:
        seen.add(readme_path)

    for exact in PRIORITY_EXACT_PATHS:
        if exact in lower_map and lower_map[exact] not in seen:
            path = lower_map[exact]
            chosen.append(path)
            seen.add(path)
            if len(chosen) >= MAX_CORE_FILES:
                return chosen

    # Second pass: shallowest matching priority filename (depth <= 2)
    candidates: list[tuple[int, int, str]] = []
    for path in all_clean_paths:
        if path in seen:
            continue
        lower = path.lower()
        parts = lower.split("/")
        depth = len(parts) - 1
        if depth > 2:
            continue
        if parts[0] in {"tests", "test", "docs", "examples", "fixtures"}:
            continue
        fname = parts[-1]
        if fname in PRIORITY_FILENAMES:
            # Skip nested __init__.py if we already have other files unless nothing else fits
            prio_idx = PRIORITY_FILENAMES.index(fname)
            candidates.append((depth, prio_idx, path))

    candidates.sort()
    for _, _, path in candidates:
        chosen.append(path)
        seen.add(path)
        if len(chosen) >= MAX_CORE_FILES:
            break

    return chosen


def _truncate_lines(text: str, max_lines: int = MAX_FILE_LINES, max_chars: int = MAX_FILE_CHARS) -> str:
    lines = text.splitlines()
    was_truncated = False
    if len(lines) > max_lines:
        lines = lines[:max_lines]
        was_truncated = True
    clipped = "\n".join(lines)
    if len(clipped) > max_chars:
        clipped = clipped[:max_chars]
        was_truncated = True
    if was_truncated:
        clipped += "\n... [truncated]"
    return clipped


async def _fetch_raw_file(
    client: httpx.AsyncClient,
    owner: str,
    repo: str,
    path: str,
    ref: str,
) -> str:
    """Fetch a single text file from GitHub Contents API using raw media type."""
    url = f"{GITHUB_API_BASE}/repos/{owner}/{repo}/contents/{path}"
    try:
        resp = await client.get(
            url,
            params={"ref": ref},
            headers={"Accept": "application/vnd.github.raw+json"},
        )
    except httpx.HTTPError:
        return ""
    if resp.status_code != 200:
        return ""
    # Guard against accidental binary content
    raw_bytes = resp.content
    if b"\x00" in raw_bytes[:1024]:
        return ""
    return raw_bytes.decode("utf-8", errors="replace")


async def fetch_repo_metadata(raw_url: str, client: httpx.AsyncClient | None = None) -> RepoMetadata:
    """Fetch repository metadata and latest commit SHA on the default branch."""
    owner, repo = parse_github_url(raw_url)
    owns_client = client is None
    if owns_client:
        client = httpx.AsyncClient(headers=_build_headers(), timeout=12.0, follow_redirects=True)

    assert client is not None
    try:
        repo_resp = await client.get(f"{GITHUB_API_BASE}/repos/{owner}/{repo}")
        _raise_for_github_status(repo_resp, owner, repo)
        repo_data = repo_resp.json()

        if repo_data.get("private") is True:
            raise GitHubFetchError(
                f"Repository '{owner}/{repo}' is private. GITROAST only analyzes public GitHub repositories.",
                status_code=403,
            )

        default_branch = repo_data.get("default_branch") or "main"
        full_name = repo_data.get("full_name") or f"{owner}/{repo}"
        canonical_owner, canonical_repo = full_name.split("/", 1) if "/" in full_name else (owner, repo)

        commit_resp = await client.get(
            f"{GITHUB_API_BASE}/repos/{canonical_owner}/{canonical_repo}/commits/{default_branch}"
        )
        _raise_for_github_status(commit_resp, canonical_owner, canonical_repo)
        commit_data = commit_resp.json()
        latest_sha = commit_data.get("sha") or ""
        if not latest_sha:
            raise GitHubFetchError(
                f"Could not determine latest commit SHA for '{full_name}'.",
                status_code=502,
            )

        license_info = repo_data.get("license")
        license_name = license_info.get("spdx_id") if isinstance(license_info, dict) else None
        if license_name == "NOASSERTION":
            license_name = license_info.get("name") if isinstance(license_info, dict) else None

        return RepoMetadata(
            owner=canonical_owner,
            repo=canonical_repo,
            full_name=full_name,
            html_url=repo_data.get("html_url") or f"https://github.com/{full_name}",
            description=repo_data.get("description") or "",
            default_branch=default_branch,
            latest_commit_sha=latest_sha,
            stars=int(repo_data.get("stargazers_count") or 0),
            forks=int(repo_data.get("forks_count") or 0),
            open_issues=int(repo_data.get("open_issues_count") or 0),
            language=repo_data.get("language") or "Unknown",
            topics=list(repo_data.get("topics") or [])[:8],
            license_name=license_name,
        )
    except httpx.TimeoutException as exc:
        raise GitHubFetchError(
            "Timed out while contacting the GitHub API. Please try again.",
            status_code=504,
        ) from exc
    except httpx.RequestError as exc:
        raise GitHubFetchError(
            f"Network error while contacting GitHub API: {exc}",
            status_code=502,
        ) from exc
    finally:
        if owns_client:
            await client.aclose()


async def fetch_repo_snapshot(metadata: RepoMetadata, client: httpx.AsyncClient | None = None) -> RepoSnapshot:
    """Fetch filtered file tree, README.md, and up to 3 core config/entry files."""
    owns_client = client is None
    if owns_client:
        client = httpx.AsyncClient(headers=_build_headers(), timeout=15.0, follow_redirects=True)

    assert client is not None
    try:
        tree_resp = await client.get(
            f"{GITHUB_API_BASE}/repos/{metadata.owner}/{metadata.repo}/git/trees/{metadata.latest_commit_sha}",
            params={"recursive": "1"},
        )
        _raise_for_github_status(tree_resp, metadata.owner, metadata.repo)
        tree_data = tree_resp.json()
        raw_tree = tree_data.get("tree") or []
        api_truncated = bool(tree_data.get("truncated"))

        all_clean_paths = [
            entry["path"]
            for entry in raw_tree
            if entry.get("type") == "blob"
            and isinstance(entry.get("path"), str)
            and not _is_noise_path(entry["path"])
        ]
        selected_paths, total_clean, local_truncated = _select_tree_paths(raw_tree)

        readme_path = _pick_readme_path(all_clean_paths)
        core_paths = _pick_core_file_paths(all_clean_paths, readme_path)

        tasks: list[asyncio.Future[str] | Any] = []
        if readme_path:
            tasks.append(
                _fetch_raw_file(
                    client, metadata.owner, metadata.repo, readme_path, metadata.latest_commit_sha
                )
            )
        for path in core_paths:
            tasks.append(
                _fetch_raw_file(
                    client, metadata.owner, metadata.repo, path, metadata.latest_commit_sha
                )
            )

        results = await asyncio.gather(*tasks) if tasks else []

        readme_text = ""
        idx = 0
        if readme_path:
            raw_readme = results[0] or ""
            readme_text = raw_readme[:MAX_README_CHARS]
            if len(raw_readme) > MAX_README_CHARS:
                readme_text += "\n... [README truncated]"
            idx = 1

        core_files: dict[str, str] = {}
        for offset, path in enumerate(core_paths):
            content = results[idx + offset] or ""
            if content.strip():
                core_files[path] = _truncate_lines(content)

        return RepoSnapshot(
            metadata=metadata,
            tree_paths=selected_paths,
            total_tree_entries=total_clean,
            tree_truncated=api_truncated or local_truncated,
            readme_text=readme_text,
            core_files=core_files,
        )
    except httpx.TimeoutException as exc:
        raise GitHubFetchError(
            "Timed out while fetching repository files from GitHub.",
            status_code=504,
        ) from exc
    except httpx.RequestError as exc:
        raise GitHubFetchError(
            f"Network error while fetching repository files: {exc}",
            status_code=502,
        ) from exc
    finally:
        if owns_client:
            await client.aclose()


def format_snapshot_for_prompt(snapshot: RepoSnapshot, max_chars: int = 9600) -> str:
    """Serialize a RepoSnapshot into a compact markdown context under ~2,500-3,000 tokens."""
    meta = snapshot.metadata
    parts: list[str] = [
        f"# Repository: {meta.full_name}",
        f"Description: {meta.description or 'None provided'}",
        f"Primary Language: {meta.language} | Stars: {meta.stars:,} | Forks: {meta.forks:,} | Open Issues: {meta.open_issues:,}",
    ]
    if meta.topics:
        parts.append(f"Topics: {', '.join(meta.topics)}")
    if meta.license_name:
        parts.append(f"License: {meta.license_name}")

    tree_header = (
        f"\n## File Tree ({len(snapshot.tree_paths)} shown of {snapshot.total_tree_entries} filtered files"
        + (", truncated" if snapshot.tree_truncated else "")
        + "):"
    )
    parts.append(tree_header)
    parts.append("\n".join(snapshot.tree_paths) if snapshot.tree_paths else "(empty tree)")

    if snapshot.readme_text.strip():
        parts.append("\n## README.md (excerpt):")
        parts.append(snapshot.readme_text.strip())

    if snapshot.core_files:
        parts.append("\n## Core Files (truncated):")
        for path, content in snapshot.core_files.items():
            parts.append(f"\n### `{path}`\n```\n{content}\n```")

    combined = "\n".join(parts)
    if len(combined) > max_chars:
        combined = combined[:max_chars] + "\n... [context capped for token budget]"
    return combined
