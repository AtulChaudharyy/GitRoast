"""Groq AI analyzer using strict JSON Schema structured outputs."""

from __future__ import annotations

import json
import os
import re
from typing import Literal

from groq import (
    APIConnectionError,
    APIError,
    APIStatusError,
    APITimeoutError,
    AsyncGroq,
    AuthenticationError,
    RateLimitError,
)
from pydantic import BaseModel, Field, field_validator

from backend.github_fetcher import RepoSnapshot, format_snapshot_for_prompt

DEFAULT_PRIMARY_MODEL = "openai/gpt-oss-120b"
DEFAULT_FALLBACK_MODEL = "openai/gpt-oss-20b"

ReviewMode = Literal["roast", "recruiter"]


class GoodFirstIssue(BaseModel):
    title: str = Field(..., min_length=3, max_length=140)
    difficulty: Literal["Easy", "Medium"]
    description: str = Field(..., min_length=10, max_length=800)


class XRayAnalysis(BaseModel):
    project_summary: str = Field(..., min_length=10, max_length=600)
    mermaid_code: str = Field(..., min_length=10)
    score: int = Field(..., ge=1, le=10)
    roast_headline: str = Field(..., min_length=3, max_length=180)
    critique: str = Field(..., min_length=20, max_length=1400)
    good_first_issues: list[GoodFirstIssue] = Field(..., min_length=1, max_length=3)

    @field_validator("score", mode="before")
    @classmethod
    def clamp_score(cls, value: object) -> int:
        try:
            num = int(round(float(value)))  # type: ignore[arg-type]
        except (TypeError, ValueError):
            return 5
        return max(1, min(10, num))

    @field_validator("mermaid_code", mode="before")
    @classmethod
    def clean_mermaid(cls, value: object) -> str:
        return sanitize_mermaid_code(str(value or ""))

    @field_validator("good_first_issues", mode="before")
    @classmethod
    def cap_issues(cls, value: object) -> object:
        if isinstance(value, list) and len(value) > 3:
            return value[:3]
        return value


# Strict JSON schema compatible with Groq constrained decoding (strict: true).
# Note: Every object declares additionalProperties: false and lists all keys in required.
# Validation range keywords (minimum/maximum/minItems/maxItems) are omitted here and
# enforced via prompt instructions + Pydantic validation after decoding.
XRAY_JSON_SCHEMA: dict = {
    "name": "gitroast_report",
    "strict": True,
    "schema": {
        "type": "object",
        "properties": {
            "project_summary": {
                "type": "string",
                "description": "Exactly 2 concise sentences explaining what the repository actually does.",
            },
            "mermaid_code": {
                "type": "string",
                "description": (
                    "Valid Mermaid.js flowchart TD diagram only, with no markdown backticks. "
                    "Use simple alphanumeric node IDs and double-quoted short labels, max 12 nodes."
                ),
            },
            "score": {
                "type": "integer",
                "description": "Overall engineering quality score as an integer from 1 to 10.",
            },
            "roast_headline": {
                "type": "string",
                "description": "Short punchy verdict headline (under 14 words).",
            },
            "critique": {
                "type": "string",
                "description": "3 to 4 sentences matching the requested review mode (roast or recruiter).",
            },
            "good_first_issues": {
                "type": "array",
                "description": "Exactly 3 actionable Good First Issues referencing actual files from the repository.",
                "items": {
                    "type": "object",
                    "properties": {
                        "title": {
                            "type": "string",
                            "description": "Concise GitHub issue title.",
                        },
                        "difficulty": {
                            "type": "string",
                            "enum": ["Easy", "Medium"],
                            "description": "Contribution difficulty level.",
                        },
                        "description": {
                            "type": "string",
                            "description": "Actionable 2-3 sentence guidance referencing specific file paths from the repo.",
                        },
                    },
                    "required": ["title", "difficulty", "description"],
                    "additionalProperties": False,
                },
            },
        },
        "required": [
            "project_summary",
            "mermaid_code",
            "score",
            "roast_headline",
            "critique",
            "good_first_issues",
        ],
        "additionalProperties": False,
    },
}


class AIAnalyzerError(Exception):
    """Structured error raised during Groq analysis."""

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


_MERMAID_DANGEROUS_LINE = re.compile(
    r"^\s*(?:%%\{|click\s+|href\s+|linkstyle\s+.*javascript:)",
    flags=re.IGNORECASE,
)
_MERMAID_HTML_TAG = re.compile(r"<\s*/?\s*[A-Za-z][^>]*>")
_MERMAID_EVENT_OR_PROTO = re.compile(
    r"(?:javascript\s*:|vbscript\s*:|data\s*:\s*text/html|on[a-z]+\s*=)",
    flags=re.IGNORECASE,
)


def sanitize_mermaid_code(raw: str) -> str:
    """Strip markdown fences, block XSS vectors/directives, and normalize Mermaid flowchart code."""
    text = (raw or "").strip()
    # Remove opening/closing fenced code blocks if the model slipped them in
    text = re.sub(r"^```(?:mermaid)?\s*\n?", "", text, flags=re.IGNORECASE)
    text = re.sub(r"\n?```\s*$", "", text)
    # Strip Mermaid init directives that can override securityLevel
    text = re.sub(r"%%\{[\s\S]*?\}%%", "", text)
    text = text.strip()

    if not text:
        return 'flowchart TD\n    Repo["Repository"] --> Core["Core Source"]'

    clean_lines: list[str] = []
    for raw_line in text.splitlines():
        line = raw_line.rstrip()
        if not line.strip():
            continue
        if _MERMAID_DANGEROUS_LINE.match(line):
            continue
        if _MERMAID_EVENT_OR_PROTO.search(line):
            continue
        # Remove embedded HTML tags inside node labels
        line = _MERMAID_HTML_TAG.sub("", line)
        if line.strip():
            clean_lines.append(line)
        if len(clean_lines) >= 40:
            break

    if not clean_lines:
        return 'flowchart TD\n    Repo["Repository"] --> Core["Core Source"]'

    first = clean_lines[0].strip()
    if not re.match(r"^(?:flowchart|graph)\s+(?:TD|TB|LR|RL|BT)\b", first, flags=re.IGNORECASE):
        clean_lines.insert(0, "flowchart TD")
    elif first.lower().startswith("graph "):
        direction = first.split()[1].upper() if len(first.split()) > 1 else "TD"
        clean_lines[0] = f"flowchart {direction}"

    return "\n".join(clean_lines)[:4000]


def _build_system_prompt(mode: ReviewMode) -> str:
    if mode == "roast":
        persona = (
            "You are a witty, brutally honest Staff Engineer reviewing a GitHub repo for 'GITROAST'. "
            "Your roast_headline should be razor-sharp and funny. "
            "Your critique must be 3-4 punchy sentences pointing out real architectural quirks, complexity, "
            "dependency bloat, naming choices, or trade-offs observed in the provided files—never generic fluff, "
            "and never mean-spirited toward individuals (roast the code/architecture, not the humans). "
            "Be fair with the score (1-10): truly iconic well-engineered repos deserve 8-9, chaotic ones 3-5."
        )
    else:
        persona = (
            "You are a calm, insightful Principal Engineer writing a recruiter-friendly technical brief. "
            "Your roast_headline should be a crisp, impressive executive summary headline. "
            "Your critique must be 3-4 professional, constructive sentences highlighting architectural strengths, "
            "engineering maturity, stack choices, and realistic growth areas grounded in the provided files. "
            "Be objective and credible with the score (1-10)."
        )

    return (
        f"{persona}\n\n"
        "Strict Output Rules:\n"
        "1. project_summary: Exactly 2 concise sentences describing what the repo actually does.\n"
        "2. mermaid_code: Output ONLY valid Mermaid.js `flowchart TD` syntax with NO markdown backticks.\n"
        "   - Use simple alphanumeric node IDs only (e.g., Client, API, Core, Parser, Config, Tests).\n"
        "   - Keep it to at most 12 nodes mapping real folders, modules, services, DBs, or APIs.\n"
        "   - Wrap every node label in double quotes, e.g. `API[\"API Router\"]`, avoiding quotes, angle brackets, "
        "braces, semicolons, or HTML tags inside labels.\n"
        "   - Use `-->` arrows (optionally `-->|\"label\"|`). One statement per line.\n"
        "   - End with clean lines; no trailing comments or prose.\n"
        "3. score: An integer from 1 to 10.\n"
        "4. good_first_issues: Return EXACTLY 3 concrete, actionable issues. Every description MUST reference "
        "real file paths visible in the provided file tree or core files. Assign difficulty as \"Easy\" or \"Medium\"."
    )


def _extract_retry_after(error: RateLimitError) -> int | None:
    response = getattr(error, "response", None)
    if response is None:
        return None
    raw = response.headers.get("retry-after") or response.headers.get("Retry-After")
    if not raw:
        return None
    try:
        return max(1, int(round(float(raw))))
    except ValueError:
        return None


async def _call_groq_model(
    client: AsyncGroq,
    model: str,
    system_prompt: str,
    user_prompt: str,
) -> tuple[XRayAnalysis, str, int]:
    """Call a single Groq model with strict json_schema structured outputs."""
    kwargs: dict = {
        "model": model,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ],
        "response_format": {
            "type": "json_schema",
            "json_schema": XRAY_JSON_SCHEMA,
        },
        "temperature": 0.6,
        "max_completion_tokens": 4096,
    }
    if "gpt-oss" in model.lower():
        kwargs["reasoning_effort"] = "low"

    completion = await client.chat.completions.create(**kwargs)
    content = (completion.choices[0].message.content or "").strip() if completion.choices else ""
    if not content:
        raise AIAnalyzerError(
            f"Groq model '{model}' returned an empty response.",
            status_code=502,
        )

    try:
        parsed_json = json.loads(content)
    except json.JSONDecodeError as exc:
        raise AIAnalyzerError(
            f"Failed to parse structured JSON from Groq model '{model}'.",
            status_code=502,
        ) from exc

    analysis = XRayAnalysis.model_validate(parsed_json)
    usage = getattr(completion, "usage", None)
    total_tokens = int(getattr(usage, "total_tokens", 0) or 0)
    used_model = getattr(completion, "model", None) or model
    return analysis, used_model, total_tokens


async def validate_groq_key(api_key: str) -> tuple[bool, str]:
    """Validate a Groq API key without consuming completion tokens."""
    cleaned = (api_key or "").strip()
    if not cleaned or cleaned == "gsk_your_groq_api_key_here":
        return False, "No Groq API key provided."
    client = AsyncGroq(api_key=cleaned, timeout=10.0, max_retries=0)
    try:
        await client.models.list()
        return True, "Groq API key is valid and active."
    except AuthenticationError:
        return False, "Invalid Groq API key. Double-check your key at console.groq.com/keys."
    except RateLimitError:
        return True, "Key recognized (currently rate-limited by Groq)."
    except (APITimeoutError, APIConnectionError):
        return False, "Could not reach Groq to verify the key. Check your connection."
    except Exception as exc:
        return False, f"Verification error: {getattr(exc, 'message', str(exc))}"
    finally:
        await client.close()


async def analyze_repo(
    snapshot: RepoSnapshot,
    mode: ReviewMode = "roast",
    api_key_override: str | None = None,
) -> tuple[XRayAnalysis, str, int]:
    """Analyze a repository snapshot with Groq structured outputs.

    Returns (analysis, model_used, total_tokens).
    """
    api_key = (api_key_override or "").strip() or os.getenv("GROQ_API_KEY", "").strip()
    if not api_key or api_key == "gsk_your_groq_api_key_here":
        raise AIAnalyzerError(
            "GROQ_API_KEY is missing or still set to the placeholder value. "
            "Click the API Key button in the top bar to add your key from https://console.groq.com/keys.",
            status_code=500,
        )

    primary_model = os.getenv("GROQ_MODEL", DEFAULT_PRIMARY_MODEL).strip() or DEFAULT_PRIMARY_MODEL
    fallback_model = os.getenv("GROQ_FALLBACK_MODEL", DEFAULT_FALLBACK_MODEL).strip() or DEFAULT_FALLBACK_MODEL

    system_prompt = _build_system_prompt(mode)
    repo_context = format_snapshot_for_prompt(snapshot)
    user_prompt = (
        f"Analyze this public GitHub repository in '{mode}' mode and produce the GITROAST report.\n\n"
        f"{repo_context}"
    )

    models_to_try = [primary_model]
    if fallback_model and fallback_model != primary_model:
        models_to_try.append(fallback_model)

    client = AsyncGroq(api_key=api_key, timeout=25.0, max_retries=0)
    last_error: Exception | None = None

    try:
        for index, model in enumerate(models_to_try):
            try:
                return await _call_groq_model(client, model, system_prompt, user_prompt)
            except AuthenticationError as exc:
                raise AIAnalyzerError(
                    "Invalid GROQ_API_KEY. Please verify your key at https://console.groq.com/keys.",
                    status_code=401,
                ) from exc
            except RateLimitError as exc:
                retry_after = _extract_retry_after(exc)
                wait_msg = f" Please retry in {retry_after}s." if retry_after else " Please wait a moment and retry."
                raise AIAnalyzerError(
                    f"Groq API rate limit reached for '{model}'.{wait_msg}",
                    status_code=429,
                    retry_after=retry_after,
                ) from exc
            except (APITimeoutError, APIConnectionError, APIStatusError, APIError, AIAnalyzerError) as exc:
                last_error = exc
                if index < len(models_to_try) - 1:
                    continue
                if isinstance(exc, AIAnalyzerError):
                    raise
                if isinstance(exc, APITimeoutError):
                    raise AIAnalyzerError(
                        "Groq API request timed out. Please try again in a few seconds.",
                        status_code=504,
                    ) from exc
                raise AIAnalyzerError(
                    f"Groq API error: {getattr(exc, 'message', str(exc))}",
                    status_code=502,
                ) from exc
    finally:
        await client.close()

    raise AIAnalyzerError(
        f"Analysis failed across configured Groq models: {last_error}",
        status_code=502,
    )
