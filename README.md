# GITROAST

Turn any public GitHub repository URL into an interactive **Mermaid.js architecture diagram**, a **brutally honest (or recruiter-friendly) code review**, and **3 actionable Good First Issues** in seconds—with zero cloning and built-in SQLite commit-SHA caching.

## Pages & Experience

Designed with a calm, dark, content-first **labs.google**-inspired interface:

- **`/` — Landing Page:** Official overview, interactive showcase cards, stats strip, and quick-launch input.
- **`/analyze` — Analyzer Studio:** Full repository scanner with Brutal Roast / Recruiter Mode toggle, 3-step live progress, Mermaid.js map, and copyable Good First Issues.
- **`/how-it-works` — Technical Architecture:** Visual 4-stage pipeline breakdown, token-budget rules, and API reference.
- **`/about` — About GITROAST:** Mission, experiment principles, tech stack, and interactive FAQ.
- **`/privacy` & `/terms`:** Transparent documentation for public-repo access, local SQLite storage, and third-party APIs.

## Quick Start

### 1. Create a virtual environment & install dependencies

```bash
python -m venv .venv
# Or with uv:
uv venv .venv
```

Activate it:

- **Windows (PowerShell):**
  ```powershell
  .venv\Scripts\Activate.ps1
  ```
- **macOS / Linux:**
  ```bash
  source .venv/bin/activate
  ```

Install packages:

```bash
pip install -r requirements.txt
```

### 2. Configure environment variables

Copy `.env.example` to `.env` and add your Groq API key (free at [console.groq.com](https://console.groq.com/keys)):

```powershell
Copy-Item .env.example .env
```

```env
GROQ_API_KEY=gsk_your_actual_key_here
# Optional: raises GitHub API limit from 60/hr to 5,000/hr
GITHUB_TOKEN=
```

### 3. Run the server

```bash
uvicorn backend.main:app --reload
```

Open **http://127.0.0.1:8000** in your browser.

## API Endpoints

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/`, `/analyze`, `/how-it-works`, `/about`, `/privacy`, `/terms` | Serves the single-page app (`static/index.html`) |
| `GET` | `/api/health` | Health check with model and cache stats |
| `POST` | `/api/analyze` | Analyzes a repo (`{"repo_url": "owner/repo", "mode": "roast" \| "recruiter", "force_refresh": false}`) |
| `GET` | `/api/recent` | Returns recent cached scans from SQLite |
