<div align="center">

# G I T R O A S T

**An intelligent perspective on software architecture.**

*Every repository tells a story. Not every story is well written.*

<br>

![Python](https://img.shields.io/badge/Python-171717?style=for-the-badge&logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-171717?style=for-the-badge&logo=fastapi&logoColor=white)
![Groq](https://img.shields.io/badge/Groq-171717?style=for-the-badge&logoColor=white)
![SQLite](https://img.shields.io/badge/SQLite-171717?style=for-the-badge&logo=sqlite&logoColor=white)
![Mermaid](https://img.shields.io/badge/Mermaid.js-171717?style=for-the-badge&logo=mermaid&logoColor=white)

<br>

`NO CLONING` / `AI-POWERED ANALYSIS` / `INTELLIGENT CACHING`

[Overview](#overview) · [Capabilities](#capabilities) · [Architecture](#architecture) · [Installation](#installation) · [API](#api-reference)

</div>

---

## Overview

**GITROAST** is an AI-powered repository intelligence platform designed to examine, interpret, and critique public GitHub repositories.

Transform a single repository URL into an interactive architecture diagram, a comprehensive code review, and three actionable contribution opportunities.

No cloning. No unnecessary complexity. No misplaced compliments.

> Good code speaks for itself. Everything else deserves a second opinion.

## Capabilities

| Capability | Description |
|:---|:---|
| Architecture Mapping | Interactive Mermaid.js diagrams that reveal repository structure and relationships. |
| Brutal Roast | Uncompromising criticism of architectural decisions and code quality. |
| Recruiter Mode | Refined, professional assessments of technical competence and engineering practices. |
| Contribution Intelligence | Three actionable Good First Issues tailored to the repository. |
| Intelligent Caching | Commit-SHA-based SQLite caching for efficient, repeatable analysis. |
| Zero-Cloning Analysis | Direct repository inspection through the GitHub API. |
| Live Processing | Transparent, three-stage analysis progress. |
| Minimal Interface | A dark, content-first experience inspired by Google Labs. |

## Two Perspectives. One Repository.

### 01 / Brutal Roast

**Precision without politeness.**

An unfiltered examination of questionable design patterns, architectural inconsistencies, technical debt, and engineering decisions.

For developers who value improvement over reassurance.

### 02 / Recruiter Mode

**Criticism with composure.**

A professional assessment of repository quality, technical strengths, maintainability, and portfolio potential.

For developers who understand that presentation matters as much as implementation.

---

## Architecture

*Complexity, made comprehensible.*

```mermaid
flowchart TD
    A["Repository URL"] --> B["GitHub API"]
    B --> C{"Cached Commit SHA?"}
    C -->|Yes| D["SQLite Cache"]
    C -->|No| E["Repository Scanner"]
    E --> F["Context & Token Management"]
    F --> G["Groq Inference Engine"]
    G --> H["Architecture Map"]
    G --> I["Technical Review"]
    G --> J["Contribution Opportunities"]
    H --> K["Analysis Studio"]
    I --> K
    J --> K
    K --> L["Persist Analysis"]
    D --> K

    classDef default fill:#171717,stroke:#525252,color:#ffffff;
```

### The Pipeline

| Stage | Operation |
|:---|:---|
| `01 — Acquire` | Retrieve repository metadata, commit information, and relevant source files. |
| `02 — Interpret` | Construct meaningful context within defined token-budget constraints. |
| `03 — Analyze` | Generate architecture diagrams, technical assessments, and contribution opportunities. |
| `04 — Deliver` | Present structured results and persist analysis through SQLite caching. |

## The Experience

Designed around restraint, clarity, and purposeful interaction.

| Route | Description |
|:---|:---|
| `/` | Platform overview, interactive showcases, and quick-launch analysis. |
| `/analyze` | Dedicated repository analysis studio. |
| `/how-it-works` | Technical architecture, processing pipeline, and API documentation. |
| `/about` | Project philosophy, technology stack, and frequently asked questions. |
| `/privacy` | Transparent documentation of data handling and storage. |
| `/terms` | Platform usage and third-party service policies. |

## Technology

```text
GITROAST
│
├── Runtime          Python
├── Backend          FastAPI / Uvicorn
├── Intelligence     Groq API
├── Data Source      GitHub REST API
├── Persistence      SQLite
├── Visualization    Mermaid.js
└── Interface        HTML / CSS / JavaScript
```

A deliberately minimal stack. Every component serves a purpose.

---

## Installation

### 01. Environment

Create an isolated Python environment.

```bash
python -m venv .venv
```

Alternatively, using `uv`:

```bash
uv venv .venv
```

**Windows / PowerShell**

```powershell
.venv\Scripts\Activate.ps1
```

**macOS / Linux**

```bash
source .venv/bin/activate
```

### 02. Dependencies

```bash
pip install -r requirements.txt
```

### 03. Configuration

Create a local environment configuration.

**Windows**

```powershell
Copy-Item .env.example .env
```

**macOS / Linux**

```bash
cp .env.example .env
```

Configure the required credentials.

```env
GROQ_API_KEY=gsk_your_actual_key_here
GITHUB_TOKEN=
```

| Variable | Requirement | Purpose |
|:---|:---|:---|
| `GROQ_API_KEY` | Required | AI inference and repository analysis. |
| `GITHUB_TOKEN` | Optional | Increases standard API limits from 60 to 5,000 requests per hour. |

Obtain your API credentials from the [Groq Console](https://console.groq.com/keys).

### 04. Execution

```bash
uvicorn backend.main:app --reload
```

The application will be available at:

**http://127.0.0.1:8000**

---

## API Reference

| Method | Endpoint | Description |
|:---|:---|:---|
| `GET` | `/api/health` | Application health, model information, and cache statistics. |
| `POST` | `/api/analyze` | Execute repository analysis. |
| `GET` | `/api/recent` | Retrieve recently cached analyses. |

### Request Schema

```json
{
  "repo_url": "owner/repository",
  "mode": "roast",
  "force_refresh": false
}
```

### Example

```bash
curl -X POST http://127.0.0.1:8000/api/analyze \
  -H "Content-Type: application/json" \
  -d '{"repo_url":"owner/repository","mode":"roast","force_refresh":false}'
```

### Analysis Modes

| Mode | Behaviour |
|:---|:---|
| `roast` | Direct, uncompromising technical criticism. |
| `recruiter` | Structured, professional repository evaluation. |

## Cache Strategy

*Efficiency is a design decision, not an afterthought.*

GITROAST implements commit-SHA-based SQLite caching to eliminate redundant analysis of unchanged repositories.

```text
UNCHANGED COMMIT    ──────  Cached Analysis
UPDATED COMMIT      ──────  Fresh Analysis
FORCED REFRESH      ──────  Cache Bypass
```

Reduced API consumption. Less redundant computation. Consistent results.

## Privacy & Transparency

GITROAST operates with a clearly defined data-handling model.

- Analysis is limited to public GitHub repositories.
- Repository cloning is not required.
- Analysis results are persisted locally through SQLite.
- Relevant repository context is processed through configured third-party APIs.
- API credentials are managed through environment variables.

## Contributions

Thoughtful contributions are always welcome.

```bash
git checkout -b feature/your-improvement
git add .
git commit -m "Describe your improvement"
git push origin feature/your-improvement
```

Open a pull request with a clear explanation of the proposed changes.

Quality over quantity. Intent over noise.

## Philosophy

Software deserves scrutiny.

Architecture should be intentional. Code should be comprehensible. Feedback should be constructive, even when uncomfortable.

GITROAST exists not to ridicule developers, but to challenge the decisions behind their software.

**Critique the code. Respect the engineer.**

---

<div align="center">

### G I T R O A S T

*Built with intent. Engineered with restraint.*

**Less noise. Better software.**

<br>

<sub>DESIGNED FOR DEVELOPERS WHO REFUSE TO SETTLE FOR MEDIOCRITY.</sub>

</div>
