# File Stack

Tech stack, key libraries, and directory layout for AuthBypass CLI.

---

## Core Technologies

| Layer | Technology |
|---|---|
| Language | Python 3.11+ |
| HTTP Engine | `httpx` — async HTTP client with HTTP/2 support |
| CLI Framework | `Typer` + `Rich` — command parsing and terminal UI |
| Data Analysis | `Pandas`, `NumPy` |
| Pattern Matching | Custom regex engine + AST parsing |
| Storage | SQLite (session data) + JSON (export/import) |

## Key Libraries

| Library | Role |
|---|---|
| `pyyaml` | Configuration and template management |
| `pydantic` | Data validation and settings management |
| `jinja2` | Request templating |
| `cryptography` | Secure token/credential storage |
| `beautifulsoup4` | HTML parsing for web apps |
| `graphql-core` | GraphQL query analysis |
| `jwt` | JWT token decoding and analysis |
| `textdistance` | Response similarity comparison |
| `matplotlib` / `seaborn` | Differential analysis visualization |
| `click` | Command completion |

## Development Tools

| Tool | Purpose |
|---|---|
| `pytest` | Testing framework |
| `black` / `isort` / `ruff` | Code formatting and linting |
| `mypy` | Static type checking |
| `pre-commit` | Git hooks |
| `poetry` | Dependency management |
| `docker` | Containerization |
| `github-actions` | CI/CD |

---

## Project Structure

```
authbypass-cli/
├── authbypass/
│   ├── __init__.py
│   ├── cli.py                 # Main CLI entry point
│   ├── config.py              # Configuration management
│   ├── core/
│   │   ├── engine.py          # Testing engine
│   │   ├── session.py         # Session management
│   │   └── discovery.py       # Object/workflow discovery
│   ├── analyzers/
│   │   ├── authorization.py   # Auth model analysis
│   │   ├── differential.py    # Differential testing
│   │   └── workflow.py        # Workflow analysis
│   ├── detectors/
│   │   ├── sensitive_data.py  # PII/sensitive data detection
│   │   └── patterns.py        # Vulnerability patterns
│   ├── reporters/
│   │   ├── json_reporter.py
│   │   ├── markdown_reporter.py
│   │   └── html_reporter.py
│   ├── importers/
│   │   ├── burp.py
│   │   ├── har.py
│   │   └── postman.py
│   └── utils/
│       ├── http.py            # HTTP utilities
│       ├── compare.py         # Response comparison
│       └── storage.py         # Data persistence
├── templates/
│   ├── workflows/             # Workflow templates
│   ├── reports/               # Report templates
│   └── configs/                # Configuration templates
├── plugins/                   # Plugin directory
├── tests/                     # Test suite
├── docs/                      # Documentation
├── pyproject.toml
├── Dockerfile
└── README.md
```

### Module Notes

- **`core/`** — the runtime engine: manages sessions across auth contexts, drives object/workflow discovery, and orchestrates test execution.
- **`analyzers/`** — the "intelligence" layer: infers authorization models, runs differential comparisons across roles, and traces workflow-level auth boundaries.
- **`detectors/`** — pattern-based detection of sensitive data (PII, credentials, financial data) in responses, plus known vulnerability signatures.
- **`reporters/`** — output formatting for JSON, Markdown, and HTML reports (PDF export layers on top of HTML).
- **`importers/`** — traffic ingestion from Burp Suite, HAR files, and Postman collections.
- **`utils/`** — shared HTTP helpers, response diffing/comparison logic, and local storage (SQLite/JSON) access.
- **`plugins/`** — drop-in custom checks and detectors (see `plugins.custom` in config).
- **`templates/`** — reusable workflow definitions and report templates referenced by `authbypass workflow` and `authbypass report`.
