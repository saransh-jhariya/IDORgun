"""Shared utility modules for AuthBypass CLI.

This package contains reusable components:

- **crypto** — Encrypted credential storage using Fernet.
- **compare** — Response comparison and IDOR heuristic engine.
- **http** — Async HTTP client with scope enforcement and rate limiting.
- **storage** — SQLite + JSON hybrid persistence for project data.
"""

from __future__ import annotations
