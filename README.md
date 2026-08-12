# AuthBypass CLI

AuthBypass CLI is a Python command-line tool for authorized IDOR and BOLA
testing workflows. This repository is being built from the source-of-truth
specification documents currently stored in [`Tool/`](./Tool/).

Phase 0 provides the Poetry project skeleton and discoverable CLI command
surface. Functional behavior is implemented phase by phase according to the
project prompt and specification documents.

## Development

```bash
poetry install
poetry run authbypass --help
poetry run pytest
poetry run ruff check .
poetry run black --check .
poetry run isort --check-only .
poetry run mypy
```

## Safety

This tool is intended only for systems where the operator has explicit
authorization to test. Scope enforcement, destructive request gates, local-only
storage, credential protection, sensitive-data masking, and audit logging are
part of the required design.
