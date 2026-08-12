"""Configuration management for AuthBypass CLI."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError

from authbypass.models import (
    AuthenticationSection,
    ProjectConfig,
    ProjectMeta,
)


def resolve_env_vars(text: str) -> str:
    """Replace ${VAR_NAME} with os.environ.get(VAR_NAME, '')."""
    return re.sub(r"\$\{([^}]+)\}", lambda m: os.environ.get(m.group(1), ""), text)


def load_config(project_dir: Path) -> ProjectConfig:
    """Find and parse authbypass.yaml, resolve env vars in auth contexts."""
    config_path = project_dir / "authbypass.yaml"
    with open(config_path, "r", encoding="utf-8") as f:
        data = yaml.safe_load(f)

    # Resolve env vars in token/value fields before Pydantic validation
    if data and "authentication" in data and "contexts" in data["authentication"]:
        for ctx in data["authentication"]["contexts"]:
            if "token" in ctx and isinstance(ctx["token"], str):
                ctx["token"] = resolve_env_vars(ctx["token"])
            if "value" in ctx and isinstance(ctx["value"], str):
                ctx["value"] = resolve_env_vars(ctx["value"])

    return ProjectConfig.model_validate(data)


def save_config(project_dir: Path, config: ProjectConfig) -> None:
    """Serialize ProjectConfig to YAML and write to authbypass.yaml."""
    config_path = project_dir / "authbypass.yaml"
    data = config.model_dump(mode="json", by_alias=True, exclude_none=True)
    with open(config_path, "w", encoding="utf-8") as f:
        yaml.dump(data, f, sort_keys=False)


def validate_config(project_dir: Path) -> list[str]:
    """Validate authbypass.yaml and return a list of human-readable errors."""
    config_path = project_dir / "authbypass.yaml"
    if not config_path.exists():
        return [f"Configuration file not found: {config_path}"]

    try:
        with open(config_path, "r", encoding="utf-8") as f:
            data = yaml.safe_load(f)
    except yaml.YAMLError as e:
        return [f"YAML parsing error: {e}"]

    if data is None:
        return ["Configuration file is empty."]

    try:
        ProjectConfig.model_validate(data)
    except ValidationError as e:
        errors = []
        for err in e.errors():
            loc = ".".join(str(x) for x in err["loc"])
            msg = err["msg"]
            errors.append(f"{loc}: {msg}")
        return errors

    return []


def create_default_config(project_name: str, scopes: list[str]) -> ProjectConfig:
    """Generate a starter ProjectConfig with sensible defaults."""
    return ProjectConfig(
        project=ProjectMeta(
            name=project_name,
            scope=scopes,
            exclude=[],
        ),
        authentication=AuthenticationSection(
            contexts=[]
        )
    )
