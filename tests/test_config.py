"""Test configuration management."""

from __future__ import annotations

import os

from authbypass.config import (
    create_default_config,
    load_config,
    resolve_env_vars,
    save_config,
    validate_config,
)
from authbypass.models import ProjectConfig


def test_create_default_config():
    cfg = create_default_config("myproj", ["http://test"])
    assert cfg.project.name == "myproj"
    assert cfg.project.scope == ["http://test"]


def test_save_load_config_roundtrip(tmp_path):
    cfg = create_default_config("roundtrip", ["*"])
    save_config(tmp_path, cfg)
    
    loaded = load_config(tmp_path)
    assert loaded.project.name == "roundtrip"
    assert loaded.project.scope == ["*"]


def test_validate_config_valid(tmp_path):
    cfg = create_default_config("valid", ["*"])
    save_config(tmp_path, cfg)
    
    errors = validate_config(tmp_path)
    assert errors == []


def test_validate_config_invalid_yaml(tmp_path):
    cfg_file = tmp_path / "authbypass.yaml"
    cfg_file.write_text("invalid: [yaml: -")
    
    errors = validate_config(tmp_path)
    assert len(errors) == 1
    assert "YAML parsing error" in errors[0]


def test_validate_config_missing_file(tmp_path):
    errors = validate_config(tmp_path)
    assert len(errors) == 1
    assert "Configuration file not found" in errors[0]


def test_resolve_env_vars(monkeypatch):
    monkeypatch.setenv("TEST_TOKEN", "secret123")
    res = resolve_env_vars("Bearer ${TEST_TOKEN}")
    assert res == "Bearer secret123"
