"""Test Pydantic models for AuthBypass."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from authbypass.models import (
    AuthContext,
    AuthType,
    CapturedRequest,
    CapturedResponse,
    ComparisonResult,
    Confidence,
    DetectionRule,
    Finding,
    ProjectConfig,
    ProjectMeta,
    Severity,
    WorkflowDefinition,
    WorkflowStep,
)


def test_auth_context_valid():
    ctx = AuthContext(name="test", type=AuthType.BEARER, role="admin", token="abc")
    assert ctx.name == "test"
    assert ctx.auth_type == AuthType.BEARER
    assert ctx.token == "abc"


def test_auth_context_fails_without_credential():
    with pytest.raises(ValidationError):
        AuthContext(name="test", type=AuthType.BEARER, role="admin")


def test_auth_context_header_pair():
    # Bearer
    ctx = AuthContext(name="test1", type=AuthType.BEARER, role="admin", token="abc")
    assert ctx.header_pair() == ("Authorization", "Bearer abc")
    
    # Cookie
    ctx = AuthContext(name="test2", type=AuthType.COOKIE, role="user", value="session=123")
    assert ctx.header_pair() == ("Cookie", "session=123")
    
    # Header
    ctx = AuthContext(name="test3", type=AuthType.HEADER, role="user", value="Custom123")
    assert ctx.header_pair() == ("Authorization", "Custom123")
    
    # Basic
    ctx = AuthContext(name="test4", type=AuthType.BASIC, role="user", token="YWJj")
    assert ctx.header_pair() == ("Authorization", "Basic YWJj")


def test_captured_request_method_uppercased():
    req = CapturedRequest(method="get", url="http://test")
    assert req.method == "GET"


def test_captured_response_content_length():
    resp = CapturedResponse(status_code=200, body="hello")
    assert resp.content_length == 5


def test_project_config_valid():
    cfg = ProjectConfig(project=ProjectMeta(name="test", scope=["*"]))
    assert cfg.project.name == "test"
    assert cfg.project.scope == ["*"]


def test_project_config_rejects_extra():
    with pytest.raises(ValidationError):
        ProjectConfig(project=ProjectMeta(name="test", scope=["*"]), extra_field=1)


def test_detection_rule_validates_regex():
    rule = DetectionRule(pattern="^[0-9]+$", type="number")
    assert rule.pattern == "^[0-9]+$"
    
    with pytest.raises(ValidationError):
        DetectionRule(pattern="[unclosed", type="invalid")


def test_workflow_definition_requires_steps():
    with pytest.raises(ValidationError):
        WorkflowDefinition(name="test", steps=[])
    
    WorkflowDefinition(name="test", steps=[WorkflowStep(name="s1", method="GET", url="a")])


def test_comparison_result_valid():
    res = ComparisonResult(
        status_match=True,
        status_a=200,
        status_b=200,
        body_similarity=1.0,
        length_delta=0,
        length_delta_pct=0.0,
        timing_delta_ms=5.0
    )
    assert res.status_match is True


def test_finding_valid():
    f = Finding(
        finding_type="IDOR",
        confidence=Confidence.HIGH,
        severity=Severity.HIGH,
        endpoint="/api",
        summary="Found IDOR",
        method="post"
    )
    assert f.method == "POST"
    assert f.confidence == Confidence.HIGH
    assert f.severity == Severity.HIGH
