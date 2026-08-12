"""Pydantic v2 data models for AuthBypass CLI.

Every domain concept — projects, auth contexts, captured traffic, findings,
comparison results, workflows, and configuration sections — is defined here
so the rest of the codebase shares a single source of truth for validation
and serialization.
"""

from __future__ import annotations

import re
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Any
from uuid import uuid4

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    field_validator,
    model_validator,
)


# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------


class AuthType(str, Enum):
    """Supported authentication mechanism types."""

    BEARER = "bearer"
    COOKIE = "cookie"
    HEADER = "header"
    BASIC = "basic"


class Confidence(str, Enum):
    """Finding confidence levels."""

    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class Severity(str, Enum):
    """Finding severity levels."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Sensitivity(str, Enum):
    """Testing sensitivity levels."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class ReportFormat(str, Enum):
    """Supported report output formats."""

    JSON = "json"
    MARKDOWN = "markdown"
    HTML = "html"
    PDF = "pdf"


class FindingTemplate(str, Enum):
    """Bug-bounty platform report templates."""

    HACKERONE = "hackerone"
    BUGCROWD = "bugcrowd"
    CUSTOM = "custom"


# ---------------------------------------------------------------------------
# Scope
# ---------------------------------------------------------------------------

_ENV_VAR_RE = re.compile(r"\$\{([^}]+)\}")


class ScopeRule(BaseModel):
    """A URL glob pattern defining in-scope or excluded targets."""

    model_config = ConfigDict(frozen=True)

    pattern: str = Field(
        ...,
        description="URL glob pattern, e.g. 'https://api.example.com/*'.",
    )


# ---------------------------------------------------------------------------
# Authentication
# ---------------------------------------------------------------------------


class AuthContext(BaseModel):
    """A single authentication identity used during testing."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(..., min_length=1, description="Unique context name.")
    auth_type: AuthType = Field(
        ...,
        alias="type",
        description="Authentication mechanism type.",
    )
    role: str = Field(..., min_length=1, description="Role label (e.g. user, admin).")
    token: str | None = Field(
        default=None,
        description="Bearer token or Authorization header value.",
    )
    value: str | None = Field(
        default=None,
        description="Cookie or raw header value.",
    )
    verified: bool = Field(
        default=False,
        description="Whether this context has been verified by auth test.",
    )

    @model_validator(mode="after")
    def _require_credential(self) -> "AuthContext":
        """Ensure at least one credential field is provided."""
        if self.token is None and self.value is None:
            msg = "AuthContext must supply either 'token' or 'value'."
            raise ValueError(msg)
        return self

    @property
    def credential(self) -> str:
        """Return the resolved credential value."""
        raw = self.token or self.value or ""
        return _ENV_VAR_RE.sub(lambda m: f"${{{m.group(1)}}}", raw)

    def header_pair(self) -> tuple[str, str]:
        """Return the (header-name, header-value) pair for this context."""
        cred = self.credential
        if self.auth_type == AuthType.BEARER:
            value = cred if cred.lower().startswith("bearer ") else f"Bearer {cred}"
            return ("Authorization", value)
        if self.auth_type == AuthType.COOKIE:
            return ("Cookie", cred)
        if self.auth_type == AuthType.HEADER:
            return ("Authorization", cred)
        if self.auth_type == AuthType.BASIC:
            return ("Authorization", f"Basic {cred}")
        return ("Authorization", cred)  # pragma: no cover


# ---------------------------------------------------------------------------
# Captured Traffic
# ---------------------------------------------------------------------------


class CapturedRequest(BaseModel):
    """A captured HTTP request."""

    model_config = ConfigDict(extra="forbid")

    id: str = Field(default_factory=lambda: uuid4().hex[:12])
    method: str = Field(..., description="HTTP method (GET, POST, …).")
    url: str = Field(..., description="Full request URL.")
    headers: dict[str, str] = Field(default_factory=dict)
    body: str | None = Field(default=None, description="Request body.")
    timestamp: datetime = Field(default_factory=datetime.utcnow)
    auth_context_name: str | None = Field(
        default=None,
        description="Name of the AuthContext used.",
    )

    @field_validator("method")
    @classmethod
    def _upper_method(cls, v: str) -> str:
        return v.upper()


class CapturedResponse(BaseModel):
    """A captured HTTP response."""

    model_config = ConfigDict(extra="forbid")

    status_code: int = Field(..., ge=100, le=599)
    headers: dict[str, str] = Field(default_factory=dict)
    body: str = Field(default="", description="Response body text.")
    elapsed_ms: float = Field(
        default=0.0,
        ge=0,
        description="Round-trip time in milliseconds.",
    )

    @property
    def content_length(self) -> int:
        """Return the byte-length of the response body."""
        return len(self.body.encode())


class RequestResponsePair(BaseModel):
    """Links a captured request to its response."""

    model_config = ConfigDict(extra="forbid")

    request: CapturedRequest
    response: CapturedResponse


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------


class Endpoint(BaseModel):
    """A discovered or imported API endpoint."""

    model_config = ConfigDict(extra="forbid")

    method: str
    url_template: str = Field(
        ...,
        description="URL with path parameter placeholders, e.g. /api/users/{id}.",
    )
    params: dict[str, list[str]] = Field(
        default_factory=dict,
        description="Known parameter values keyed by name.",
    )
    headers: dict[str, str] = Field(default_factory=dict)

    @field_validator("method")
    @classmethod
    def _upper_method(cls, v: str) -> str:
        return v.upper()


# ---------------------------------------------------------------------------
# Response Comparison
# ---------------------------------------------------------------------------


class ComparisonResult(BaseModel):
    """Result of comparing two HTTP responses."""

    model_config = ConfigDict(extra="forbid")

    status_match: bool = Field(
        ...,
        description="Whether status codes are identical.",
    )
    status_a: int
    status_b: int
    body_similarity: float = Field(
        ...,
        ge=0.0,
        le=1.0,
        description="0–1 similarity ratio of response bodies.",
    )
    length_delta: int = Field(
        description="Absolute byte-length difference.",
    )
    length_delta_pct: float = Field(
        description="Length difference as a percentage of the larger response.",
    )
    timing_delta_ms: float = Field(
        description="Absolute timing difference in ms.",
    )
    header_diffs: dict[str, tuple[str | None, str | None]] = Field(
        default_factory=dict,
        description="Headers that differ: key → (value_a, value_b).",
    )
    json_structural_match: bool | None = Field(
        default=None,
        description="Whether JSON key structures are identical (None if not JSON).",
    )


# ---------------------------------------------------------------------------
# Findings
# ---------------------------------------------------------------------------


class Finding(BaseModel):
    """A single vulnerability finding."""

    model_config = ConfigDict(extra="forbid")

    id: str = Field(default_factory=lambda: uuid4().hex[:12])
    finding_type: str = Field(
        ...,
        description="Category, e.g. 'IDOR', 'BOLA', 'Privilege Escalation'.",
    )
    confidence: Confidence
    severity: Severity
    endpoint: str = Field(description="Affected endpoint URL / template.")
    method: str = Field(default="GET")
    summary: str = Field(description="Human-readable summary.")
    evidence: list[RequestResponsePair] = Field(default_factory=list)
    comparison: ComparisonResult | None = None
    false_positive_analysis: str = Field(
        default="",
        description="Explanation of why this is not a false positive.",
    )
    created_at: datetime = Field(default_factory=datetime.utcnow)

    @field_validator("method")
    @classmethod
    def _upper_method(cls, v: str) -> str:
        return v.upper()


# ---------------------------------------------------------------------------
# Detection Rules
# ---------------------------------------------------------------------------


class DetectionRule(BaseModel):
    """A regex pattern for sensitive-data detection."""

    model_config = ConfigDict(extra="forbid")

    pattern: str = Field(description="Regex pattern string.")
    detection_type: str = Field(
        ...,
        alias="type",
        description="Category: 'financial', 'pii', 'credentials', …",
    )
    case_sensitive: bool = Field(default=True)

    @field_validator("pattern")
    @classmethod
    def _compile_check(cls, v: str) -> str:
        """Ensure the pattern is a valid regex."""
        try:
            re.compile(v)
        except re.error as e:
            raise ValueError(f"Invalid regex pattern: {e}")
        return v


# ---------------------------------------------------------------------------
# Workflows
# ---------------------------------------------------------------------------


class WorkflowStep(BaseModel):
    """One step in a multi-step workflow definition."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(..., min_length=1)
    method: str
    url: str = Field(description="URL or URL template.")
    body: dict[str, Any] | None = None

    @field_validator("method")
    @classmethod
    def _upper_method(cls, v: str) -> str:
        return v.upper()


class WorkflowDefinition(BaseModel):
    """A named multi-step workflow with tracked objects."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(..., min_length=1)
    steps: list[WorkflowStep] = Field(..., min_length=1)
    tracked_objects: list[str] = Field(default_factory=list)
    auth_boundaries: list[dict[str, str]] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Configuration sub-sections
# ---------------------------------------------------------------------------


class CompareConfig(BaseModel):
    """Toggles for which response attributes to compare."""

    model_config = ConfigDict(extra="forbid")

    status_codes: bool = True
    response_body: bool = True
    response_length: bool = True
    response_headers: bool = True
    timing: bool = True


class TestingConfig(BaseModel):
    """Testing behaviour settings from authbypass.yaml."""

    model_config = ConfigDict(extra="forbid")

    sensitivity: Sensitivity = Sensitivity.HIGH
    max_concurrent: int = Field(default=10, ge=1, le=50)
    rate_limit: int = Field(
        default=60,
        ge=1,
        description="Max requests per minute.",
    )
    destructive: bool = Field(
        default=False,
        description="Allow DELETE / PUT requests.",
    )
    compare: CompareConfig = Field(default_factory=CompareConfig)


class ReportingConfig(BaseModel):
    """Reporting settings from authbypass.yaml."""

    model_config = ConfigDict(extra="forbid")

    formats: list[ReportFormat] = Field(
        default_factory=lambda: [ReportFormat.JSON, ReportFormat.MARKDOWN],
    )
    templates: dict[str, str] = Field(default_factory=dict)
    output_dir: str = Field(default="./reports")
    mask_sensitive: bool = True
    confidence_threshold: Confidence = Confidence.MEDIUM


class DetectionConfig(BaseModel):
    """Sensitive-data detection settings from authbypass.yaml."""

    model_config = ConfigDict(extra="forbid")

    sensitive_data: list[DetectionRule] = Field(default_factory=list)


class PluginsConfig(BaseModel):
    """Plugin settings from authbypass.yaml."""

    model_config = ConfigDict(extra="forbid")

    enabled: list[str] = Field(default_factory=list)
    custom: list[dict[str, str]] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Top-level project configuration
# ---------------------------------------------------------------------------


class ProjectMeta(BaseModel):
    """The 'project' section of authbypass.yaml."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(..., min_length=1)
    scope: list[str] = Field(..., min_length=1)
    exclude: list[str] = Field(default_factory=list)


class AuthenticationSection(BaseModel):
    """The 'authentication' section of authbypass.yaml."""

    model_config = ConfigDict(extra="forbid")

    contexts: list[AuthContext] = Field(default_factory=list)


class ProjectConfig(BaseModel):
    """Top-level schema for ``authbypass.yaml``."""

    model_config = ConfigDict(extra="forbid")

    project: ProjectMeta
    authentication: AuthenticationSection = Field(
        default_factory=AuthenticationSection,
    )
    testing: TestingConfig = Field(default_factory=TestingConfig)
    detection: DetectionConfig = Field(default_factory=DetectionConfig)
    reporting: ReportingConfig = Field(default_factory=ReportingConfig)
    plugins: PluginsConfig = Field(default_factory=PluginsConfig)


# ---------------------------------------------------------------------------
# Audit log entry
# ---------------------------------------------------------------------------


class AuditEntry(BaseModel):
    """An immutable record of a CLI action for the audit trail."""

    model_config = ConfigDict(frozen=True)

    timestamp: datetime = Field(default_factory=datetime.utcnow)
    action: str = Field(..., description="CLI command or internal action name.")
    detail: str = Field(default="", description="Human-readable detail string.")
    project: str | None = None
