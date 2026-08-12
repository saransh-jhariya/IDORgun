"""Response comparison engine for differential authorization testing.

Compares two :class:`~authbypass.models.CapturedResponse` objects and
produces a :class:`~authbypass.models.ComparisonResult` that quantifies
how similar they are across multiple dimensions (status, body text,
headers, length, timing, and JSON structure).  The companion
:func:`is_likely_idor` heuristic interprets those signals into a
human-readable verdict.
"""

from __future__ import annotations

import json
from typing import Any

import textdistance

from authbypass.models import CapturedResponse, ComparisonResult, TestingConfig

# Headers that change between requests and should be ignored during diff.
_VOLATILE_HEADERS: frozenset[str] = frozenset(
    {
        "date",
        "x-request-id",
        "x-trace-id",
        "set-cookie",
        "age",
        "cf-ray",
        "server-timing",
        "x-amzn-requestid",
        "x-amzn-trace-id",
    }
)


# ---------------------------------------------------------------------------
# JSON key extraction
# ---------------------------------------------------------------------------


def _extract_json_keys(data: Any, prefix: str = "") -> set[str]:
    """Recursively extract all key paths from a JSON-like structure.

    >>> sorted(_extract_json_keys({"a": 1, "b": {"c": 2}}))
    ['a', 'b', 'b.c']
    """
    keys: set[str] = set()
    if isinstance(data, dict):
        for k, v in data.items():
            full = f"{prefix}.{k}" if prefix else k
            keys.add(full)
            keys |= _extract_json_keys(v, full)
    elif isinstance(data, list):
        for item in data:
            keys |= _extract_json_keys(item, prefix)
    return keys


# ---------------------------------------------------------------------------
# Main comparison
# ---------------------------------------------------------------------------


def compare_responses(
    a: CapturedResponse,
    b: CapturedResponse,
    config: TestingConfig | None = None,
) -> ComparisonResult:
    """Compare two HTTP responses across every configured dimension.

    Parameters
    ----------
    a, b:
        The two responses to compare.
    config:
        Optional testing config that toggles which dimensions to evaluate.
        When ``None``, all dimensions are compared.

    Returns
    -------
    ComparisonResult
        A structured diff summary.
    """
    status_match = a.status_code == b.status_code

    # -- body similarity ---------------------------------------------------
    body_sim = 0.0
    if a.body and b.body:
        tokens_a = a.body.split()
        tokens_b = b.body.split()
        body_sim = textdistance.jaccard.normalized_similarity(tokens_a, tokens_b)
    elif not a.body and not b.body:
        body_sim = 1.0

    # -- length delta ------------------------------------------------------
    len_a = a.content_length
    len_b = b.content_length
    length_delta = abs(len_a - len_b)
    max_len = max(len_a, len_b, 1)
    length_delta_pct = round((length_delta / max_len) * 100, 2)

    # -- timing delta ------------------------------------------------------
    timing_delta_ms = round(abs(a.elapsed_ms - b.elapsed_ms), 2)

    # -- header diff -------------------------------------------------------
    header_diffs: dict[str, tuple[str | None, str | None]] = {}
    all_keys = set(a.headers) | set(b.headers)
    for key in all_keys:
        if key.lower() in _VOLATILE_HEADERS:
            continue
        va = a.headers.get(key)
        vb = b.headers.get(key)
        if va != vb:
            header_diffs[key] = (va, vb)

    # -- JSON structural match ---------------------------------------------
    json_match: bool | None = None
    try:
        ja = json.loads(a.body) if a.body else None
        jb = json.loads(b.body) if b.body else None
        if ja is not None and jb is not None:
            keys_a = _extract_json_keys(ja)
            keys_b = _extract_json_keys(jb)
            json_match = keys_a == keys_b
    except (json.JSONDecodeError, TypeError):
        json_match = None

    return ComparisonResult(
        status_match=status_match,
        status_a=a.status_code,
        status_b=b.status_code,
        body_similarity=round(body_sim, 4),
        length_delta=length_delta,
        length_delta_pct=length_delta_pct,
        timing_delta_ms=timing_delta_ms,
        header_diffs=header_diffs,
        json_structural_match=json_match,
    )


# ---------------------------------------------------------------------------
# IDOR heuristic
# ---------------------------------------------------------------------------


def is_likely_idor(result: ComparisonResult) -> tuple[bool, str]:
    """Heuristic to flag a comparison result as a probable IDOR.

    Parameters
    ----------
    result:
        A :class:`ComparisonResult` produced by :func:`compare_responses`.

    Returns
    -------
    (is_idor, reason):
        A boolean flag and a human-readable explanation string.
    """
    # If one side is an auth error and the other is not, auth is working.
    auth_error_codes = {401, 403}
    if (result.status_a in auth_error_codes) != (result.status_b in auth_error_codes):
        return (
            False,
            f"Auth enforcement detected — status {result.status_a} vs "
            f"{result.status_b}.",
        )

    # Both 200 with very similar bodies → HIGH confidence IDOR.
    if (
        result.status_a == 200
        and result.status_b == 200
        and result.body_similarity > 0.85
    ):
        return (
            True,
            f"HIGH confidence — both 200 OK with {result.body_similarity:.0%} "
            f"body similarity.",
        )

    # Both 200, same JSON structure, moderate body overlap → MEDIUM.
    if (
        result.status_a == 200
        and result.status_b == 200
        and result.json_structural_match is True
        and result.body_similarity > 0.5
    ):
        return (
            True,
            f"MEDIUM confidence — both 200 OK, identical JSON key structure, "
            f"{result.body_similarity:.0%} body similarity.",
        )

    return (False, "No IDOR indicators detected.")
