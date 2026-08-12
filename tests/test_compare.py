"""Test response comparison engine."""

from __future__ import annotations

import json

from authbypass.models import CapturedResponse
from authbypass.utils.compare import compare_responses, is_likely_idor


def test_identical_responses():
    a = CapturedResponse(status_code=200, body="hello", elapsed_ms=10)
    b = CapturedResponse(status_code=200, body="hello", elapsed_ms=12)
    
    res = compare_responses(a, b)
    assert res.status_match is True
    assert res.body_similarity == 1.0
    assert res.length_delta == 0


def test_different_status():
    a = CapturedResponse(status_code=200, body="hello")
    b = CapturedResponse(status_code=403, body="error")
    
    res = compare_responses(a, b)
    assert res.status_match is False


def test_similar_json_bodies():
    body_a = json.dumps({"name": "alice", "id": 1})
    body_b = json.dumps({"name": "bob", "id": 2})
    a = CapturedResponse(status_code=200, body=body_a)
    b = CapturedResponse(status_code=200, body=body_b)
    
    res = compare_responses(a, b)
    assert res.json_structural_match is True
    assert res.body_similarity > 0.1


def test_different_bodies():
    a = CapturedResponse(status_code=200, body="hello world")
    b = CapturedResponse(status_code=200, body="goodbye everyone")
    
    res = compare_responses(a, b)
    assert res.body_similarity == 0.0


def test_json_structural_match_none_for_non_json():
    a = CapturedResponse(status_code=200, body="hello")
    b = CapturedResponse(status_code=200, body="world")
    
    res = compare_responses(a, b)
    assert res.json_structural_match is None


def test_volatile_headers_excluded():
    a = CapturedResponse(status_code=200, headers={"Date": "Mon", "X-Custom": "1"})
    b = CapturedResponse(status_code=200, headers={"Date": "Tue", "X-Custom": "1"})
    
    res = compare_responses(a, b)
    assert "date" not in res.header_diffs
    assert res.header_diffs == {}


def test_is_likely_idor_true_high_sim():
    a = CapturedResponse(status_code=200, body="hello world this is a test response")
    b = CapturedResponse(status_code=200, body="hello world this is a test response")
    
    res = compare_responses(a, b)
    is_idor, reason = is_likely_idor(res)
    assert is_idor is True


def test_is_likely_idor_false_auth_err():
    a = CapturedResponse(status_code=200, body="ok")
    b = CapturedResponse(status_code=401, body="err")
    
    res = compare_responses(a, b)
    is_idor, reason = is_likely_idor(res)
    assert is_idor is False
