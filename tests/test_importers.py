"""Test traffic importers."""

from __future__ import annotations

from pathlib import Path

from authbypass.importers.burp import parse_burp_xml
from authbypass.importers.har import parse_har
from authbypass.importers.postman import parse_postman_collection

FIXTURES_DIR = Path(__file__).parent / "fixtures"


def test_parse_burp_xml() -> None:
    pairs = parse_burp_xml(FIXTURES_DIR / "sample_burp.xml")
    assert len(pairs) == 2
    assert pairs[0].request.method == "GET"
    assert "api.example.com" in pairs[0].request.url


def test_parse_har() -> None:
    pairs = parse_har(FIXTURES_DIR / "sample.har")
    assert len(pairs) == 2
    assert pairs[0].request.method == "GET"
    assert pairs[1].request.method == "POST"


def test_parse_postman_collection() -> None:
    endpoints = parse_postman_collection(FIXTURES_DIR / "sample_postman.json")
    assert len(endpoints) == 2
    assert endpoints[0].method == "GET"
    assert endpoints[1].method == "POST"


def test_parse_non_existent_files() -> None:
    p = Path("non_existent_file.xyz")
    assert parse_burp_xml(p) == []
    assert parse_har(p) == []
    assert parse_postman_collection(p) == []
