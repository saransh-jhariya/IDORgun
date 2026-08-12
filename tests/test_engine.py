"""Test testing engine and differential analyzer."""

from __future__ import annotations

import asyncio

import pytest
from authbypass.analyzers.differential import DifferentialAnalyzer
from authbypass.config import create_default_config
from authbypass.core.engine import TestingEngine
from authbypass.models import AuthContext, AuthType, Endpoint
from authbypass.utils.storage import ProjectStore


@pytest.mark.asyncio
async def test_engine_and_analyzer(tmp_path, monkeypatch):
    """Test engine and analyzer with mocked httpx.AsyncClient."""
    
    # Mock httpx.AsyncClient to avoid real network requests
    class MockResponse:
        def __init__(self, status_code, text, headers):
            self.status_code = status_code
            self.text = text
            self.headers = headers

    class MockAsyncClient:
        def __init__(self, *args, **kwargs):
            pass
        async def request(self, method, url, headers, content):
            # Simulate IDOR: both Alice and Bob get a 200 with the exact same data
            # when accessing Alice's resource.
            return MockResponse(
                status_code=200, 
                text='{"data": "secret"}',
                headers={"Content-Type": "application/json"}
            )
        async def aclose(self):
            pass

    import httpx
    monkeypatch.setattr(httpx, "AsyncClient", MockAsyncClient)

    # Setup
    store = ProjectStore("test_proj", base_dir=tmp_path)
    cfg = create_default_config("test_proj", ["http://test.com/*"])
    
    ctx1 = AuthContext(name="alice", type=AuthType.BEARER, role="user", token="a")
    ctx2 = AuthContext(name="bob", type=AuthType.BEARER, role="user", token="b")
    
    engine = TestingEngine(cfg, store)
    
    # Test single endpoint
    findings = await engine.test_endpoint("GET", "http://test.com/api/1", [ctx1, ctx2])
    
    # Both contexts got 200 OK + identical body -> should flag IDOR
    assert len(findings) == 1
    assert findings[0].finding_type == "IDOR/BOLA"
    assert "Alice" in findings[0].summary or "alice" in findings[0].summary

    # Test differential analyzer
    analyzer = DifferentialAnalyzer(engine)
    ep = Endpoint(
        method="GET",
        url_template="http://test.com/api/{id}",
        params={"id": ["1", "2"]}
    )
    
    # Analyzer should test the first param value ("1")
    analyzer_findings = await analyzer.analyze_matrix([ep], [ctx1, ctx2])
    assert len(analyzer_findings) == 1
    assert analyzer_findings[0].endpoint == "http://test.com/api/1"
    
    store.close()
