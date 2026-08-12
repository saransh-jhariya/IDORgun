"""Test SQLite + JSON hybrid persistence."""

from __future__ import annotations

import json
from datetime import datetime

from authbypass.models import (
    CapturedRequest,
    CapturedResponse,
    Confidence,
    Finding,
    RequestResponsePair,
    Severity,
)
from authbypass.utils.storage import ProjectStore


def test_project_store_init(tmp_path):
    store = ProjectStore("test_proj", base_dir=tmp_path)
    assert store.project_dir == tmp_path / "test_proj"
    assert store.db_path.exists()
    store.close()


def test_save_get_request_pair(tmp_path):
    store = ProjectStore("test_proj", base_dir=tmp_path)
    
    req = CapturedRequest(method="GET", url="http://test")
    resp = CapturedResponse(status_code=200, body="ok")
    pair = RequestResponsePair(request=req, response=resp)
    
    req_id = store.save_request_pair(pair)
    
    fetched = store.get_request_pair(req_id)
    assert fetched is not None
    assert fetched.request.id == req_id
    assert fetched.request.url == "http://test"
    assert fetched.response.status_code == 200
    
    store.close()


def test_list_requests(tmp_path):
    store = ProjectStore("test_proj", base_dir=tmp_path)
    
    req = CapturedRequest(method="POST", url="http://test2")
    resp = CapturedResponse(status_code=201)
    pair = RequestResponsePair(request=req, response=resp)
    
    store.save_request_pair(pair)
    
    reqs = store.list_requests()
    assert len(reqs) == 1
    assert reqs[0].method == "POST"
    
    store.close()


def test_save_list_findings(tmp_path):
    store = ProjectStore("test_proj", base_dir=tmp_path)
    
    finding = Finding(
        finding_type="IDOR",
        confidence=Confidence.HIGH,
        severity=Severity.HIGH,
        endpoint="/test",
        summary="Test finding"
    )
    
    f_id = store.save_finding(finding)
    
    findings = store.list_findings()
    assert len(findings) == 1
    assert findings[0].id == f_id
    
    store.close()


def test_log_action(tmp_path):
    store = ProjectStore("test_proj", base_dir=tmp_path)
    
    store.log_action("test_action", "details")
    
    cursor = store.conn.cursor()
    cursor.execute("SELECT * FROM audit_log")
    logs = cursor.fetchall()
    assert len(logs) == 1
    assert logs[0]["action"] == "test_action"
    
    store.close()


def test_export_json(tmp_path):
    store = ProjectStore("test_proj", base_dir=tmp_path)
    store.log_action("test_action", "details")
    
    export_path = tmp_path / "export.json"
    store.export_json(export_path)
    
    assert export_path.exists()
    
    with open(export_path, "r", encoding="utf-8") as f:
        data = json.load(f)
        
    assert "audit_log" in data
    assert len(data["audit_log"]) == 1
    
    store.close()
