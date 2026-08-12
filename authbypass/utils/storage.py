"""SQLite + JSON hybrid persistence for AuthBypass CLI."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime
from pathlib import Path
from typing import Optional

from authbypass.models import (
    CapturedRequest,
    CapturedResponse,
    Finding,
    RequestResponsePair,
)


class ProjectStore:
    """Storage layer for project data."""

    def __init__(self, project_name: str, base_dir: Path | None = None):
        self.project_name = project_name
        self._base_dir = base_dir or (Path.home() / ".authbypass")
        
        self._project_dir = self._base_dir / project_name
        self._project_dir.mkdir(parents=True, exist_ok=True)
        (self._project_dir / "auth").mkdir(exist_ok=True)
        (self._project_dir / "reports").mkdir(exist_ok=True)
        
        self.db_path = self._project_dir / "data.db"
        self._init_db()

    def _init_db(self) -> None:
        self.conn = sqlite3.connect(self.db_path)
        self.conn.row_factory = sqlite3.Row
        cursor = self.conn.cursor()
        
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS requests (
                id TEXT PRIMARY KEY,
                method TEXT,
                url TEXT,
                headers_json TEXT,
                body TEXT,
                timestamp TEXT,
                auth_context TEXT
            )
            """
        )
        
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS responses (
                id TEXT PRIMARY KEY,
                request_id TEXT,
                status_code INTEGER,
                headers_json TEXT,
                body TEXT,
                elapsed_ms REAL,
                FOREIGN KEY(request_id) REFERENCES requests(id)
            )
            """
        )
        
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS findings (
                id TEXT PRIMARY KEY,
                finding_type TEXT,
                confidence TEXT,
                severity TEXT,
                endpoint TEXT,
                method TEXT,
                summary TEXT,
                false_positive_analysis TEXT,
                created_at TEXT,
                data_json TEXT
            )
            """
        )
        
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT,
                action TEXT,
                detail TEXT,
                project TEXT
            )
            """
        )
        
        self.conn.commit()

    @property
    def project_dir(self) -> Path:
        """Returns the project directory path."""
        return self._project_dir

    @property
    def config_path(self) -> Path:
        """Returns path to authbypass.yaml."""
        return self._project_dir / "authbypass.yaml"

    def save_request_pair(self, pair: RequestResponsePair) -> str:
        """Insert and return request id."""
        cursor = self.conn.cursor()
        req = pair.request
        resp = pair.response
        
        cursor.execute(
            """
            INSERT INTO requests (id, method, url, headers_json, body, timestamp, auth_context)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                req.id,
                req.method,
                req.url,
                json.dumps(req.headers),
                req.body,
                req.timestamp.isoformat(),
                req.auth_context_name,
            )
        )
        
        import uuid
        resp_id = uuid.uuid4().hex[:12]
        
        cursor.execute(
            """
            INSERT INTO responses (id, request_id, status_code, headers_json, body, elapsed_ms)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                resp_id,
                req.id,
                resp.status_code,
                json.dumps(resp.headers),
                resp.body,
                resp.elapsed_ms,
            )
        )
        
        self.conn.commit()
        return req.id

    def get_request_pair(self, request_id: str) -> RequestResponsePair | None:
        """Retrieve a request/response pair by request ID."""
        cursor = self.conn.cursor()
        
        cursor.execute("SELECT * FROM requests WHERE id = ?", (request_id,))
        req_row = cursor.fetchone()
        
        if not req_row:
            return None
            
        cursor.execute("SELECT * FROM responses WHERE request_id = ?", (request_id,))
        resp_row = cursor.fetchone()
        
        if not resp_row:
            return None
            
        req = CapturedRequest(
            id=req_row["id"],
            method=req_row["method"],
            url=req_row["url"],
            headers=json.loads(req_row["headers_json"]),
            body=req_row["body"],
            timestamp=datetime.fromisoformat(req_row["timestamp"]),
            auth_context_name=req_row["auth_context"],
        )
        
        resp = CapturedResponse(
            status_code=resp_row["status_code"],
            headers=json.loads(resp_row["headers_json"]),
            body=resp_row["body"],
            elapsed_ms=resp_row["elapsed_ms"],
        )
        
        return RequestResponsePair(request=req, response=resp)

    def list_requests(self, limit: int = 100) -> list[CapturedRequest]:
        """List captured requests."""
        cursor = self.conn.cursor()
        cursor.execute("SELECT * FROM requests ORDER BY timestamp DESC LIMIT ?", (limit,))
        
        requests = []
        for row in cursor.fetchall():
            requests.append(
                CapturedRequest(
                    id=row["id"],
                    method=row["method"],
                    url=row["url"],
                    headers=json.loads(row["headers_json"]),
                    body=row["body"],
                    timestamp=datetime.fromisoformat(row["timestamp"]),
                    auth_context_name=row["auth_context"],
                )
            )
        return requests

    def save_finding(self, finding: Finding) -> str:
        """Insert finding and return id."""
        cursor = self.conn.cursor()
        data_json = finding.model_dump_json(by_alias=True)
        
        cursor.execute(
            """
            INSERT INTO findings (id, finding_type, confidence, severity, endpoint, method, summary, false_positive_analysis, created_at, data_json)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                finding.id,
                finding.finding_type,
                finding.confidence,
                finding.severity,
                finding.endpoint,
                finding.method,
                finding.summary,
                finding.false_positive_analysis,
                finding.created_at.isoformat(),
                data_json,
            )
        )
        self.conn.commit()
        return finding.id

    def list_findings(self) -> list[Finding]:
        """List all findings."""
        cursor = self.conn.cursor()
        cursor.execute("SELECT data_json FROM findings ORDER BY created_at DESC")
        
        findings = []
        for row in cursor.fetchall():
            findings.append(Finding.model_validate_json(row["data_json"]))
        return findings

    def log_action(self, action: str, detail: str = '') -> None:
        """Write to audit_log."""
        cursor = self.conn.cursor()
        cursor.execute(
            """
            INSERT INTO audit_log (timestamp, action, detail, project)
            VALUES (?, ?, ?, ?)
            """,
            (datetime.utcnow().isoformat(), action, detail, self.project_name)
        )
        self.conn.commit()

    def export_json(self, output_path: Path) -> None:
        """Export all data as JSON."""
        data = {
            "requests": [],
            "responses": [],
            "findings": [],
            "audit_log": []
        }
        
        cursor = self.conn.cursor()
        
        for row in cursor.execute("SELECT * FROM requests"):
            data["requests"].append(dict(row))
            
        for row in cursor.execute("SELECT * FROM responses"):
            data["responses"].append(dict(row))
            
        for row in cursor.execute("SELECT * FROM findings"):
            data["findings"].append(dict(row))
            
        for row in cursor.execute("SELECT * FROM audit_log"):
            data["audit_log"].append(dict(row))
            
        with open(output_path, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)

    def close(self) -> None:
        """Close the SQLite connection."""
        self.conn.close()
