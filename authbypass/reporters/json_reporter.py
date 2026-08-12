"""JSON report generator."""

from __future__ import annotations

import json
from pathlib import Path

from authbypass.models import Finding, ProjectConfig


class JSONReporter:
    """Generates a JSON report of all findings."""

    def __init__(self, config: ProjectConfig) -> None:
        self.config = config

    def generate(self, findings: list[Finding], output_path: Path) -> None:
        """Write the findings to a JSON file.

        Parameters
        ----------
        findings:
            The list of findings to report.
        output_path:
            The file path to write to (e.g. ./reports/report.json).
        """
        output_path.parent.mkdir(parents=True, exist_ok=True)

        # Convert findings to dict using Pydantic's model_dump
        data = {
            "project": self.config.project.name,
            "total_findings": len(findings),
            "findings": [f.model_dump(mode="json") for f in findings],
        }

        with open(output_path, "w", encoding="utf-8") as file:
            json.dump(data, file, indent=2)
