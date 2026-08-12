"""Markdown report generator."""

from __future__ import annotations

import json
from pathlib import Path

from authbypass.models import Finding, ProjectConfig


class MarkdownReporter:
    """Generates a Markdown report of all findings."""

    def __init__(self, config: ProjectConfig) -> None:
        self.config = config

    def generate(self, findings: list[Finding], output_path: Path) -> None:
        """Write the findings to a Markdown file.

        Parameters
        ----------
        findings:
            The list of findings to report.
        output_path:
            The file path to write to (e.g. ./reports/report.md).
        """
        output_path.parent.mkdir(parents=True, exist_ok=True)

        lines = [
            "# IDORgun Testing Report",
            "",
            f"**Project:** {self.config.project.name}",
            f"**Total Findings:** {len(findings)}",
            "",
            "---",
            "",
            "## Summary of Findings",
            "",
            "| ID | Type | Endpoint | Severity | Confidence |",
            "|---|---|---|---|---|",
        ]

        # Add table rows
        for f in findings:
            lines.append(
                f"| {f.id} | {f.finding_type} | `{f.method} {f.endpoint}` | "
                f"**{f.severity.name}** | {f.confidence.name} |"
            )

        lines.extend(["", "---", "", "## Detailed Findings", ""])

        # Add detailed sections
        for f in findings:
            lines.extend([
                f"### {f.id}: {f.finding_type} on `{f.endpoint}`",
                "",
                f"- **Severity:** {f.severity.name}",
                f"- **Confidence:** {f.confidence.name}",
                f"- **Summary:** {f.summary}",
                "",
            ])
            
            if f.comparison:
                lines.extend([
                    "#### Comparison Details",
                    f"- Status Match: {f.comparison.status_match} ({f.comparison.status_a} vs {f.comparison.status_b})",
                    f"- Body Similarity: {f.comparison.body_similarity:.2f}",
                    f"- Length Delta: {f.comparison.length_delta} bytes",
                    "",
                ])
                if f.comparison.header_diffs:
                    lines.append("#### Header Differences")
                    for k, (v1, v2) in f.comparison.header_diffs.items():
                        lines.append(f"- `{k}`: `{v1}` != `{v2}`")
                    lines.append("")

            if f.evidence and len(f.evidence) >= 2:
                pair_a, pair_b = f.evidence[0], f.evidence[1]
                ctx_a = pair_a.request.auth_context_name or "Unknown A"
                ctx_b = pair_b.request.auth_context_name or "Unknown B"
                
                # Optionally mask secrets here using self.config.reporting.mask_sensitive
                # For now, we print the raw bodies.
                lines.extend([
                    "#### Evidence",
                    "",
                    f"**Context A:** {ctx_a}",
                    "```http",
                    f"{pair_a.request.method} {pair_a.request.url} HTTP/1.1",
                    "```",
                    f"*Response A ({pair_a.response.status_code}) Body Snippet:*",
                    "```",
                    f"{pair_a.response.body[:300]}...",
                    "```",
                    "",
                    f"**Context B:** {ctx_b}",
                    "```http",
                    f"{pair_b.request.method} {pair_b.request.url} HTTP/1.1",
                    "```",
                    f"*Response B ({pair_b.response.status_code}) Body Snippet:*",
                    "```",
                    f"{pair_b.response.body[:300]}...",
                    "```",
                    "",
                    "---",
                    ""
                ])

        with open(output_path, "w", encoding="utf-8") as file:
            file.write("\n".join(lines))
