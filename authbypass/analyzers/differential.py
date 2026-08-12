"""Differential Analysis Matrix Generator.

Expands testing across all known endpoints, operations, and contexts to 
build a comprehensive differential access matrix.
"""

from __future__ import annotations

import logging
from typing import Sequence

from authbypass.core.engine import TestingEngine
from authbypass.models import AuthContext, Endpoint, Finding

logger = logging.getLogger(__name__)


class DifferentialAnalyzer:
    """Executes a full differential testing matrix.

    Parameters
    ----------
    engine:
        The core :class:`TestingEngine` instance.
    """

    def __init__(self, engine: TestingEngine) -> None:
        self.engine = engine

    async def analyze_matrix(
        self,
        endpoints: Sequence[Endpoint],
        contexts: Sequence[AuthContext],
    ) -> list[Finding]:
        """Run a full O(E * C) test matrix.

        For each endpoint, this sends requests across all provided authentication
        contexts and accumulates any IDOR or BOLA findings detected by the core engine.

        Parameters
        ----------
        endpoints:
            List of target endpoints (URL templates + methods).
        contexts:
            List of authentication contexts to test under.

        Returns
        -------
        findings:
            Aggregated list of all findings across the matrix.
        """
        all_findings: list[Finding] = []

        logger.info(
            f"Starting differential matrix: {len(endpoints)} endpoints x "
            f"{len(contexts)} contexts."
        )

        # For a massive matrix, we might want to semaphore this, but the engine
        # itself has a token-bucket rate limiter that will prevent flooding.
        for ep in endpoints:
            # Reify the URL template with the first available parameter values if present.
            # E.g., /api/users/{id_0} -> /api/users/123
            url = ep.url_template
            for param_name, param_values in ep.params.items():
                if param_values:
                    # Just use the first known value for the basic matrix.
                    # A more advanced fuzzer would combinatorial this.
                    url = url.replace(f"{{{param_name}}}", param_values[0])

            # Run the endpoint across contexts
            logger.info(f"Testing {ep.method} {url}...")
            findings = await self.engine.test_endpoint(
                method=ep.method,
                url=url,
                contexts=contexts,
            )
            
            if findings:
                logger.warning(
                    f"Found {len(findings)} potential vulnerabilities on {ep.method} {url}"
                )
                all_findings.extend(findings)

        return all_findings
