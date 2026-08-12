"""Core Testing Engine for AuthBypass CLI.

Orchestrates HTTP requests across multiple authentication contexts,
captures responses, and pipes them into the comparison engine to
generate findings.
"""

from __future__ import annotations

import asyncio
import logging
from typing import Sequence

from authbypass.models import (
    AuthContext,
    Confidence,
    Finding,
    ProjectConfig,
    RequestResponsePair,
    Severity,
)
from authbypass.utils.compare import compare_responses, is_likely_idor
from authbypass.utils.http import AuthBypassClient
from authbypass.utils.storage import ProjectStore

logger = logging.getLogger(__name__)


class TestingEngine:
    """Orchestrates tests across multiple contexts for an endpoint.

    Parameters
    ----------
    config:
        The full project configuration.
    store:
        The initialized project storage layer.
    """

    def __init__(self, config: ProjectConfig, store: ProjectStore) -> None:
        self.config = config
        self.store = store

    async def test_endpoint(
        self,
        method: str,
        url: str,
        contexts: Sequence[AuthContext],
    ) -> list[Finding]:
        """Test a specific endpoint against multiple auth contexts concurrently.

        Sends the request for each context, records the traffic, compares
        all unique pairs of responses (e.g. A vs B, A vs C, B vs C),
        and generates findings if anomalies (IDOR/BOLA) are detected.

        Returns
        -------
        findings:
            A list of :class:`Finding` objects generated from the test.
        """
        if len(contexts) < 2:
            logger.warning("At least 2 contexts are required for differential testing.")
            return []

        # 1. Dispatch requests concurrently.
        pairs_by_ctx: dict[str, RequestResponsePair] = {}

        async def _fetch(ctx: AuthContext) -> None:
            async with AuthBypassClient(
                config=self.config.testing,
                scope_allowed=self.config.project.scope,
                scope_excluded=self.config.project.exclude,
            ) as client:
                try:
                    pair = await client.send_request(
                        method=method,
                        url=url,
                        headers=None,
                        body=None,
                        auth=ctx,
                    )
                    pairs_by_ctx[ctx.name] = pair
                    # Persist the traffic.
                    self.store.save_request_pair(pair)
                except Exception as e:
                    logger.error(f"Failed to fetch {url} as {ctx.name}: {e}")

        # Execute concurrently.
        await asyncio.gather(*[_fetch(c) for c in contexts])

        # 2. Compare pairs and generate findings.
        findings: list[Finding] = []
        ctx_names = list(pairs_by_ctx.keys())

        for i in range(len(ctx_names)):
            for j in range(i + 1, len(ctx_names)):
                name_a = ctx_names[i]
                name_b = ctx_names[j]
                pair_a = pairs_by_ctx[name_a]
                pair_b = pairs_by_ctx[name_b]

                # Run the comparison engine.
                comp_result = compare_responses(
                    pair_a.response,
                    pair_b.response,
                    config=self.config.testing,
                )

                # Run the heuristic to detect IDORs.
                is_idor, reason = is_likely_idor(comp_result)

                if is_idor:
                    # Determine confidence from the heuristic reason string (hacky but works for now).
                    confidence = Confidence.HIGH if "HIGH" in reason else Confidence.MEDIUM
                    
                    finding = Finding(
                        finding_type="IDOR/BOLA",
                        confidence=confidence,
                        severity=Severity.HIGH,
                        endpoint=url,
                        method=method,
                        summary=f"Possible IDOR between contexts '{name_a}' and '{name_b}'. {reason}",
                        evidence=[pair_a, pair_b],
                        comparison=comp_result,
                    )
                    self.store.save_finding(finding)
                    findings.append(finding)

        return findings
