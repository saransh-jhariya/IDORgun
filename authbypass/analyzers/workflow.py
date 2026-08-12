"""Workflow analysis engine."""

from __future__ import annotations

import json
import logging
from typing import Sequence

from authbypass.core.engine import TestingEngine
from authbypass.models import AuthContext, Finding, WorkflowDefinition

logger = logging.getLogger(__name__)


class WorkflowAnalyzer:
    """Executes multi-step workflows with object tracking."""

    def __init__(self, engine: TestingEngine) -> None:
        self.engine = engine

    async def analyze_workflow(
        self,
        workflow: WorkflowDefinition,
        contexts: Sequence[AuthContext],
    ) -> list[Finding]:
        """Run a workflow definition across contexts.

        Currently executes a simple linear sequence of steps.
        Future enhancements will include state variable tracking.
        """
        all_findings: list[Finding] = []

        logger.info(f"Starting workflow '{workflow.name}' with {len(workflow.steps)} steps.")

        for step in workflow.steps:
            logger.info(f"Executing workflow step '{step.name}': {step.method} {step.url}")
            
            # Since workflows are stateful, a true differential test per step
            # requires complex teardown/re-setup. For now, we use the core TestingEngine 
            # to run the step across contexts simultaneously (which might cause conflicts 
            # if they share resources, but works as a baseline).
            findings = await self.engine.test_endpoint(
                method=step.method,
                url=step.url,
                contexts=contexts,
            )
            
            if findings:
                # Augment the finding summary with the workflow context
                for f in findings:
                    f.summary = f"[Workflow '{workflow.name}' Step '{step.name}'] {f.summary}"
                all_findings.extend(findings)

        return all_findings
