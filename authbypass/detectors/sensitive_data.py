"""Sensitive Data Detectors and Custom Plugin Loader."""

from __future__ import annotations

import importlib.util
import logging
import re
from abc import ABC, abstractmethod
from typing import Sequence

from authbypass.models import CapturedResponse, Confidence, DetectionRule, Finding, Severity

logger = logging.getLogger(__name__)


class SensitiveDataDetector(ABC):
    """Base class for all sensitive data detectors.
    
    Custom plugins must subclass this and implement the `detect` method.
    """

    @abstractmethod
    def detect(self, response: CapturedResponse) -> list[Finding]:
        """Scan a response for sensitive data.

        Parameters
        ----------
        response:
            The HTTP response object to scan.

        Returns
        -------
        findings:
            A list of :class:`Finding` objects if sensitive data is detected.
        """
        pass


class RegexDataDetector(SensitiveDataDetector):
    """Built-in detector that uses regex patterns from the config."""

    def __init__(self, rules: Sequence[DetectionRule]) -> None:
        self.rules = rules
        self._compiled_patterns = []
        for r in rules:
            flags = 0 if r.case_sensitive else re.IGNORECASE
            try:
                self._compiled_patterns.append((r, re.compile(r.pattern, flags)))
            except re.error as e:
                logger.warning(f"Invalid regex rule {r.pattern}: {e}")

    def detect(self, response: CapturedResponse) -> list[Finding]:
        findings = []
        
        # We only scan text responses
        text = response.body
        if not text:
            return findings

        for rule, pattern in self._compiled_patterns:
            if pattern.search(text):
                findings.append(
                    Finding(
                        finding_type=f"Sensitive Data Leak ({rule.detection_type})",
                        confidence=Confidence.HIGH,
                        severity=Severity.HIGH,
                        endpoint="N/A",  # The caller should patch this with the actual URL
                        summary=f"Detected pattern matching '{rule.detection_type}' rule.",
                    )
                )

        return findings


def load_custom_detector(plugin_path: str) -> type[SensitiveDataDetector] | None:
    """Dynamically load a custom SensitiveDataDetector from a python file."""
    import sys
    from pathlib import Path

    path = Path(plugin_path)
    if not path.exists():
        logger.error(f"Plugin file not found: {path}")
        return None

    module_name = f"authbypass_plugin_{path.stem}"
    spec = importlib.util.spec_from_file_location(module_name, path)
    if not spec or not spec.loader:
        logger.error(f"Could not load plugin spec for {path}")
        return None

    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    spec.loader.exec_module(module)

    # Search for subclasses of SensitiveDataDetector in the module
    for attr_name in dir(module):
        attr = getattr(module, attr_name)
        if isinstance(attr, type) and issubclass(attr, SensitiveDataDetector) and attr is not SensitiveDataDetector:
            return attr

    logger.error(f"No SensitiveDataDetector subclass found in {path}")
    return None
