"""Postman Collection v2.1 parser for AuthBypass CLI."""

from __future__ import annotations

import json
import logging
from pathlib import Path

from authbypass.models import Endpoint

logger = logging.getLogger(__name__)

def _walk_items(items: list[dict]) -> list[Endpoint]:
    """Recursive helper to handle nested folders and extract endpoints."""
    endpoints = []
    for item in items:
        if "item" in item and isinstance(item["item"], list):
            endpoints.extend(_walk_items(item["item"]))
        elif "request" in item:
            req = item["request"]
            try:
                method = req.get("method", "GET")
                url_data = req.get("url", "")
                
                if isinstance(url_data, dict):
                    url = url_data.get("raw", "")
                else:
                    url = str(url_data)
                    
                headers = {h.get("key"): h.get("value") for h in req.get("header", []) if h.get("key")}
                
                if url:
                    endpoints.append(Endpoint(
                        method=method,
                        url_template=url,
                        headers=headers
                    ))
            except Exception as e:
                logger.warning(f"Failed to parse Postman item: {e}")
                continue
    return endpoints

def parse_postman_collection(file_path: Path) -> list[Endpoint]:
    """Parse Postman Collection JSON format into endpoints."""
    endpoints = []
    try:
        with open(file_path, "r", encoding="utf-8") as f:
            data = json.load(f)
            
        items = data.get("item", [])
        endpoints = _walk_items(items)
        
    except Exception as e:
        logger.error(f"Failed to parse Postman Collection {file_path}: {e}")
        
    return endpoints
