"""HAR export parser for AuthBypass CLI."""

from __future__ import annotations

import json
import logging
from pathlib import Path

from authbypass.models import CapturedRequest, CapturedResponse, RequestResponsePair

logger = logging.getLogger(__name__)

def parse_har(file_path: Path) -> list[RequestResponsePair]:
    """Parse HAR JSON format into request-response pairs."""
    pairs = []
    try:
        with open(file_path, "r", encoding="utf-8") as f:
            data = json.load(f)
            
        entries = data.get("log", {}).get("entries", [])
        for entry in entries:
            try:
                req_data = entry.get("request")
                res_data = entry.get("response")
                
                if not req_data or not res_data:
                    continue
                    
                method = req_data.get("method", "GET")
                url = req_data.get("url", "")
                
                req_headers = {h.get("name"): h.get("value") for h in req_data.get("headers", []) if h.get("name")}
                
                req_body = None
                if "postData" in req_data:
                    req_body = req_data["postData"].get("text")
                    
                captured_req = CapturedRequest(
                    method=method,
                    url=url,
                    headers=req_headers,
                    body=req_body
                )
                
                status_code = res_data.get("status", 200)
                if status_code == 0:  # Sometimes 0 in HAR for failed requests
                    continue
                    
                res_headers = {h.get("name"): h.get("value") for h in res_data.get("headers", []) if h.get("name")}
                
                res_body = ""
                content = res_data.get("content", {})
                if "text" in content:
                    res_body = content["text"]
                    
                captured_res = CapturedResponse(
                    status_code=status_code,
                    headers=res_headers,
                    body=res_body
                )
                
                pairs.append(RequestResponsePair(
                    request=captured_req,
                    response=captured_res
                ))
            except Exception as e:
                logger.warning(f"Failed to parse HAR entry: {e}")
                continue
                
    except Exception as e:
        logger.error(f"Failed to parse HAR file {file_path}: {e}")
        
    return pairs
