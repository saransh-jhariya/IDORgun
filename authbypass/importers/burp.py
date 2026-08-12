"""Burp Suite XML export parser for AuthBypass CLI."""

from __future__ import annotations

import base64
import logging
import xml.etree.ElementTree as ET
from pathlib import Path

from authbypass.models import CapturedRequest, CapturedResponse, RequestResponsePair

logger = logging.getLogger(__name__)

def _parse_raw_http_request(raw: str) -> tuple[str, str, dict[str, str], str | None]:
    """Parse raw HTTP request text into (method, path, headers, body)."""
    lines = raw.split("\r\n")
    if not lines or not lines[0]:
        lines = raw.split("\n")
    
    request_line = lines[0].split(" ")
    method = request_line[0] if len(request_line) > 0 else "GET"
    path = request_line[1] if len(request_line) > 1 else "/"
    
    headers = {}
    i = 1
    while i < len(lines):
        line = lines[i]
        if not line:
            break
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip()] = v.strip()
        i += 1
    
    body = None
    if i < len(lines) - 1:
        body = "\r\n".join(lines[i+1:])
        if not body:
            body = None
            
    return method, path, headers, body

def _parse_raw_http_response(raw: str) -> tuple[int, dict[str, str], str]:
    """Parse raw HTTP response text into (status_code, headers, body)."""
    lines = raw.split("\r\n")
    if not lines or not lines[0]:
        lines = raw.split("\n")
        
    status_line = lines[0].split(" ")
    try:
        status_code = int(status_line[1])
    except (IndexError, ValueError):
        status_code = 200
        
    headers = {}
    i = 1
    while i < len(lines):
        line = lines[i]
        if not line:
            break
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip()] = v.strip()
        i += 1
        
    body = ""
    if i < len(lines) - 1:
        body = "\r\n".join(lines[i+1:])
        
    return status_code, headers, body

def parse_burp_xml(file_path: Path) -> list[RequestResponsePair]:
    """Parse Burp Suite XML export format."""
    pairs = []
    try:
        tree = ET.parse(file_path)
        root = tree.getroot()
        
        for item in root.findall("item"):
            try:
                url = item.findtext("url")
                req_elem = item.find("request")
                res_elem = item.find("response")
                
                if url is None or req_elem is None or res_elem is None:
                    continue
                    
                req_b64 = req_elem.get("base64") == "true"
                res_b64 = res_elem.get("base64") == "true"
                
                req_raw = req_elem.text or ""
                if req_b64:
                    req_raw = base64.b64decode(req_raw).decode("utf-8", errors="replace")
                    
                res_raw = res_elem.text or ""
                if res_b64:
                    res_raw = base64.b64decode(res_raw).decode("utf-8", errors="replace")
                    
                method, path, req_headers, req_body = _parse_raw_http_request(req_raw)
                status_code, res_headers, res_body = _parse_raw_http_response(res_raw)
                
                captured_req = CapturedRequest(
                    method=method,
                    url=url,
                    headers=req_headers,
                    body=req_body
                )
                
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
                logger.warning(f"Failed to parse Burp item: {e}")
                continue
                
    except Exception as e:
        logger.error(f"Failed to parse Burp XML {file_path}: {e}")
        
    return pairs
