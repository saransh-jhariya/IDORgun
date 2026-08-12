"""Test object discovery."""

from __future__ import annotations

from authbypass.core.discovery import ObjectDiscoverer
from authbypass.models import CapturedRequest, CapturedResponse, RequestResponsePair
from authbypass.utils.storage import ProjectStore


def test_object_discovery(tmp_path):
    store = ProjectStore("test_proj", base_dir=tmp_path)

    req1 = CapturedRequest(method="GET", url="https://api.example.com/v1/users/123/posts/456")
    resp1 = CapturedResponse(status_code=200, body="ok")
    store.save_request_pair(RequestResponsePair(request=req1, response=resp1))

    req2 = CapturedRequest(method="DELETE", url="https://api.example.com/v1/docs/123e4567-e89b-12d3-a456-426614174000")
    resp2 = CapturedResponse(status_code=204, body="")
    store.save_request_pair(RequestResponsePair(request=req2, response=resp2))

    discoverer = ObjectDiscoverer(store)
    endpoints, objects = discoverer.run_discovery()

    assert len(endpoints) == 2
    
    # Check endpoints
    ep1 = next(e for e in endpoints if e.method == "GET")
    assert ep1.url_template == "https://api.example.com/v1/users/{id_2}/posts/{id_4}"
    assert ep1.params["id_2"] == ["123"]
    assert ep1.params["id_4"] == ["456"]

    ep2 = next(e for e in endpoints if e.method == "DELETE")
    assert ep2.url_template == "https://api.example.com/v1/docs/{uuid_2}"
    assert ep2.params["uuid_2"] == ["123e4567-e89b-12d3-a456-426614174000"]

    # Check objects
    obj_values = {o.value for o in objects}
    assert "123" in obj_values
    assert "456" in obj_values
    assert "123e4567-e89b-12d3-a456-426614174000" in obj_values

    store.close()
