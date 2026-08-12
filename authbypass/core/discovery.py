"""Object Discovery Engine for AuthBypass CLI.

Scans captured API traffic for identifiers (UUIDs, integers) and maps 
them back to the endpoints where they were observed. This creates the
foundational map of "objects" that we can test authorization against.
"""

from __future__ import annotations

import re
from typing import NamedTuple

from authbypass.models import Endpoint
from authbypass.utils.storage import ProjectStore


class DiscoveredObject(NamedTuple):
    """An object identifier discovered in traffic."""

    value: str
    kind: str  # e.g., 'uuid', 'integer'
    param_name: str  # e.g., 'id', 'uuid', or a generic positional name


# Regex for standard UUIDv4 (and others)
_UUID_RE = re.compile(
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
)
# Regex for isolated integers (e.g., /users/123/ -> 123)
_INT_RE = re.compile(r"^\d+$")


class ObjectDiscoverer:
    """Scans stored traffic to map endpoints and object identifiers.

    Parameters
    ----------
    store:
        The initialized :class:`ProjectStore` containing imported traffic.
    """

    def __init__(self, store: ProjectStore) -> None:
        self.store = store

    def run_discovery(self) -> tuple[list[Endpoint], list[DiscoveredObject]]:
        """Run the discovery process over all captured requests.

        Returns
        -------
        endpoints:
            A list of unique :class:`Endpoint` templates mapped from traffic.
        objects:
            A list of :class:`DiscoveredObject` identifiers found.
        """
        endpoints_map: dict[str, Endpoint] = {}
        objects_set: set[DiscoveredObject] = set()

        # Iterate through all requests in the store.
        for req in self.store.list_requests(limit=10_000):
            # Parse the URL path.
            # Example: https://api.example.com/v1/users/123/posts/456
            try:
                from urllib.parse import urlparse

                parsed = urlparse(req.url)
                path_parts = [p for p in parsed.path.split("/") if p]
            except Exception:
                continue

            template_parts: list[str] = []
            params: dict[str, list[str]] = {}

            # Analyze each part of the path to find identifiers.
            for i, part in enumerate(path_parts):
                obj: DiscoveredObject | None = None

                if _UUID_RE.fullmatch(part):
                    param_name = f"uuid_{i}"
                    obj = DiscoveredObject(value=part, kind="uuid", param_name=param_name)
                elif _INT_RE.fullmatch(part):
                    param_name = f"id_{i}"
                    obj = DiscoveredObject(value=part, kind="integer", param_name=param_name)

                if obj:
                    objects_set.add(obj)
                    template_parts.append(f"{{{obj.param_name}}}")
                    params.setdefault(obj.param_name, []).append(obj.value)
                else:
                    template_parts.append(part)

            # Reconstruct the URL template.
            # E.g., https://api.example.com/v1/users/{id_2}/posts/{id_4}
            base = f"{parsed.scheme}://{parsed.netloc}"
            path_tmpl = "/" + "/".join(template_parts)
            url_template = base + path_tmpl

            # Group endpoints by METHOD + URL_TEMPLATE
            key = f"{req.method} {url_template}"
            if key not in endpoints_map:
                endpoints_map[key] = Endpoint(
                    method=req.method,
                    url_template=url_template,
                    params=params,
                    headers={},  # We might extract common headers later
                )
            else:
                # Merge newly discovered param values.
                existing_ep = endpoints_map[key]
                for p_name, p_vals in params.items():
                    if p_name not in existing_ep.params:
                        existing_ep.params[p_name] = []
                    for val in p_vals:
                        if val not in existing_ep.params[p_name]:
                            existing_ep.params[p_name].append(val)

        return list(endpoints_map.values()), list(objects_set)
