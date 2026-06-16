"""Target-scoped discovery memory for crawler results."""
from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import yaml

from vibe_iterator.api_inventory import ApiInventory, inventory_from_dict, inventory_to_dict

logger = logging.getLogger(__name__)

DISCOVERY_MEMORY_NAME = "vibe-iterator.discovery-memory.json"
LEGACY_SIDECAR_NAME = "vibe-iterator.discovered.yaml"
MEMORY_VERSION = 1


@dataclass
class DiscoveryMemoryEntry:
    """Saved discovery data for one frontend/backend app pairing."""

    key: str
    frontend_url: str
    backend_url: str | None = None
    pages: list[str] = field(default_factory=list)
    api_endpoints: list[str] = field(default_factory=list)
    discovered_at: str = ""
    api_inventory: ApiInventory | None = None


def discovery_memory_path(config_dir: Path) -> Path:
    """Return the JSON memory path beside the user's config file."""
    return config_dir / DISCOVERY_MEMORY_NAME


def target_pair_key(frontend_url: str, backend_url: str | None = None) -> str:
    """Build a stable key for a frontend/backend app pairing."""
    frontend = normalize_app_origin(frontend_url)
    backend = normalize_app_origin(backend_url) if backend_url else ""
    return f"frontend={frontend}|backend={backend}"


def normalize_app_origin(url: str | None) -> str:
    """Normalize a target URL to scheme://host[:port] for memory matching."""
    raw = (url or "").strip().rstrip("/")
    if not raw:
        return ""
    try:
        parsed = urlparse(raw)
        if not parsed.scheme or not parsed.hostname:
            return raw.lower()
        scheme = parsed.scheme.lower()
        host = parsed.hostname.lower()
        port = parsed.port
    except ValueError:
        return raw.lower()

    include_port = port is not None and not (
        (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
    )
    return f"{scheme}://{host}{f':{port}' if include_port else ''}"


def load_discovery_memory_entry(
    config_dir: Path,
    frontend_url: str,
    backend_url: str | None = None,
) -> DiscoveryMemoryEntry | None:
    """Load saved discovery data for the current frontend/backend pair."""
    document = _load_memory_document(discovery_memory_path(config_dir))
    key = target_pair_key(frontend_url, backend_url)
    raw_entry = document.get("targets", {}).get(key)
    if isinstance(raw_entry, dict):
        return _entry_from_dict(key, raw_entry)
    return None


def load_matching_legacy_sidecar(
    config_dir: Path,
    frontend_url: str,
    backend_url: str | None = None,
) -> DiscoveryMemoryEntry | None:
    """Load the old YAML sidecar only when it declares this target pair."""
    path = config_dir / LEGACY_SIDECAR_NAME
    if not path.exists():
        return None
    try:
        with path.open(encoding="utf-8") as fh:
            data = yaml.safe_load(fh) or {}
    except Exception as exc:
        logger.warning("Could not load legacy discovery sidecar %s: %s", path, exc)
        return None

    if not isinstance(data, dict):
        return None
    sidecar_frontend = str(data.get("frontend_url") or data.get("target") or "").strip()
    if not sidecar_frontend:
        return None
    sidecar_backend_raw = data.get("backend_url")
    sidecar_backend = str(sidecar_backend_raw).strip() if sidecar_backend_raw else None
    key = target_pair_key(frontend_url, backend_url)
    if target_pair_key(sidecar_frontend, sidecar_backend) != key:
        return None
    return _entry_from_dict(
        key,
        {
            "frontend_url": sidecar_frontend,
            "backend_url": sidecar_backend,
            "pages": data.get("pages", []),
            "api_endpoints": data.get("api_endpoints", []),
            "discovered_at": data.get("discovered_at", ""),
            "api_inventory": data.get("api_inventory"),
        },
    )


def write_discovery_memory_entry(
    config_dir: Path,
    *,
    frontend_url: str,
    backend_url: str | None,
    pages: list[str],
    api_endpoints: list[str],
    discovered_at: str,
    api_inventory: ApiInventory | None,
) -> Path:
    """Upsert discovery results for one frontend/backend pair into JSON memory."""
    path = discovery_memory_path(config_dir)
    document = _load_memory_document(path)
    targets = document.setdefault("targets", {})
    if not isinstance(targets, dict):
        targets = {}
        document["targets"] = targets

    key = target_pair_key(frontend_url, backend_url)
    targets[key] = {
        "key": key,
        "frontend_url": normalize_app_origin(frontend_url),
        "backend_url": normalize_app_origin(backend_url) if backend_url else None,
        "pages": _dedupe_strings(pages),
        "api_endpoints": _dedupe_strings(api_endpoints),
        "discovered_at": str(discovered_at or ""),
        "api_inventory": inventory_to_dict(api_inventory) if api_inventory else None,
    }
    document["version"] = MEMORY_VERSION

    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as fh:
        json.dump(document, fh, indent=2, sort_keys=True)
        fh.write("\n")
    return path


def _load_memory_document(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {"version": MEMORY_VERSION, "targets": {}}
    try:
        with path.open(encoding="utf-8") as fh:
            data = json.load(fh)
    except Exception as exc:
        logger.warning("Could not load discovery memory %s: %s", path, exc)
        return {"version": MEMORY_VERSION, "targets": {}}
    if not isinstance(data, dict):
        return {"version": MEMORY_VERSION, "targets": {}}
    if not isinstance(data.get("targets"), dict):
        data["targets"] = {}
    data["version"] = MEMORY_VERSION
    return data


def _entry_from_dict(key: str, data: dict[str, Any]) -> DiscoveryMemoryEntry:
    backend_raw = data.get("backend_url")
    return DiscoveryMemoryEntry(
        key=key,
        frontend_url=str(data.get("frontend_url") or ""),
        backend_url=str(backend_raw) if backend_raw else None,
        pages=_dedupe_strings(data.get("pages", [])),
        api_endpoints=_dedupe_strings(data.get("api_endpoints", [])),
        discovered_at=str(data.get("discovered_at") or ""),
        api_inventory=inventory_from_dict(data.get("api_inventory")),
    )


def _dedupe_strings(values: Any) -> list[str]:
    if not isinstance(values, list):
        return []
    seen: set[str] = set()
    result: list[str] = []
    for value in values:
        text = str(value).strip()
        if text and text not in seen:
            seen.add(text)
            result.append(text)
    return result
