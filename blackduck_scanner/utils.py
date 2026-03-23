"""Shared utility functions."""

from __future__ import annotations

import json
import logging
import pathlib
import re
from urllib.parse import urlparse

logger = logging.getLogger("quasar")


def setup_logging(verbose: bool = False) -> None:
    """Configure structured logging."""
    level = logging.DEBUG if verbose else logging.INFO
    fmt = "%(asctime)s | %(levelname)-8s | %(name)s | %(message)s"
    logging.basicConfig(level=level, format=fmt, datefmt="%Y-%m-%d %H:%M:%S")
    # Suppress noisy third-party loggers
    logging.getLogger("urllib3").setLevel(logging.WARNING)
    logging.getLogger("asyncio").setLevel(logging.WARNING)


def derive_service_name(url: str) -> str:
    """Extract a human-readable service name from a BlackDuck URL.

    Typical BlackDuck project URLs look like:
        https://blackduck.example.com/api/projects/<uuid>/versions/<uuid>/components
    or:
        https://blackduck.example.com/#/projects/<project-name>/versions/<version>
    """
    parsed = urlparse(url)
    path = parsed.path.rstrip("/")
    fragment = parsed.fragment.rstrip("/") if parsed.fragment else ""

    # Try fragment-based routing first (Angular-style)
    target = fragment if fragment else path

    # Look for /projects/<name> pattern
    match = re.search(r"/projects/([^/]+)", target)
    if match:
        name = match.group(1)
        # If it looks like a UUID, try to extract more context
        if re.match(r"^[0-9a-f-]{36}$", name, re.IGNORECASE):
            return f"project-{name[:8]}"
        return name

    # Fallback: use last meaningful path segment
    segments = [s for s in target.split("/") if s]
    if segments:
        return segments[-1]

    return parsed.netloc or "unknown-service"


def load_urls_from_file(filepath: str) -> list[str]:
    """Load dashboard URLs from a text file (one URL per line).

    Supports:
    - Plain text files (.txt) — one URL per line
    - JSON files (.json) — array of strings or array of objects with 'url' key
    """
    path = pathlib.Path(filepath)
    if not path.exists():
        raise FileNotFoundError(f"URL input file not found: {filepath}")

    content = path.read_text(encoding="utf-8").strip()

    if path.suffix.lower() == ".json":
        data = json.loads(content)
        if isinstance(data, list):
            if all(isinstance(item, str) for item in data):
                return [u.strip() for u in data if u.strip()]
            elif all(isinstance(item, dict) for item in data):
                return [item["url"].strip() for item in data if "url" in item]
        raise ValueError("JSON file must be an array of URL strings or objects with 'url' key")

    # Plain text: one URL per line, skip comments and blanks
    urls = []
    for line in content.splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            urls.append(line)
    return urls


def load_false_positives(filepath: str | None) -> dict[str, set[str]]:
    """Load false-positive overrides from a JSON file.

    Expected format:
    {
        "component|version|group": ["CVE-XXXX", "BDSA-XXXX"],
        ...
    }

    Returns a dict mapping dedup-style keys to sets of vuln IDs marked as FP.
    If filepath is None or file doesn't exist, returns empty dict.
    """
    if not filepath:
        return {}
    path = pathlib.Path(filepath)
    if not path.exists():
        logger.warning("False positives file not found: %s — skipping", filepath)
        return {}

    data = json.loads(path.read_text(encoding="utf-8"))
    return {k: set(v) for k, v in data.items()}


def chunk_list(items: list, chunk_size: int) -> list[list]:
    """Split a list into chunks of given size."""
    return [items[i : i + chunk_size] for i in range(0, len(items), chunk_size)]
