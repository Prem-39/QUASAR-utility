"""BlackDuck API scraper — fetches vulnerability data via REST API."""

from __future__ import annotations

import json
import logging
import pathlib
import re
from typing import Any, Optional
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse

from playwright.async_api import Page

from blackduck_scanner.config import Config
from blackduck_scanner.models import Vulnerability, normalize_severity

logger = logging.getLogger("quasar.scraper")

PAGINATION_LIMIT = 100


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _extract_vuln_ids(text: str) -> list[str]:
    """Extract CVE and BDSA identifiers from a block of text."""
    ids: list[str] = []
    ids.extend(re.findall(r"CVE-\d{4}-\d{4,}", text, re.IGNORECASE))
    ids.extend(re.findall(r"BDSA-\d{4}-\d+", text, re.IGNORECASE))
    return list(dict.fromkeys(ids))  # deduplicate preserving order


def _build_api_url(base_url: str, offset: int, limit: int = PAGINATION_LIMIT) -> str:
    """Return *base_url* with offset/limit query-params updated."""
    parsed = urlparse(base_url)
    params = parse_qs(parsed.query)
    params["offset"] = [str(offset)]
    params["limit"] = [str(limit)]
    new_query = urlencode({k: v[0] for k, v in params.items()})
    return urlunparse(parsed._replace(query=new_query))


def _extract_project_url(vuln_url: str) -> Optional[str]:
    """Extract the project API URL from a vulnerability listing URL.

    Input:  https://blackduck.example.com/api/projects/<uuid>/versions/<uuid>/vulnerabilities?...
    Output: https://blackduck.example.com/api/projects/<uuid>
    """
    match = re.search(r"(/api/projects/[0-9a-f-]{36})", vuln_url, re.IGNORECASE)
    if match:
        parsed = urlparse(vuln_url)
        return f"{parsed.scheme}://{parsed.netloc}{match.group(1)}"
    return None


def _score_to_severity(score: Any) -> str:
    """Map a numeric CVSS-style score to a severity label."""
    try:
        s = float(score)
    except (TypeError, ValueError):
        return str(score) if score else ""
    if s >= 9.0:
        return "Critical"
    if s >= 7.0:
        return "High"
    if s >= 4.0:
        return "Medium"
    if s > 0:
        return "Low"
    return "Unknown"


# ---------------------------------------------------------------------------
# Vulnerability list item → partial data
# ---------------------------------------------------------------------------

def _get_components_href(item: dict[str, Any]) -> Optional[str]:
    """Extract the 'vulnerabilities-components' href from item._meta.links."""
    meta = item.get("_meta", {})
    for link in meta.get("links", []):
        if link.get("rel") == "vulnerabilities-components":
            href = link.get("href", "")
            # Strip trailing '?' if present
            return href.rstrip("?")
    return None


def _parse_vuln_list_item(item: dict[str, Any]) -> dict[str, Any]:
    """Extract vulnerability-level fields from the listing API item.

    Returns a dict with: vuln_ids, severity, description, components_href.
    Component/group data is NOT available here — it comes from a follow-up call.
    """
    # --- Vulnerability ID ---
    vuln_name = item.get("id", "") or ""
    vuln_ids = _extract_vuln_ids(vuln_name)
    if not vuln_ids and vuln_name:
        vuln_ids = [vuln_name]

    # Also collect related-vulnerability IDs (e.g. CVE linked to BDSA)
    meta = item.get("_meta", {})
    for link in meta.get("links", []):
        if link.get("rel") == "related-vulnerability":
            href = link.get("href", "")
            # Extract ID from the end of the URL
            related_id = href.rstrip("/").rsplit("/", 1)[-1] if href else ""
            if related_id:
                extra = _extract_vuln_ids(related_id)
                if extra:
                    vuln_ids.extend(extra)
                elif related_id not in vuln_ids:
                    vuln_ids.append(related_id)
    vuln_ids = list(dict.fromkeys(vuln_ids))  # deduplicate

    # --- Severity ---
    severity = ""
    if "overallScore" in item:
        severity = _score_to_severity(item["overallScore"])
    if not severity or severity == "Unknown":
        raw = item.get("severity", "") or ""
        if raw:
            severity = normalize_severity(raw)
    if not severity:
        severity = "Unknown"

    # --- Description ---
    description = item.get("description", "") or ""

    # --- Components href ---
    components_href = _get_components_href(item)

    return {
        "vuln_ids": vuln_ids,
        "severity": severity,
        "description": description[:1000] if description else "",
        "components_href": components_href,
    }


# ---------------------------------------------------------------------------
# Component detail API → component, version, group
# ---------------------------------------------------------------------------

def _parse_component_item(
    comp_item: dict[str, Any], url: str,
) -> tuple[str, str, list[str], Optional[str]]:
    """Parse a single component item from the vulnerabilities-components API.

    Returns (componentName, componentVersionName, group_list, origin_href).
    group_list = ["externalNamespace:externalId", ...] for every origin.
    origin_href is the link to the origin API for dependency/source data.
    """
    component = comp_item.get("componentName", "") or ""
    version = comp_item.get("componentVersionName", "") or ""

    group_list: list[str] = []
    origin_href: Optional[str] = None

    for origin in comp_item.get("origins", []):
        ns = origin.get("externalNamespace", "") or ""
        eid = origin.get("externalId", "") or ""
        origin_href = origin.get("origin", "") or ""

        first_parts = urlparse(url).path.split("/")
        project_id = first_parts[first_parts.index("projects") + 1]
        version_id = first_parts[first_parts.index("versions") + 1]
        second_parts = urlparse(origin_href).path.split("/")
        origin_id = second_parts[second_parts.index("origins") + 1]
        final_url = f"https://blackduck.intranet.qualys.com/api/project/{project_id}/version/{version_id}/origin/{origin_id}/dependency-paths"
        if ns and eid:
            group_list.append(f"{ns}:{eid}")

#         # Extract origin href from _meta.links (first one we find)
#         if not origin_href:
#             meta = origin.get("_meta", {})
#             for link in meta.get("links", []):
#                 if link.get("rel") == "origin":
#                     href = link.get("href", "")
#                     if href:
#                         origin_href = href.rstrip("?")
#                         break

    return component, version, group_list, final_url


async def _fetch_origin_details(
    page: Page, final_url: str,
) -> tuple[str, str]:
    """Call the origin API and return (dependency, source).

    dependency = items[0].type (e.g., "TRANSITIVE", "DIRECT")
    source = items[0].path[1].originId (second element in path array)
    """
    if not final_url:
        return "", ""

    data = await _fetch_api(page, final_url)
    if "_error" in data:
        logger.warning("Origin API error for %s: %s", final_url, data["_error"])
        return "", ""

    items = data.get("items", [])
    if not items:
        return "", ""

    first_item = items[0]
    dependency = first_item.get("type", "") or ""

    # Get source from the second element in path array
    source = ""
    path = first_item.get("path", [])
    if len(path) >= 2:
        source = path[1].get("originId", "") or ""

    return dependency, source


# ---------------------------------------------------------------------------
# API fetch via authenticated Playwright context
# ---------------------------------------------------------------------------

async def _fetch_api(page: Page, url: str) -> dict[str, Any]:
    """GET JSON from the BlackDuck API using the browser context's auth cookies."""
    logger.debug("Fetching: %s", url)
    try:
        response = await page.context.request.get(
            url,
            headers={"Accept": "application/json"},
        )
        if not response.ok:
            body = await response.text()
            return {
                "_error": f"HTTP {response.status}: {response.status_text}",
                "_status": response.status,
                "_body": body[:500],
            }
        return await response.json()
    except Exception as exc:
        logger.error("API fetch failed: %s", exc)
        return {"_error": str(exc)}


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

async def _fetch_component_details(
    page: Page, components_href: str, url: str,
) -> tuple[str, str, list[str], str, str]:
    """Call the vulnerabilities-components API and return (component, version, group, dependency, source).

    If the response contains multiple component items, the first is used for
    component/version and origins from ALL items are merged into group.
    Also fetches origin API to get dependency type and source.
    """
    data = await _fetch_api(page, components_href)
    if "_error" in data:
        logger.warning("Components API error for %s: %s", components_href, data["_error"])
        return "", "", [], "", ""

    items = data.get("items", [])
    if not items:
        return "", "", [], "", ""

    # Use first item for component name / version
    component, version, group_list, final_url = _parse_component_item(items[0], url)

    # Merge origins from any additional component items
    for comp_item in items[1:]:
        _, _, extra_groups, _ = _parse_component_item(comp_item, url)
        group_list.extend(extra_groups)

    # Deduplicate group list while preserving order
    group_list = list(dict.fromkeys(group_list))

    # Fetch origin API for dependency and source
    dependency, source = await _fetch_origin_details(page, final_url)

    return component, version, group_list, dependency, source


async def _fetch_project_name(page: Page, vuln_url: str) -> str:
    """Fetch the project name from the BlackDuck API.

    Extracts project ID from the vulnerability URL and calls /api/projects/{id}
    to get the project name.
    """
    project_url = _extract_project_url(vuln_url)
    if not project_url:
        logger.warning("Could not extract project URL from: %s", vuln_url)
        return ""

    logger.info("Fetching project name from: %s", project_url)
    data = await _fetch_api(page, project_url)

    if "_error" in data:
        logger.warning("Failed to fetch project name: %s", data["_error"])
        return ""

    project_name = data.get("name", "")
    if project_name:
        logger.info("Project name: %s", project_name)
    return project_name


async def scrape_dashboard(page: Page, url: str, config: Config) -> tuple[list[Vulnerability], str]:
    """Fetch vulnerabilities from a BlackDuck REST API endpoint.

    Flow:
    1. Fetch the project name from /api/projects/{id}.
    2. Paginate through the vulnerability listing API.
    3. For each vulnerability, call the vulnerabilities-components API
       (from _meta.links where rel='vulnerabilities-components') to get
       componentName, componentVersionName, and origin group list.

    Uses the authenticated Playwright browser context to call the API.
    Assumes the page is already authenticated.

    Returns:
        Tuple of (list of Vulnerability objects, project name string).
    """
    logger.info("Fetching vulnerabilities from API: %s", url)

    debug_dir = pathlib.Path(".debug")
    debug_dir.mkdir(parents=True, exist_ok=True)

    # Fetch project name first
    project_name = await _fetch_project_name(page, url)

    # Phase 1: Collect all vulnerability list items (with pagination)
    all_list_items: list[dict[str, Any]] = []
    offset = 0

    while True:
        api_url = _build_api_url(url, offset=offset, limit=PAGINATION_LIMIT)
        data = await _fetch_api(page, api_url)

        if "_error" in data:
            logger.error("API error (offset=%d): %s", offset, data["_error"])
            if "_body" in data:
                logger.debug("Response body: %s", data["_body"])
            break

        # Save first page response for debugging / field-mapping verification
        if offset == 0:
            raw_path = debug_dir / "api_response_vulnerabilities.json"
            raw_path.write_text(
                json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8"
            )
            logger.info("Vulnerability list response saved to %s", raw_path.resolve())

        items = data.get("items", [])
        if not items:
            if offset == 0:
                logger.warning(
                    "No 'items' in API response. Top-level keys: %s", list(data.keys())
                )
            break

        all_list_items.extend(items)
        logger.info("Fetched %d vulnerability items (offset=%d)", len(items), offset)

        # Pagination
        total_count = data.get("totalCount", 0)
        meta = data.get("_meta", {})
        if isinstance(meta, dict):
            total_count = meta.get("totalCount", total_count)

        offset += PAGINATION_LIMIT
        if offset >= total_count or len(items) < PAGINATION_LIMIT:
            break

    logger.info("Total vulnerability list items: %d", len(all_list_items))

    # Phase 2: For each vulnerability, fetch component details
    all_vulns: list[Vulnerability] = []

    for idx, item in enumerate(all_list_items):
        parsed = _parse_vuln_list_item(item)
        vuln_ids = parsed["vuln_ids"]

        if not vuln_ids:
            logger.debug("Item %d has no vulnerability IDs — skipping", idx)
            continue

        logger.info(
            "[%d/%d] %s (severity=%s) — fetching component details...",
            idx + 1, len(all_list_items), vuln_ids, parsed["severity"],
        )

        # Fetch component/group from the vulnerabilities-components API
        component = ""
        version = ""
        group: list[str] = []
        dependency = ""
        source = ""

        components_href = parsed["components_href"]
        if components_href:
            component, version, group, dependency, source = await _fetch_component_details(
                page, components_href, url,
            )
            # Save first component response for debugging
            if idx == 0:
                comp_data = await _fetch_api(page, components_href)
                if "_error" not in comp_data:
                    comp_path = debug_dir / "api_response_components_sample.json"
                    comp_path.write_text(
                        json.dumps(comp_data, indent=2, ensure_ascii=False),
                        encoding="utf-8",
                    )
                    logger.info("Component detail response saved to %s", comp_path.resolve())
        else:
            logger.debug("No vulnerabilities-components link for %s", vuln_ids)

        all_vulns.append(
            Vulnerability(
                component=component or ", ".join(vuln_ids),
                version=version,
                group=group,
                severity=parsed["severity"],
                vulnerability_ids=vuln_ids,
                description=parsed["description"],
                dependency=dependency,
                source=source,
            )
        )

    logger.info("Total vulnerabilities built: %d", len(all_vulns))
    return all_vulns, project_name
