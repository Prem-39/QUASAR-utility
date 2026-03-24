"""Data models for BlackDuck vulnerability extraction."""

from __future__ import annotations

import datetime
from typing import Optional

from pydantic import BaseModel, Field


class Vulnerability(BaseModel):
    """Single vulnerability entry extracted from BlackDuck."""

    component: str = Field(description="Component name, e.g. Apache log4j")
    version: str = Field(default="", description="Component version")
    group: list[str] = Field(default_factory=list, description="List of origin identifiers, e.g. ['maven:org.springframework.boot:spring-boot:3.5.11']")
    severity: str = Field(default="Unknown", description="Normalized severity: Critical, High, Medium, Low, Unknown")
    vulnerability_ids: list[str] = Field(default_factory=list, description="CVE / BDSA identifiers")
    description: str = Field(default="")
    dependency: str = Field(default="", description="Dependency type from origin API, e.g. TRANSITIVE, DIRECT")
    source: str = Field(default="", description="Source originId from origin API path (second occurrence)")

    def dedup_key(self) -> str:
        """Return a deduplication key based on component + version + vulnerability IDs."""
        ids_sorted = ",".join(sorted(self.vulnerability_ids))
        group_sorted = ",".join(sorted(self.group))
        return f"{self.component}|{self.version}|{group_sorted}|{ids_sorted}"


class ServiceReport(BaseModel):
    """Vulnerability report for a single service."""

    service: str = Field(description="Service name derived from URL or explicit input")
    url: str = Field(description="BlackDuck dashboard URL")
    vulnerabilities: list[Vulnerability] = Field(default_factory=list)
    error: Optional[str] = Field(default=None, description="Error message if extraction failed")


class ScanResult(BaseModel):
    """Aggregated scan result across all services."""

    generated_at: str = Field(
        default_factory=lambda: datetime.datetime.now(datetime.timezone.utc).isoformat()
    )
    total_services: int = 0
    total_vulnerabilities: int = 0
    services: list[ServiceReport] = Field(default_factory=list)


SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "unknown": 4}


def normalize_severity(raw: str) -> str:
    """Normalize severity strings to standard values."""
    mapping = {
        "critical": "Critical",
        "crit": "Critical",
        "high": "High",
        "medium": "Medium",
        "med": "Medium",
        "moderate": "Medium",
        "low": "Low",
        "info": "Low",
        "informational": "Low",
        "none": "Unknown",
    }
    return mapping.get(raw.strip().lower(), "Unknown")
