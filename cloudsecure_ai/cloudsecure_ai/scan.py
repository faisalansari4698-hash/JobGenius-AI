"""Orchestration for a single read-only Azure security scan."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Iterable

from cloudsecure_ai.azure_configuration import collect_security_resources
from cloudsecure_ai.azure_discovery import discover_resources
from cloudsecure_ai.security_checks import Finding, SecurityResource, run_security_checks


@dataclass(frozen=True)
class ScanResult:
    subscription_id: str
    resources: tuple[SecurityResource, ...]
    findings: tuple[Finding, ...]
    completed_at: datetime
    is_demo: bool = False


def scan_azure(
    subscription_id: str,
    *,
    required_tags: Iterable[str] = (),
) -> ScanResult:
    """Discover and assess one subscription without modifying Azure resources."""

    discovered = discover_resources(subscription_id)
    resources = collect_security_resources(discovered)
    findings = run_security_checks(resources, required_tags=required_tags)
    return ScanResult(
        subscription_id=subscription_id,
        resources=tuple(resources),
        findings=tuple(findings),
        completed_at=datetime.now(timezone.utc),
    )
