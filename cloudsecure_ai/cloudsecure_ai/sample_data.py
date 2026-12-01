"""Synthetic Azure-shaped data for an offline product demonstration."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Iterable

from cloudsecure_ai.scan import ScanResult
from cloudsecure_ai.security_checks import SecurityResource, run_security_checks

_DEMO_SUBSCRIPTION_ID = "00000000-0000-0000-0000-000000000001"


def build_demo_scan(*, required_tags: Iterable[str] = ()) -> ScanResult:
    """Create a deterministic, explicitly synthetic scan without cloud access."""

    resources = (
        SecurityResource(
            id=(
                f"/subscriptions/{_DEMO_SUBSCRIPTION_ID}/resourceGroups/rg-demo-data/"
                "providers/Microsoft.Storage/storageAccounts/storagedemo"
            ),
            name="storagedemo",
            resource_type="Microsoft.Storage/storageAccounts",
            location="eastus",
            resource_group="rg-demo-data",
            tags={"environment": "demo", "owner": "sample-team"},
            configuration={
                "allow_blob_public_access": True,
                "supports_https_traffic_only": False,
            },
        ),
        SecurityResource(
            id=(
                f"/subscriptions/{_DEMO_SUBSCRIPTION_ID}/resourceGroups/rg-demo-data/"
                "providers/Microsoft.Storage/storageAccounts/storagedemo/"
                "blobServices/default/containers/public-assets"
            ),
            name="public-assets",
            resource_type="Microsoft.Storage/storageAccounts/blobServices/containers",
            location="eastus",
            resource_group="rg-demo-data",
            tag_check_applicable=False,
            configuration={"public_access": "Container"},
        ),
        SecurityResource(
            id=(
                f"/subscriptions/{_DEMO_SUBSCRIPTION_ID}/resourceGroups/rg-demo-network/"
                "providers/Microsoft.Network/networkSecurityGroups/nsg-demo-edge"
            ),
            name="nsg-demo-edge",
            resource_type="Microsoft.Network/networkSecurityGroups",
            location="eastus",
            resource_group="rg-demo-network",
            tags={"environment": "demo", "owner": "sample-team"},
            configuration={
                "inbound_rules": [
                    {
                        "name": "allow-rdp-from-anywhere",
                        "direction": "Inbound",
                        "access": "Allow",
                        "source_prefix": "0.0.0.0/0",
                        "destination_port": "3389",
                    },
                    {
                        "name": "allow-ssh-from-office",
                        "direction": "Inbound",
                        "access": "Allow",
                        "source_prefix": "10.20.0.0/16",
                        "destination_port": "22",
                    },
                ]
            },
        ),
        SecurityResource(
            id=(
                f"/subscriptions/{_DEMO_SUBSCRIPTION_ID}/resourceGroups/rg-demo-security/"
                "providers/Microsoft.KeyVault/vaults/kv-demo"
            ),
            name="kv-demo",
            resource_type="Microsoft.KeyVault/vaults",
            location="eastus",
            resource_group="rg-demo-security",
            tags={"environment": "demo"},
            configuration={
                "network_default_action": "Allow",
                "diagnostic_logging_enabled": False,
                "role_assignments": [
                    {"role_name": "Owner", "scope_level": "subscription"}
                ],
                "security_monitoring_enabled": False,
            },
        ),
        SecurityResource(
            id=(
                f"/subscriptions/{_DEMO_SUBSCRIPTION_ID}/resourceGroups/rg-demo-app/"
                "providers/Microsoft.Compute/virtualMachines/vm-demo-worker"
            ),
            name="vm-demo-worker",
            resource_type="Microsoft.Compute/virtualMachines",
            location="eastus",
            resource_group="rg-demo-app",
            tags={},
            configuration={
                "diagnostic_logging_enabled": False,
                "security_monitoring_enabled": False,
            },
        ),
    )
    findings = run_security_checks(resources, required_tags=required_tags)
    return ScanResult(
        subscription_id=_DEMO_SUBSCRIPTION_ID,
        resources=resources,
        findings=tuple(findings),
        completed_at=datetime.now(timezone.utc),
        is_demo=True,
    )
