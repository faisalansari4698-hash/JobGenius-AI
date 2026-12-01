from unittest.mock import patch

from cloudsecure_ai.azure_discovery import AzureResource
from cloudsecure_ai.scan import scan_azure
from cloudsecure_ai.security_checks import SecurityResource, Severity


def test_scan_azure_discovers_collects_and_evaluates_in_sequence() -> None:
    discovered = [
        AzureResource(
            id="/subscriptions/sub-123/resourceGroups/demo/providers/Microsoft.Storage/storageAccounts/store1",
            name="store1",
            resource_type="Microsoft.Storage/storageAccounts",
            location="westus",
            resource_group="demo",
            tags={},
        )
    ]
    assessed = [
        SecurityResource(
            id=discovered[0].id,
            name="store1",
            resource_type=discovered[0].resource_type,
            location="westus",
            resource_group="demo",
            configuration={"allow_blob_public_access": True},
        )
    ]

    with (
        patch("cloudsecure_ai.scan.discover_resources", return_value=discovered) as discover,
        patch("cloudsecure_ai.scan.collect_security_resources", return_value=assessed) as collect,
    ):
        result = scan_azure("sub-123", required_tags=["owner"])

    discover.assert_called_once_with("sub-123")
    collect.assert_called_once_with(discovered)
    assert result.resources == tuple(assessed)
    assert result.subscription_id == "sub-123"
    assert len(result.findings) == 2
    assert result.findings[0].severity == Severity.HIGH
    assert result.findings[0].location == "westus"
    assert {finding.check_id for finding in result.findings} == {
        "storage-public-access",
        "missing-resource-tags",
    }
