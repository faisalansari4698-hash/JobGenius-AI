from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from cloudsecure_ai.report import build_assessment_pdf
from cloudsecure_ai.scan import scan_azure
from cloudsecure_ai.security_checks import Severity


def test_mocked_azure_scan_produces_prioritized_findings_and_pdf() -> None:
    discovery_client = MagicMock()
    discovery_client.resources.list.return_value = [
        SimpleNamespace(
            id="/subscriptions/sub-123/resourceGroups/demo/providers/Microsoft.Storage/storageAccounts/store1",
            name="store1",
            type="Microsoft.Storage/storageAccounts",
            location="westus",
            tags={"owner": "ops"},
            properties={"must_not_be_retained": "sensitive"},
        )
    ]

    configuration_client = MagicMock()
    configuration_client.resources.get_by_id.return_value = SimpleNamespace(
        properties={
            "allowBlobPublicAccess": True,
            "supportsHttpsTrafficOnly": False,
            "connectionString": "must-not-be-retained",
        }
    )

    storage_client = MagicMock()
    storage_client.blob_containers.list.return_value = [
        SimpleNamespace(
            name="public-assets",
            id=None,
            properties=SimpleNamespace(public_access="Container"),
        )
    ]

    discovery_credential = MagicMock()
    configuration_credential = MagicMock()

    with (
        patch(
            "cloudsecure_ai.azure_discovery.AzureCliCredential",
            return_value=discovery_credential,
        ),
        patch(
            "cloudsecure_ai.azure_discovery.ResourceManagementClient",
            return_value=discovery_client,
        ) as discovery_factory,
        patch(
            "cloudsecure_ai.azure_configuration.ResourceManagementClient",
            return_value=configuration_client,
        ),
        patch(
            "cloudsecure_ai.azure_configuration.AzureCliCredential",
            return_value=configuration_credential,
        ),
        patch(
            "cloudsecure_ai.azure_configuration.StorageManagementClient",
            return_value=storage_client,
        ),
    ):
        result = scan_azure("sub-123")

    assert result.subscription_id == "sub-123"
    assert len(result.resources) == 2
    assert {finding.check_id for finding in result.findings} == {
        "storage-public-access",
        "storage-insecure-transfer",
        "storage-public-container",
    }
    assert all(finding.severity == Severity.HIGH for finding in result.findings)
    assert all("must-not-be-retained" not in repr(finding) for finding in result.findings)

    pdf = build_assessment_pdf(result)
    assert pdf.startswith(b"%PDF-")
    assert b"must-not-be-retained" not in pdf
    assert b"/subscriptions/" not in pdf

    discovery_factory.assert_called_once_with(discovery_credential, "sub-123")
    discovery_client.resources.list.assert_called_once_with()
    configuration_client.resources.get_by_id.assert_called_once()
    storage_client.blob_containers.list.assert_called_once()
    discovery_client.close.assert_called_once_with()
    configuration_client.close.assert_called_once_with()
    storage_client.close.assert_called_once_with()
    discovery_credential.close.assert_called_once_with()
    configuration_credential.close.assert_called_once_with()
