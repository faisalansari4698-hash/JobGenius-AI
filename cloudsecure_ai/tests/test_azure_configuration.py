from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from cloudsecure_ai.azure_configuration import collect_security_resources
from cloudsecure_ai.azure_discovery import AzureResource
from cloudsecure_ai.security_checks import run_security_checks


def _azure_resource(resource_type: str, name: str = "sample") -> AzureResource:
    return AzureResource(
        id=f"/subscriptions/sub-123/resourceGroups/demo/providers/{resource_type}/{name}",
        name=name,
        resource_type=resource_type,
        location="westus",
        resource_group="demo",
        tags={"owner": "ops"},
    )


@pytest.mark.parametrize(
    ("resource_type", "properties", "expected"),
    [
        (
            "Microsoft.Storage/storageAccounts",
            {
                "allowBlobPublicAccess": True,
                "supportsHttpsTrafficOnly": False,
                "connectionString": "must-not-be-retained",
            },
            {
                "allow_blob_public_access": True,
                "supports_https_traffic_only": False,
            },
        ),
        (
            "Microsoft.Network/networkSecurityGroups",
            {
                "securityRules": [
                    {
                        "name": "ssh",
                        "direction": "Inbound",
                        "access": "Allow",
                        "sourceAddressPrefix": "*",
                        "destinationPortRange": "22",
                        "protocol": "*",
                    },
                    {
                        "name": "outbound",
                        "direction": "Outbound",
                        "access": "Allow",
                        "sourceAddressPrefix": "*",
                        "destinationPortRange": "*",
                    },
                ]
            },
            {
                "inbound_rules": [
                    {
                        "name": "ssh",
                        "direction": "Inbound",
                        "access": "Allow",
                        "source_prefixes": "*",
                        "destination_ports": "22",
                    }
                ]
            },
        ),
        (
            "Microsoft.KeyVault/vaults",
            {"networkAcls": {"defaultAction": "Deny", "bypass": "AzureServices"}},
            {"network_default_action": "Deny"},
        ),
        (
            "Microsoft.Storage/storageAccounts/blobServices/containers",
            {"publicAccess": "Container", "metadata": {"secret": "not-retained"}},
            {"public_access": "Container"},
        ),
    ],
)
def test_collect_security_resources_normalizes_only_selected_settings(
    resource_type: str,
    properties: dict[str, object],
    expected: dict[str, object],
) -> None:
    resource = _azure_resource(resource_type)
    client = MagicMock()
    client.resources.get_by_id.return_value = SimpleNamespace(properties=properties)
    storage_client = MagicMock()
    storage_client.blob_containers.list.return_value = []
    credential = MagicMock()

    with (
        patch("cloudsecure_ai.azure_configuration.ResourceManagementClient", return_value=client) as factory,
        patch("cloudsecure_ai.azure_configuration.StorageManagementClient", return_value=storage_client),
    ):
        actual = collect_security_resources([resource], credential=credential)

    factory.assert_called_once_with(credential, "sub-123")
    client.resources.get_by_id.assert_called_once()
    client.close.assert_called_once_with()
    credential.close.assert_not_called()
    if resource_type == "Microsoft.Storage/storageAccounts":
        storage_client.close.assert_called_once_with()
    else:
        storage_client.close.assert_not_called()
    assert actual[0].configuration == expected
    assert "must-not-be-retained" not in repr(actual)
    assert "not-retained" not in repr(actual)


def test_unsupported_resource_types_do_not_make_configuration_requests() -> None:
    resources = [_azure_resource("Microsoft.Compute/virtualMachines")]

    with patch("cloudsecure_ai.azure_configuration.ResourceManagementClient") as factory:
        actual = collect_security_resources(resources)

    factory.assert_not_called()
    assert actual[0].configuration == {}


def test_storage_container_list_adds_public_access_findings_without_tag_false_positive() -> None:
    account = _azure_resource("Microsoft.Storage/storageAccounts", "store1")
    arm_client = MagicMock()
    arm_client.resources.get_by_id.return_value = SimpleNamespace(
        properties={"allowBlobPublicAccess": False, "supportsHttpsTrafficOnly": True}
    )
    storage_client = MagicMock()
    storage_client.blob_containers.list.return_value = [
        SimpleNamespace(name="public-images", id=None, properties=SimpleNamespace(public_access="Blob", metadata={"secret": "hidden"})),
        SimpleNamespace(name="private-data", id="/subscriptions/sub-123/resourceGroups/demo/providers/Microsoft.Storage/storageAccounts/store1/blobServices/default/containers/private-data", properties=SimpleNamespace(public_access=None)),
    ]
    credential = MagicMock()

    with (
        patch("cloudsecure_ai.azure_configuration.ResourceManagementClient", return_value=arm_client),
        patch("cloudsecure_ai.azure_configuration.StorageManagementClient", return_value=storage_client),
    ):
        actual = collect_security_resources([account], credential=credential)

    assert len(actual) == 3
    public_container = next(resource for resource in actual if resource.name == "public-images")
    assert public_container.configuration == {"public_access": "Blob"}
    assert not public_container.tag_check_applicable
    assert "hidden" not in repr(actual)
    assert {
        finding.check_id
        for finding in run_security_checks(actual, required_tags=["owner"])
    } == {"storage-public-container"}
    assert storage_client.blob_containers.list.call_args.kwargs == {
        "resource_group_name": "demo",
        "account_name": "store1",
    }
    arm_client.close.assert_called_once_with()
    storage_client.close.assert_called_once_with()
    credential.close.assert_not_called()


def test_collection_requires_resources_from_one_subscription() -> None:
    first = _azure_resource("Microsoft.Storage/storageAccounts")
    second = AzureResource(
        id=first.id.replace("sub-123", "sub-456"),
        name="other",
        resource_type=first.resource_type,
        location=None,
        resource_group="demo",
        tags={},
    )
    credential = MagicMock()

    with patch("cloudsecure_ai.azure_configuration.ResourceManagementClient") as factory:
        with pytest.raises(ValueError, match="one Azure subscription"):
            collect_security_resources([first, second], credential=credential)

    factory.assert_not_called()
    credential.close.assert_not_called()


def test_collection_propagates_arm_errors_and_closes_owned_resources() -> None:
    resource = _azure_resource("Microsoft.Storage/storageAccounts")
    client = MagicMock()
    client.resources.get_by_id.side_effect = RuntimeError("ARM read failed")
    credential = MagicMock()

    with (
        patch("cloudsecure_ai.azure_configuration.AzureCliCredential", return_value=credential),
        patch("cloudsecure_ai.azure_configuration.ResourceManagementClient", return_value=client),
    ):
        with pytest.raises(RuntimeError, match="ARM read failed"):
            collect_security_resources([resource])

    client.close.assert_called_once_with()
    credential.close.assert_called_once_with()
