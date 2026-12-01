from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from cloudsecure_ai.azure_discovery import discover_resources


def test_discover_resources_returns_metadata_and_closes_client() -> None:
    resource = SimpleNamespace(
        id="/subscriptions/sub-123/resourceGroups/demo/providers/Microsoft.Storage/storageAccounts/store1",
        name="store1",
        type="Microsoft.Storage/storageAccounts",
        location="westus",
        tags={"environment": "demo", "unset": None},
        properties={"secret": "must not be exposed"},
    )
    client = MagicMock()
    client.resources.list.return_value = [resource]
    credential = MagicMock()

    with patch("cloudsecure_ai.azure_discovery.ResourceManagementClient", return_value=client) as factory:
        actual = discover_resources("sub-123", credential=credential)

    factory.assert_called_once_with(credential, "sub-123")
    client.resources.list.assert_called_once_with()
    client.close.assert_called_once_with()
    credential.close.assert_not_called()
    assert len(actual) == 1
    assert actual[0].name == "store1"
    assert actual[0].resource_group == "demo"
    assert actual[0].tags == {"environment": "demo"}
    assert not hasattr(actual[0], "properties")


def test_discover_resources_uses_environment_subscription_id(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AZURE_SUBSCRIPTION_ID", "env-sub-123")
    client = MagicMock()
    client.resources.list.return_value = []
    credential = MagicMock()

    with patch("cloudsecure_ai.azure_discovery.ResourceManagementClient", return_value=client) as factory:
        assert discover_resources(credential=credential) == []

    factory.assert_called_once_with(credential, "env-sub-123")
    client.close.assert_called_once_with()


def test_discover_resources_requires_subscription_id(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("AZURE_SUBSCRIPTION_ID", raising=False)

    with patch("cloudsecure_ai.azure_discovery.AzureCliCredential") as credential_factory:
        with pytest.raises(ValueError, match="AZURE_SUBSCRIPTION_ID"):
            discover_resources()

    credential_factory.assert_not_called()


def test_discover_resources_closes_owned_credential() -> None:
    client = MagicMock()
    client.resources.list.return_value = []
    credential = MagicMock()

    with (
        patch("cloudsecure_ai.azure_discovery.AzureCliCredential", return_value=credential),
        patch("cloudsecure_ai.azure_discovery.ResourceManagementClient", return_value=client),
    ):
        discover_resources("sub-123")

    client.close.assert_called_once_with()
    credential.close.assert_called_once_with()


def test_discover_resources_propagates_api_errors_and_closes_clients() -> None:
    client = MagicMock()
    client.resources.list.side_effect = RuntimeError("Azure API unavailable")
    credential = MagicMock()

    with patch("cloudsecure_ai.azure_discovery.ResourceManagementClient", return_value=client):
        with pytest.raises(RuntimeError, match="Azure API unavailable"):
            discover_resources("sub-123", credential=credential)

    client.close.assert_called_once_with()
