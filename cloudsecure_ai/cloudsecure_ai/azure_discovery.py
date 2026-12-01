"""Read-only Azure resource discovery using the user's Azure CLI login."""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Mapping

from azure.core.credentials import TokenCredential
from azure.identity import AzureCliCredential
from azure.mgmt.resource import ResourceManagementClient


@dataclass(frozen=True)
class AzureResource:
    """Security-relevant resource metadata without raw configuration payloads."""

    id: str
    name: str
    resource_type: str
    location: str | None
    resource_group: str | None
    tags: Mapping[str, str]


def _resource_group_from_id(resource_id: str | None) -> str | None:
    if not resource_id:
        return None

    parts = resource_id.strip("/").split("/")
    for index, part in enumerate(parts[:-1]):
        if part.casefold() == "resourcegroups":
            return parts[index + 1]
    return None


def _to_azure_resource(resource: object) -> AzureResource:
    resource_id = getattr(resource, "id", None) or ""
    raw_tags = getattr(resource, "tags", None) or {}
    tags = {str(key): str(value) for key, value in raw_tags.items() if value is not None}

    return AzureResource(
        id=resource_id,
        name=getattr(resource, "name", None) or "",
        resource_type=getattr(resource, "type", None) or "",
        location=getattr(resource, "location", None),
        resource_group=_resource_group_from_id(resource_id),
        tags=tags,
    )


def discover_resources(
    subscription_id: str | None = None,
    *,
    credential: TokenCredential | None = None,
) -> list[AzureResource]:
    """List resource metadata in one subscription using Azure CLI authentication.

    Supply the subscription ID directly or set ``AZURE_SUBSCRIPTION_ID``.
    Any authentication or Azure API errors are allowed to propagate to the
    caller so the dashboard can report the failure rather than imply success.
    """

    selected_subscription = (subscription_id or os.getenv("AZURE_SUBSCRIPTION_ID", "")).strip()
    if not selected_subscription:
        raise ValueError(
            "Provide a subscription_id or set the AZURE_SUBSCRIPTION_ID environment variable."
        )

    owns_credential = credential is None
    active_credential = credential or AzureCliCredential()
    client: ResourceManagementClient | None = None
    try:
        client = ResourceManagementClient(active_credential, selected_subscription)
        return [_to_azure_resource(item) for item in client.resources.list()]
    finally:
        try:
            if client is not None:
                client.close()
        finally:
            if owns_credential:
                active_credential.close()
