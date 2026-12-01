"""Read-only Azure ARM configuration collection for supported security checks."""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from azure.core.credentials import TokenCredential
from azure.identity import AzureCliCredential
from azure.mgmt.resource import ResourceManagementClient
from azure.mgmt.storage import StorageManagementClient

from cloudsecure_ai.azure_discovery import AzureResource
from cloudsecure_ai.security_checks import SecurityResource

_API_VERSIONS = {
    "microsoft.storage/storageaccounts": "2023-05-01",
    "microsoft.storage/storageaccounts/blobservices/containers": "2023-05-01",
    "microsoft.network/networksecuritygroups": "2024-05-01",
    "microsoft.keyvault/vaults": "2023-07-01",
}


def _read(value: object, *names: str) -> object:
    if isinstance(value, Mapping):
        for name in names:
            if name in value:
                return value[name]
    for name in names:
        candidate = getattr(value, name, None)
        if candidate is not None:
            return candidate
    return None


def _to_text(value: object) -> str | None:
    return value if isinstance(value, str) else None


def _normalize_storage(resource_type: str, properties: object) -> dict[str, object]:
    resource_type = resource_type.casefold()
    if resource_type == "microsoft.storage/storageaccounts":
        config: dict[str, object] = {}
        public_access = _read(properties, "allowBlobPublicAccess", "allow_blob_public_access")
        secure_transfer = _read(properties, "supportsHttpsTrafficOnly", "supports_https_traffic_only")
        if isinstance(public_access, bool):
            config["allow_blob_public_access"] = public_access
        if isinstance(secure_transfer, bool):
            config["supports_https_traffic_only"] = secure_transfer
        return config

    if resource_type == "microsoft.storage/storageaccounts/blobservices/containers":
        public_access = _read(properties, "publicAccess", "public_access")
        public_access_text = _to_text(public_access)
        return {"public_access": public_access_text} if public_access_text is not None else {}

    return {}


def _normalize_nsg(properties: object) -> dict[str, object]:
    rules = _read(properties, "securityRules", "security_rules") or []
    if not isinstance(rules, Sequence) or isinstance(rules, (str, bytes)):
        return {}

    inbound_rules: list[dict[str, object]] = []
    for rule in rules:
        direction = _read(rule, "direction")
        access = _read(rule, "access")
        if not isinstance(direction, str) or not isinstance(access, str):
            continue
        if direction.casefold() != "inbound" or access.casefold() != "allow":
            continue

        source_prefixes = _read(rule, "sourceAddressPrefixes", "source_address_prefixes")
        if source_prefixes is None:
            source_prefixes = _read(rule, "sourceAddressPrefix", "source_address_prefix")
        destination_ports = _read(rule, "destinationPortRanges", "destination_port_ranges")
        if destination_ports is None:
            destination_ports = _read(rule, "destinationPortRange", "destination_port_range")

        normalized_rule: dict[str, object] = {
            "direction": direction,
            "access": access,
        }
        name = _read(rule, "name")
        if isinstance(name, str):
            normalized_rule["name"] = name
        if isinstance(source_prefixes, (str, list, tuple)):
            normalized_rule["source_prefixes"] = source_prefixes
        if isinstance(destination_ports, (str, list, tuple)):
            normalized_rule["destination_ports"] = destination_ports
        inbound_rules.append(normalized_rule)

    return {"inbound_rules": inbound_rules}


def _normalize_key_vault(properties: object) -> dict[str, object]:
    network_acls = _read(properties, "networkAcls", "network_acls")
    default_action = _read(network_acls, "defaultAction", "default_action")
    return (
        {"network_default_action": default_action}
        if isinstance(default_action, str)
        else {}
    )


def _subscription_from_resource_id(resource_id: str) -> str:
    parts = resource_id.strip("/").split("/")
    for index, part in enumerate(parts[:-1]):
        if part.casefold() == "subscriptions":
            return parts[index + 1]
    raise ValueError(f"Azure resource ID does not contain a subscription: {resource_id!r}")


def _normalize_properties(resource: AzureResource, properties: object) -> dict[str, object]:
    resource_type = resource.resource_type.casefold()
    if resource_type in {
        "microsoft.storage/storageaccounts",
        "microsoft.storage/storageaccounts/blobservices/containers",
    }:
        return _normalize_storage(resource_type, properties)
    if resource_type == "microsoft.network/networksecuritygroups":
        return _normalize_nsg(properties)
    if resource_type == "microsoft.keyvault/vaults":
        return _normalize_key_vault(properties)
    return {}


def collect_security_resources(
    resources: Sequence[AzureResource],
    *,
    credential: TokenCredential | None = None,
) -> list[SecurityResource]:
    """Fetch whitelisted resource settings and normalize them for security checks.

    Only explicitly selected properties are copied into the normalized snapshot.
    Unsupported resource types keep their discovered metadata and have an empty
    configuration, so the checks report only controls that were actually read.
    Azure API and authentication failures propagate to the caller.
    """

    targets = [
        resource
        for resource in resources
        if resource.resource_type.casefold() in _API_VERSIONS
    ]
    configurations: dict[str, dict[str, object]] = {}
    discovered_containers: list[SecurityResource] = []
    if targets:
        subscription_ids = {
            _subscription_from_resource_id(resource.id) for resource in targets
        }
        if len(subscription_ids) != 1:
            raise ValueError("Collect one Azure subscription at a time.")
        subscription_id = next(iter(subscription_ids))
        owns_credential = credential is None
        active_credential = credential or AzureCliCredential()
        client: ResourceManagementClient | None = None
        storage_client: StorageManagementClient | None = None
        try:
            client = ResourceManagementClient(active_credential, subscription_id)
            for resource in targets:
                api_version = _API_VERSIONS[resource.resource_type.casefold()]
                arm_resource = client.resources.get_by_id(resource.id, api_version)
                properties = _read(arm_resource, "properties")
                configurations[resource.id.casefold()] = _normalize_properties(
                    resource, properties
                )

            storage_accounts = [
                resource
                for resource in resources
                if resource.resource_type.casefold() == "microsoft.storage/storageaccounts"
            ]
            if storage_accounts:
                storage_client = StorageManagementClient(active_credential, subscription_id)
                known_ids = {resource.id.casefold() for resource in resources}
                for account in storage_accounts:
                    if not account.resource_group:
                        raise ValueError(
                            f"Storage account {account.id!r} has no resource group in its resource ID."
                        )
                    for container in storage_client.blob_containers.list(
                        resource_group_name=account.resource_group,
                        account_name=account.name,
                    ):
                        container_name = getattr(container, "name", None)
                        if not isinstance(container_name, str) or not container_name:
                            continue
                        container_id = getattr(container, "id", None) or (
                            f"{account.id}/blobServices/default/containers/{container_name}"
                        )
                        if container_id.casefold() in known_ids:
                            continue
                        container_properties = _read(container, "properties")
                        public_access = _read(
                            container_properties, "publicAccess", "public_access"
                        )
                        discovered_containers.append(
                            SecurityResource(
                                id=container_id,
                                name=container_name,
                                resource_type="Microsoft.Storage/storageAccounts/blobServices/containers",
                                location=account.location,
                                resource_group=account.resource_group,
                                tag_check_applicable=False,
                                configuration=(
                                    {"public_access": public_access}
                                    if isinstance(public_access, str)
                                    else {}
                                ),
                            )
                        )
                        known_ids.add(container_id.casefold())
        finally:
            try:
                try:
                    if storage_client is not None:
                        storage_client.close()
                finally:
                    if client is not None:
                        client.close()
            finally:
                if owns_credential:
                    active_credential.close()

    normalized_resources = [
        SecurityResource(
            id=resource.id,
            name=resource.name,
            resource_type=resource.resource_type,
            location=resource.location,
            resource_group=resource.resource_group,
            tags=resource.tags,
            configuration=configurations.get(resource.id.casefold(), {}),
        )
        for resource in resources
    ]
    return normalized_resources + discovered_containers
