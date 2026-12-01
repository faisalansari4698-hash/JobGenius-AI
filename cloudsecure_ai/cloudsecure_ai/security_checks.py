"""Provider-neutral, read-only security checks for normalized resource snapshots."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Iterable, Mapping, Sequence


class Severity(StrEnum):
    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"


@dataclass(frozen=True)
class SecurityResource:
    """Minimal resource metadata and normalized security settings for evaluation.

    ``configuration`` is an adapter-owned mapping of security-relevant settings,
    not a raw Azure SDK object. Adapters should omit secrets and unrelated
    configuration, and only set a security flag to ``False`` when it has been
    successfully checked and found disabled.
    """

    id: str
    name: str
    resource_type: str
    location: str | None = None
    resource_group: str | None = None
    tags: Mapping[str, str] = field(default_factory=dict)
    configuration: Mapping[str, object] = field(default_factory=dict)
    tag_check_applicable: bool = True


@dataclass(frozen=True)
class Finding:
    """A single actionable security result."""

    check_id: str
    title: str
    severity: Severity
    resource_id: str
    resource_name: str
    resource_type: str
    description: str
    remediation: str
    evidence: str
    location: str | None = None


_SEVERITY_ORDER = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
}
_UNRESTRICTED_SOURCES = {"*", "0.0.0.0/0", "::/0", "internet", "any"}
_ELEVATED_ROLES = {
    "owner": Severity.CRITICAL,
    "user access administrator": Severity.HIGH,
    "role based access control administrator": Severity.HIGH,
    "contributor": Severity.MEDIUM,
}
_BROAD_SCOPES = {"management_group", "subscription"}
_SSH_PORTS = {22}
_RDP_PORTS = {3389}


def _as_sequence(value: object) -> Sequence[object]:
    if isinstance(value, (list, tuple)):
        return value
    return ()


def _as_strings(value: object) -> set[str]:
    if isinstance(value, str):
        return {part.strip() for part in value.split(",") if part.strip()}
    if isinstance(value, (list, tuple, set)):
        return {str(part).strip() for part in value if str(part).strip()}
    return set()


def _allows_any_port(value: object) -> bool:
    return bool(_as_strings(value) & {"*", "0-65535", "1-65535"})


def _is_unrestricted(value: object) -> bool:
    return bool({item.casefold() for item in _as_strings(value)} & _UNRESTRICTED_SOURCES)


def _port_is_exposed(port_spec: object, ports: set[int]) -> bool:
    for candidate in _as_strings(port_spec):
        if candidate == "*":
            return True
        try:
            if int(candidate) in ports:
                return True
        except ValueError:
            if "-" not in candidate:
                continue
            start, separator, end = candidate.partition("-")
            if not separator:
                continue
            try:
                if any(int(start) <= port <= int(end) for port in ports):
                    return True
            except ValueError:
                continue
    return False


def _finding(
    resource: SecurityResource,
    *,
    check_id: str,
    title: str,
    severity: Severity,
    description: str,
    remediation: str,
    evidence: str,
) -> Finding:
    return Finding(
        check_id=check_id,
        title=title,
        severity=severity,
        resource_id=resource.id,
        resource_name=resource.name,
        resource_type=resource.resource_type,
        description=description,
        remediation=remediation,
        evidence=evidence,
        location=resource.location,
    )


def _check_storage(resource: SecurityResource) -> list[Finding]:
    config = resource.configuration
    findings: list[Finding] = []
    resource_type = resource.resource_type.casefold()
    is_storage_account = resource_type == "microsoft.storage/storageaccounts"
    is_blob_container = resource_type.endswith("/blobservices/containers")

    if is_storage_account and config.get("allow_blob_public_access") is True:
        findings.append(
            _finding(
                resource,
                check_id="storage-public-access",
                title="Storage account allows public blob access",
                severity=Severity.HIGH,
                description="Anonymous access to blobs is enabled at the storage account.",
                remediation="Disable public blob access on the account and review container-level access.",
                evidence="Account-level public blob access is enabled.",
            )
        )

    if is_storage_account and config.get("supports_https_traffic_only") is False:
        findings.append(
            _finding(
                resource,
                check_id="storage-insecure-transfer",
                title="Secure transfer is not required",
                severity=Severity.HIGH,
                description="The storage account does not require HTTPS for data transfers.",
                remediation="Enable secure transfer required for the storage account.",
                evidence="Secure transfer required is disabled.",
            )
        )

    public_access = str(config.get("container_public_access", "")).casefold()
    if is_blob_container:
        public_access = str(config.get("public_access", public_access)).casefold()
    if (is_storage_account or is_blob_container) and public_access in {"blob", "container"}:
        findings.append(
            _finding(
                resource,
                check_id="storage-public-container",
                title="Storage container permits anonymous access",
                severity=Severity.HIGH,
                description="At least one discovered container permits anonymous data access.",
                remediation="Set container public access to Private and use authorized access paths.",
                evidence="A container has anonymous Blob or Container access enabled.",
            )
        )
    return findings


def _check_network_rules(resource: SecurityResource) -> list[Finding]:
    if "microsoft.network/networksecuritygroups" not in resource.resource_type.casefold():
        return []

    findings: list[Finding] = []
    for rule in _as_sequence(resource.configuration.get("inbound_rules")):
        if not isinstance(rule, Mapping):
            continue
        if str(rule.get("direction", "")).casefold() != "inbound":
            continue
        if str(rule.get("access", "")).casefold() != "allow":
            continue
        sources = rule.get("source_prefixes", rule.get("source_prefix"))
        if not _is_unrestricted(sources):
            continue

        rule_name = str(rule.get("name", "unnamed rule"))
        ports = rule.get("destination_ports", rule.get("destination_port"))
        if _allows_any_port(ports):
            findings.append(
                _finding(
                    resource,
                    check_id="nsg-unrestricted-inbound",
                    title="Network security group allows all inbound ports from the internet",
                    severity=Severity.CRITICAL,
                    description="An allow rule accepts inbound traffic from an unrestricted source on every port.",
                    remediation="Remove or narrow the rule to approved source networks and only required destination ports.",
                    evidence=f"Inbound allow rule '{rule_name}' has an unrestricted source and all ports.",
                )
            )

        exposed_ports = []
        if _port_is_exposed(ports, _SSH_PORTS):
            exposed_ports.append(("SSH", Severity.HIGH))
        if _port_is_exposed(ports, _RDP_PORTS):
            exposed_ports.append(("RDP", Severity.CRITICAL))
        for protocol, severity in exposed_ports:
            findings.append(
                _finding(
                    resource,
                    check_id="nsg-exposed-ssh-rdp",
                    title=f"{protocol} is exposed to unrestricted sources",
                    severity=severity,
                    description=f"An inbound allow rule permits {protocol} from an unrestricted source.",
                    remediation=f"Restrict {protocol} to approved source networks or use a managed bastion/private access path.",
                    evidence=f"Inbound allow rule '{rule_name}' exposes {protocol}.",
                )
            )
    return findings


def _check_resource(resource: SecurityResource) -> list[Finding]:
    config = resource.configuration
    findings = _check_storage(resource)
    findings.extend(_check_network_rules(resource))

    if config.get("diagnostic_logging_enabled") is False:
        findings.append(
            _finding(
                resource,
                check_id="diagnostic-logging-disabled",
                title="Diagnostic logging is disabled",
                severity=Severity.MEDIUM,
                description="Diagnostic settings were checked and no required diagnostic logging is enabled.",
                remediation="Configure diagnostic settings to send relevant logs and metrics to an approved Log Analytics workspace, storage account, or event hub.",
                evidence="The resource has no enabled diagnostic logging configuration.",
            )
        )

    if "microsoft.keyvault/vaults" in resource.resource_type.casefold():
        if str(config.get("network_default_action", "")).casefold() == "allow":
            findings.append(
                _finding(
                    resource,
                    check_id="keyvault-network-access",
                    title="Key Vault allows network access by default",
                    severity=Severity.HIGH,
                    description="The Key Vault network ACL default action allows connections.",
                    remediation="Set the network ACL default action to Deny and explicitly allow trusted networks or private endpoints.",
                    evidence="Key Vault network default action is Allow.",
                )
            )

    for assignment in _as_sequence(config.get("role_assignments")):
        if not isinstance(assignment, Mapping):
            continue
        role = str(assignment.get("role_name", "")).strip()
        scope_level = str(assignment.get("scope_level", "")).casefold()
        severity = _ELEVATED_ROLES.get(role.casefold())
        if severity is None or scope_level not in _BROAD_SCOPES:
            continue
        findings.append(
            _finding(
                resource,
                check_id="excessive-rbac-permissions",
                title=f"Broad-scope {role} role assignment",
                severity=severity,
                description=f"The {role} role is assigned at {scope_level.replace('_', ' ')} scope.",
                remediation="Review the assignment, remove unnecessary access, and prefer least-privilege roles at the narrowest practical scope.",
                evidence=f"{role} is assigned at {scope_level.replace('_', ' ')} scope.",
            )
        )

    if config.get("security_monitoring_enabled") is False:
        findings.append(
            _finding(
                resource,
                check_id="security-monitoring-disabled",
                title="Security monitoring is not enabled",
                severity=Severity.MEDIUM,
                description="The applicable security monitoring configuration was checked and is disabled.",
                remediation="Enable the relevant Azure security monitoring plan and confirm findings are routed to the responsible team.",
                evidence="Security monitoring is disabled for this resource or its parent scope.",
            )
        )

    return findings


def run_security_checks(
    resources: Iterable[SecurityResource],
    *,
    required_tags: Iterable[str] = (),
) -> list[Finding]:
    """Evaluate known security settings and return deterministic, prioritized findings.

    Unknown or uncollected settings are not treated as secure or insecure; the
    adapter must explicitly provide a checked ``False`` value to report disabled
    controls. With no configured required tag names, resources with no tags are
    reported; pass a tag policy to identify missing required keys as well.
    """

    required_tag_names = {tag.casefold() for tag in required_tags}
    findings: list[Finding] = []
    for resource in resources:
        findings.extend(_check_resource(resource))

        present_tags = {tag.casefold() for tag in resource.tags}
        if not resource.tag_check_applicable:
            missing_tags: set[str] = set()
        else:
            missing_tags = required_tag_names - present_tags if required_tag_names else (
                {"any tags"} if not present_tags else set()
            )
        if missing_tags:
            missing = ", ".join(sorted(missing_tags))
            findings.append(
                _finding(
                    resource,
                    check_id="missing-resource-tags",
                    title="Resource is missing required tags",
                    severity=Severity.LOW,
                    description="Resource tags are missing according to the active tag policy.",
                    remediation="Add the required ownership and environment tags defined by your organization.",
                    evidence=f"Missing tags: {missing}.",
                )
            )

    return sorted(
        findings,
        key=lambda item: (
            _SEVERITY_ORDER[item.severity],
            item.resource_id.casefold(),
            item.check_id,
            item.title,
        ),
    )
