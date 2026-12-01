from cloudsecure_ai.security_checks import SecurityResource, Severity, run_security_checks


def _resource(
    resource_type: str,
    configuration: dict[str, object],
    *,
    tags: dict[str, str] | None = None,
) -> SecurityResource:
    return SecurityResource(
        id=f"/subscriptions/sub/resourceGroups/demo/providers/{resource_type}/resource",
        name="resource",
        resource_type=resource_type,
        tags=tags or {},
        configuration=configuration,
    )


def test_storage_checks_public_access_and_insecure_transfer() -> None:
    resource = _resource(
        "Microsoft.Storage/storageAccounts",
        {
            "allow_blob_public_access": True,
            "supports_https_traffic_only": False,
            "container_public_access": "Container",
        },
        tags={"environment": "test"},
    )

    findings = run_security_checks([resource])

    assert {finding.check_id for finding in findings} == {
        "storage-public-access",
        "storage-insecure-transfer",
        "storage-public-container",
    }
    assert all(finding.severity == Severity.HIGH for finding in findings)


def test_blob_container_public_access_is_checked_on_container_resource() -> None:
    resource = _resource(
        "Microsoft.Storage/storageAccounts/blobServices/containers",
        {"public_access": "Blob"},
        tags={"owner": "ops"},
    )

    findings = run_security_checks([resource])

    assert len(findings) == 1
    assert findings[0].check_id == "storage-public-container"


def test_network_rules_flag_unrestricted_all_ports_and_ssh_rdp() -> None:
    resource = _resource(
        "Microsoft.Network/networkSecurityGroups",
        {
            "inbound_rules": [
                {
                    "name": "open-management",
                    "direction": "Inbound",
                    "access": "Allow",
                    "source_prefixes": ["0.0.0.0/0"],
                    "destination_ports": ["22", "3389"],
                },
                {
                    "name": "private-https",
                    "direction": "Inbound",
                    "access": "Allow",
                    "source_prefix": "10.0.0.0/8",
                    "destination_port": "443",
                },
            ]
        },
        tags={"owner": "ops"},
    )

    findings = run_security_checks([resource])

    assert {finding.check_id for finding in findings} == {"nsg-exposed-ssh-rdp"}
    assert {finding.title for finding in findings} == {
        "SSH is exposed to unrestricted sources",
        "RDP is exposed to unrestricted sources",
    }
    assert sorted(finding.severity for finding in findings) == [Severity.CRITICAL, Severity.HIGH]

    all_ports = _resource(
        "Microsoft.Network/networkSecurityGroups",
        {
            "inbound_rules": [
                {
                    "name": "any",
                    "direction": "Inbound",
                    "access": "Allow",
                    "source_prefix": "*",
                    "destination_port": "*",
                }
            ]
        },
        tags={"owner": "ops"},
    )
    all_port_findings = run_security_checks([all_ports])
    assert {finding.check_id for finding in all_port_findings} == {
        "nsg-unrestricted-inbound",
        "nsg-exposed-ssh-rdp",
    }
    assert sum(finding.severity == Severity.CRITICAL for finding in all_port_findings) == 2


def test_checks_diagnostics_key_vault_rbac_monitoring_and_tags() -> None:
    resource = _resource(
        "Microsoft.KeyVault/vaults",
        {
            "diagnostic_logging_enabled": False,
            "network_default_action": "Allow",
            "role_assignments": [
                {"role_name": "Owner", "scope_level": "subscription"},
                {"role_name": "Reader", "scope_level": "subscription"},
                {"role_name": "Contributor", "scope_level": "resource"},
            ],
            "security_monitoring_enabled": False,
        },
    )

    findings = run_security_checks([resource], required_tags=["Environment", "owner"])

    by_id = {finding.check_id: finding for finding in findings}
    assert set(by_id) == {
        "diagnostic-logging-disabled",
        "keyvault-network-access",
        "excessive-rbac-permissions",
        "security-monitoring-disabled",
        "missing-resource-tags",
    }
    assert by_id["excessive-rbac-permissions"].severity == Severity.CRITICAL
    assert by_id["missing-resource-tags"].evidence == "Missing tags: environment, owner."
    assert [finding.severity for finding in findings] == sorted(
        (finding.severity for finding in findings),
        key={Severity.CRITICAL: 0, Severity.HIGH: 1, Severity.MEDIUM: 2, Severity.LOW: 3}.__getitem__,
    )


def test_unknown_configuration_is_not_reported_as_disabled() -> None:
    resource = _resource("Microsoft.Storage/storageAccounts", {}, tags={"owner": "ops"})

    assert run_security_checks([resource]) == []


def test_non_matching_resource_types_do_not_receive_service_specific_findings() -> None:
    resource = _resource(
        "Microsoft.Compute/virtualMachines",
        {
            "allow_blob_public_access": True,
            "supports_https_traffic_only": False,
            "network_default_action": "Allow",
        },
        tags={"owner": "ops"},
    )

    assert run_security_checks([resource]) == []


def test_findings_sort_by_severity_and_never_include_configuration_secrets() -> None:
    resource = _resource(
        "Microsoft.Storage/storageAccounts",
        {
            "allow_blob_public_access": True,
            "connection_string": "sensitive-value",
        },
        tags={"owner": "ops"},
    )

    findings = run_security_checks([resource])

    assert all("sensitive-value" not in repr(finding) for finding in findings)
    assert [finding.severity for finding in findings] == sorted(
        (finding.severity for finding in findings),
        key={Severity.CRITICAL: 0, Severity.HIGH: 1, Severity.MEDIUM: 2, Severity.LOW: 3}.__getitem__,
    )
