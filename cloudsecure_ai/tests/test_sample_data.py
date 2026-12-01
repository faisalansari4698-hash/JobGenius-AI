from cloudsecure_ai.sample_data import build_demo_scan
from cloudsecure_ai.security_checks import Severity


def test_offline_demo_has_synthetic_resources_and_representative_findings() -> None:
    result = build_demo_scan()

    assert result.is_demo
    assert result.subscription_id == "00000000-0000-0000-0000-000000000001"
    assert len(result.resources) == 5
    assert {finding.check_id for finding in result.findings} >= {
        "storage-public-access",
        "storage-insecure-transfer",
        "storage-public-container",
        "nsg-exposed-ssh-rdp",
        "keyvault-network-access",
        "diagnostic-logging-disabled",
        "excessive-rbac-permissions",
        "security-monitoring-disabled",
    }
    assert any(finding.severity == Severity.CRITICAL for finding in result.findings)
    assert any(finding.severity == Severity.HIGH for finding in result.findings)


def test_offline_demo_applies_optional_tag_policy() -> None:
    result = build_demo_scan(required_tags=["owner", "environment"])

    assert any(
        finding.check_id == "missing-resource-tags"
        and finding.resource_name == "vm-demo-worker"
        for finding in result.findings
    )
