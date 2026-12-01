from cloudsecure_ai.dashboard import findings_dataframe, severity_counts
from cloudsecure_ai.security_checks import Finding, Severity


def _finding(
    severity: Severity,
    *,
    resource_id: str = "/subscriptions/sub/resourceGroups/demo/providers/Microsoft.Storage/storageAccounts/store1",
) -> Finding:
    return Finding(
        check_id="storage-public-access",
        title="Storage account allows public blob access",
        severity=severity,
        resource_id=resource_id,
        resource_name="store1",
        resource_type="Microsoft.Storage/storageAccounts",
        description="Anonymous access is enabled.",
        remediation="Disable public blob access.",
        evidence="Public access is enabled.",
        location="westus",
    )


def test_findings_dataframe_has_display_fields_and_does_not_expose_full_resource_id() -> None:
    rows = findings_dataframe([_finding(Severity.HIGH)])

    assert rows.to_dict("records") == [
        {
            "Severity": "High",
            "Finding": "Storage account allows public blob access",
            "Resource": "store1",
            "Resource type": "Microsoft.Storage/storageAccounts",
            "Resource group": "demo",
            "Location": "westus",
            "Check ID": "storage-public-access",
        }
    ]
    assert "resource_id" not in rows.columns
    assert "/subscriptions/" not in rows.to_string()


def test_severity_counts_include_zero_values_in_risk_order() -> None:
    counts = severity_counts([_finding(Severity.HIGH), _finding(Severity.CRITICAL)])

    assert counts.to_dict("records") == [
        {"Severity": "Critical", "Findings": 1},
        {"Severity": "High", "Findings": 1},
        {"Severity": "Medium", "Findings": 0},
        {"Severity": "Low", "Findings": 0},
    ]


def test_empty_findings_create_stable_empty_dataframe_and_counts() -> None:
    assert findings_dataframe([]).empty
    assert list(findings_dataframe([]).columns) == [
        "Severity",
        "Finding",
        "Resource",
        "Resource type",
        "Resource group",
        "Location",
        "Check ID",
    ]
    assert severity_counts([])["Findings"].tolist() == [0, 0, 0, 0]
