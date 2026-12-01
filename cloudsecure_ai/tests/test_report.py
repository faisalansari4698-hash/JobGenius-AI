from datetime import datetime, timezone
from unittest.mock import patch

from cloudsecure_ai.report import build_assessment_pdf
from cloudsecure_ai.scan import ScanResult
from cloudsecure_ai.security_checks import Finding, SecurityResource, Severity


def _result(findings: tuple[Finding, ...] = ()) -> ScanResult:
    resource = SecurityResource(
        id="/subscriptions/12345678-1234-1234-1234-123456789012/resourceGroups/demo/providers/Microsoft.Storage/storageAccounts/store1",
        name="store1",
        resource_type="Microsoft.Storage/storageAccounts",
        location="westus",
        resource_group="demo",
        configuration={"private_secret": "must not appear in report"},
    )
    return ScanResult(
        subscription_id="12345678-1234-1234-1234-123456789012",
        resources=(resource,),
        findings=findings,
        completed_at=datetime(2026, 11, 26, 12, 0, tzinfo=timezone.utc),
    )


def _finding(severity: Severity = Severity.HIGH) -> Finding:
    return Finding(
        check_id="storage-public-access",
        title="Storage account allows public blob access",
        severity=severity,
        resource_id="/subscriptions/12345678-1234-1234-1234-123456789012/resourceGroups/demo/providers/Microsoft.Storage/storageAccounts/store1",
        resource_name="store1",
        resource_type="Microsoft.Storage/storageAccounts",
        description="Anonymous access is enabled for blobs.",
        remediation="Disable public blob access and review container ACLs.",
        evidence="Account-level public blob access is enabled.",
        location="westus",
    )


def test_report_generates_valid_pdf_with_findings() -> None:
    pdf = build_assessment_pdf(_result((_finding(),)))

    assert pdf.startswith(b"%PDF-")
    assert pdf.rstrip().endswith(b"%%EOF")
    assert len(pdf) > 1500


def test_report_generates_valid_pdf_for_zero_findings() -> None:
    pdf = build_assessment_pdf(_result())

    assert pdf.startswith(b"%PDF-")
    assert pdf.rstrip().endswith(b"%%EOF")


def test_report_does_not_embed_raw_subscription_id_or_resource_configuration() -> None:
    full_subscription_id = b"12345678-1234-1234-1234-123456789012"
    secret = b"must not appear in report"

    pdf = build_assessment_pdf(_result((_finding(),)))

    assert full_subscription_id not in pdf
    assert secret not in pdf


def test_demo_report_is_clearly_labeled_as_synthetic() -> None:
    result = _result((_finding(),))
    demo_result = ScanResult(
        subscription_id=result.subscription_id,
        resources=result.resources,
        findings=result.findings,
        completed_at=result.completed_at,
        is_demo=True,
    )

    with patch("cloudsecure_ai.report.SimpleDocTemplate") as document_factory:
        build_assessment_pdf(demo_result)

    story = document_factory.return_value.build.call_args.args[0]
    rendered_content = "\n".join(
        getattr(element, "text", "")
        for element in story
    )
    assert "DEMO DATA" in rendered_content
    assert "does not represent" in rendered_content
