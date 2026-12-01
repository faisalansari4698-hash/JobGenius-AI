"""PDF security assessment report generation."""

from __future__ import annotations

from collections import Counter
from io import BytesIO
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    HRFlowable,
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from cloudsecure_ai.scan import ScanResult
from cloudsecure_ai.security_checks import Finding, Severity

_NAVY = colors.HexColor("#14243A")
_MUTED = colors.HexColor("#5D6B7C")
_SEVERITY_COLORS = {
    Severity.CRITICAL: colors.HexColor("#B42318"),
    Severity.HIGH: colors.HexColor("#C75B12"),
    Severity.MEDIUM: colors.HexColor("#946B00"),
    Severity.LOW: colors.HexColor("#147A50"),
}
_SEVERITY_ORDER = (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW)


def _masked_subscription(subscription_id: str) -> str:
    suffix = subscription_id.replace("-", "")[-4:]
    return f"****-****-****-****-****-{suffix}" if suffix else "Redacted"


def _paragraph(text: str, style: ParagraphStyle) -> Paragraph:
    return Paragraph(escape(text), style)


def _styles() -> dict[str, ParagraphStyle]:
    base = getSampleStyleSheet()
    return {
        "title": ParagraphStyle(
            "ReportTitle",
            parent=base["Title"],
            fontName="Helvetica-Bold",
            fontSize=23,
            leading=28,
            textColor=_NAVY,
            alignment=TA_LEFT,
            spaceAfter=5 * mm,
        ),
        "heading": ParagraphStyle(
            "SectionHeading",
            parent=base["Heading2"],
            fontName="Helvetica-Bold",
            fontSize=13,
            leading=17,
            textColor=_NAVY,
            spaceBefore=5 * mm,
            spaceAfter=2 * mm,
        ),
        "body": ParagraphStyle(
            "ReportBody",
            parent=base["BodyText"],
            fontName="Helvetica",
            fontSize=9,
            leading=13,
            textColor=colors.HexColor("#263449"),
            spaceAfter=2 * mm,
        ),
        "small": ParagraphStyle(
            "ReportSmall",
            parent=base["BodyText"],
            fontName="Helvetica",
            fontSize=8,
            leading=11,
            textColor=_MUTED,
            spaceAfter=1 * mm,
        ),
        "finding": ParagraphStyle(
            "FindingTitle",
            parent=base["Heading3"],
            fontName="Helvetica-Bold",
            fontSize=11,
            leading=14,
            textColor=_NAVY,
            spaceBefore=2 * mm,
            spaceAfter=1.5 * mm,
        ),
    }


def _draw_page(canvas: object, document: SimpleDocTemplate) -> None:
    canvas.saveState()
    page_width, page_height = A4
    canvas.setStrokeColor(colors.HexColor("#D7E0EA"))
    canvas.setLineWidth(0.5)
    canvas.line(18 * mm, 15 * mm, page_width - 18 * mm, 15 * mm)
    canvas.setFont("Helvetica", 8)
    canvas.setFillColor(_MUTED)
    canvas.drawString(18 * mm, 10 * mm, "CloudSecure AI  |  Read-only Azure security assessment")
    canvas.drawRightString(page_width - 18 * mm, 10 * mm, f"Page {document.page}")
    canvas.restoreState()


def _summary_table(result: ScanResult) -> Table:
    counts = Counter(finding.severity for finding in result.findings)
    data = [
        ["Resources assessed", "Total findings", "Critical", "High", "Medium", "Low"],
        [
            str(len(result.resources)),
            str(len(result.findings)),
            str(counts.get(Severity.CRITICAL, 0)),
            str(counts.get(Severity.HIGH, 0)),
            str(counts.get(Severity.MEDIUM, 0)),
            str(counts.get(Severity.LOW, 0)),
        ],
    ]
    table = Table(data, colWidths=[30 * mm, 25 * mm, 22 * mm, 22 * mm, 22 * mm, 22 * mm])
    table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), _NAVY),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTNAME", (0, 1), (-1, 1), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
                ("TOPPADDING", (0, 0), (-1, -1), 7),
                ("BACKGROUND", (0, 1), (-1, 1), colors.HexColor("#EFF4F8")),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#D7E0EA")),
            ]
        )
    )
    return table


def _finding_blocks(finding: Finding, styles: dict[str, ParagraphStyle]) -> list[object]:
    severity_style = ParagraphStyle(
        f"Severity-{finding.severity.value}",
        parent=styles["small"],
        textColor=_SEVERITY_COLORS[finding.severity],
        fontName="Helvetica-Bold",
    )
    details = [
        _paragraph(f"{finding.severity.value.upper()}  |  {finding.check_id}", severity_style),
        _paragraph(finding.title, styles["finding"]),
        _paragraph(
            f"Resource: {finding.resource_name}  |  Type: {finding.resource_type}",
            styles["small"],
        ),
    ]
    if finding.location:
        details.append(_paragraph(f"Location: {finding.location}", styles["small"]))
    details.extend(
        [
            _paragraph(f"Description: {finding.description}", styles["body"]),
            _paragraph(f"Evidence: {finding.evidence}", styles["body"]),
            _paragraph(f"Recommended remediation: {finding.remediation}", styles["body"]),
            HRFlowable(width="100%", thickness=0.4, color=colors.HexColor("#D7E0EA")),
            Spacer(1, 2 * mm),
        ]
    )
    return details


def build_assessment_pdf(result: ScanResult) -> bytes:
    """Build a downloadable PDF using only the normalized scan result.

    Full Azure resource IDs and raw resource configuration are intentionally
    omitted. The subscription identifier is masked in the report.
    """

    output = BytesIO()
    document = SimpleDocTemplate(
        output,
        pagesize=A4,
        rightMargin=18 * mm,
        leftMargin=18 * mm,
        topMargin=18 * mm,
        bottomMargin=21 * mm,
        title="CloudSecure AI Azure Security Assessment",
        author="CloudSecure AI",
    )
    styles = _styles()
    story: list[object] = [
        _paragraph("CloudSecure AI", styles["title"]),
        _paragraph("Azure Security Assessment", styles["heading"]),
    ]
    if result.is_demo:
        story.append(
            _paragraph(
                "DEMO DATA — synthetic sample resources and findings. This report does not represent "
                "a scan of a real Azure subscription.",
                ParagraphStyle(
                    "DemoWarning",
                    parent=styles["body"],
                    fontName="Helvetica-Bold",
                    textColor=_SEVERITY_COLORS[Severity.HIGH],
                    backColor=colors.HexColor("#FFF1E8"),
                    borderPadding=7,
                ),
            )
        )
    story.extend([
        _paragraph(
            "Read-only assessment generated "
            f"{result.completed_at.astimezone().strftime('%Y-%m-%d %H:%M %Z')}.",
            styles["body"],
        ),
        _paragraph(f"Subscription: {_masked_subscription(result.subscription_id)}", styles["small"]),
        _paragraph("Scope: Azure resources discovered in the selected subscription.", styles["small"]),
        Spacer(1, 3 * mm),
        _summary_table(result),
        _paragraph("Executive summary", styles["heading"]),
    ])
    if result.findings:
        critical = sum(finding.severity == Severity.CRITICAL for finding in result.findings)
        high = sum(finding.severity == Severity.HIGH for finding in result.findings)
        story.append(
            _paragraph(
                f"The scan identified {len(result.findings)} finding(s), including "
                f"{critical} Critical and {high} High. Review higher-severity items first "
                "and validate remediation plans against your operational requirements.",
                styles["body"],
            )
        )
    else:
        story.append(
            _paragraph(
                "No findings were identified in the controls evaluated during this scan. "
                "This is not a certification that the subscription is secure.",
                styles["body"],
            )
        )

    story.append(_paragraph("Assessment coverage", styles["heading"]))
    story.append(
        _paragraph(
            "Evaluated controls: storage account public-access and secure-transfer settings, "
            "discovered blob-container public ACLs, NSG inbound rules, Key Vault network ACL "
            "default action, and configured resource tag policy.",
            styles["body"],
        )
    )
    story.append(
        _paragraph(
            "Not evaluated by the current live Azure adapter: diagnostic logging, RBAC "
            "assignments, and Defender for Cloud monitoring. These controls require additional "
            "read adapters. An uncollected setting is not reported as passing or failing.",
            styles["body"],
        )
    )
    story.append(
        _paragraph(
            "Findings are rule-based indicators from collected configuration and may require "
            "contextual review. Remediation actions are recommendations only; this tool does "
            "not change Azure resources.",
            styles["small"],
        )
    )

    if result.findings:
        story.append(PageBreak())
        story.append(_paragraph("Findings and remediation", styles["heading"]))
        ordered_findings = sorted(
            result.findings,
            key=lambda finding: (_SEVERITY_ORDER.index(finding.severity), finding.resource_name.casefold()),
        )
        for finding in ordered_findings:
            story.extend(_finding_blocks(finding, styles))

    document.build(story, onFirstPage=_draw_page, onLaterPages=_draw_page)
    return output.getvalue()
