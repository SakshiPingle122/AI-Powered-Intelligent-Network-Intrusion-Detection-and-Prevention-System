"""Downloadable PDF Security Assessment Report generator using ReportLab."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import Image, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from config import Config
from database.database import fetch_all, fetch_one


def generate_security_pdf_report(
    output_path: Path | str | None = None,
    *,
    generated_by: str = "admin",
    filters: dict[str, str] | None = None,
    db_path: Path | str | None = None,
) -> Path:
    """Query SQLite logs, threats, alerts, and ML metrics to build a formatted PDF report."""
    Config.ensure_directories()
    if output_path is None:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        pdf_path = Config.GENERATED_REPORTS_DIR / f"ai_ids_ips_report_{stamp}.pdf"
    else:
        pdf_path = Path(output_path)
    pdf_path.parent.mkdir(parents=True, exist_ok=True)

    filters = filters or {}
    where_clauses: list[str] = ["1=1"]
    params: list[Any] = []

    if filters.get("start_date"):
        where_clauses.append("nl.timestamp >= ?")
        params.append(filters["start_date"])
    if filters.get("end_date"):
        where_clauses.append("nl.timestamp <= ?")
        params.append(filters["end_date"] + "T23:59:59Z")
    if filters.get("ip"):
        where_clauses.append("(nl.src_ip LIKE ? OR nl.dst_ip LIKE ?)")
        like_ip = f"%{filters['ip'].strip()}%"
        params.extend([like_ip, like_ip])
    if filters.get("protocol"):
        where_clauses.append("nl.protocol = ?")
        params.append(filters["protocol"])

    where_sql = " AND ".join(where_clauses)

    summary_row = fetch_one(
        f"""
        SELECT
            COUNT(*) AS total_events,
            COALESCE(SUM(CASE WHEN nl.status = 'Normal' THEN 1 ELSE 0 END), 0) AS normal_count,
            COALESCE(SUM(CASE WHEN nl.status = 'Suspicious' THEN 1 ELSE 0 END), 0) AS suspicious_count,
            COALESCE(SUM(CASE WHEN nl.status = 'Malicious' THEN 1 ELSE 0 END), 0) AS malicious_count
        FROM network_logs nl
        WHERE {where_sql}
        """,
        params,
        db_path=db_path,
    ) or {"total_events": 0, "normal_count": 0, "suspicious_count": 0, "malicious_count": 0}

    threats = fetch_all(
        """
        SELECT detected_at, threat_category, severity, src_ip, dst_ip, protocol,
               model_used, confidence_score, traffic_source
        FROM detected_threats
        ORDER BY detected_at DESC, id DESC
        LIMIT 20
        """,
        db_path=db_path,
    )

    alerts_summary = fetch_all(
        """
        SELECT status, COUNT(*) AS cnt
        FROM security_alerts
        GROUP BY status
        """,
        db_path=db_path,
    )

    models = fetch_all(
        """
        SELECT model_name, model_type, dataset_name, accuracy, precision_score,
               recall_score, f1_score, roc_auc, silhouette_score, explained_variance
        FROM model_performance
        WHERE is_active = 1
        ORDER BY id ASC
        """,
        db_path=db_path,
    )

    doc = SimpleDocTemplate(
        str(pdf_path),
        pagesize=A4,
        rightMargin=0.6 * inch,
        leftMargin=0.6 * inch,
        topMargin=0.65 * inch,
        bottomMargin=0.6 * inch,
    )
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "ReportTitle",
        parent=styles["Heading1"],
        fontSize=18,
        textColor=colors.HexColor("#0f172a"),
        spaceAfter=6,
    )
    subtitle_style = ParagraphStyle(
        "ReportSubtitle",
        parent=styles["Normal"],
        fontSize=9.5,
        textColor=colors.HexColor("#475569"),
        spaceAfter=14,
    )
    section_style = ParagraphStyle(
        "SectionHeader",
        parent=styles["Heading2"],
        fontSize=12.5,
        textColor=colors.HexColor("#0369a1"),
        spaceBefore=12,
        spaceAfter=6,
    )

    story: list[Any] = []
    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    story.append(Paragraph("AI-Powered Intrusion Detection & Prevention Report", title_style))
    story.append(
        Paragraph(
            f"Generated: {now_str} | Operator: {generated_by} | System: {Config.APP_SHORT_NAME} v{Config.VERSION}",
            subtitle_style,
        )
    )

    story.append(Paragraph("1. Network Traffic & Threat Summary", section_style))
    summary_data = [
        ["Metric", "Value", "Metric", "Value"],
        [
            "Total Network Events",
            str(summary_row["total_events"]),
            "Normal Flows",
            str(summary_row["normal_count"]),
        ],
        [
            "Suspicious Flows",
            str(summary_row["suspicious_count"]),
            "Malicious Flows",
            str(summary_row["malicious_count"]),
        ],
    ]
    t_sum = Table(summary_data, colWidths=[1.8 * inch, 1.3 * inch, 1.8 * inch, 1.3 * inch])
    t_sum.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 9),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                ("BACKGROUND", (0, 1), (-1, -1), colors.HexColor("#f8fafc")),
                ("PADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    story.append(t_sum)
    story.append(Spacer(1, 10))

    if alerts_summary:
        alert_line = ", ".join(f"{r['status']}: {r['cnt']}" for r in alerts_summary)
        story.append(Paragraph(f"<b>Alert Lifecycle Distribution:</b> {alert_line}", styles["Normal"]))
        story.append(Spacer(1, 8))

    story.append(Paragraph("2. Recent Detected Threats (Top 20)", section_style))
    if threats:
        threat_rows = [["Time (UTC)", "Category", "Severity", "Source IP", "Dest IP", "Model", "Conf."]]
        for t in threats:
            threat_rows.append(
                [
                    str(t["detected_at"])[:19].replace("T", " "),
                    str(t["threat_category"])[:16],
                    str(t["severity"]),
                    str(t["src_ip"]),
                    str(t["dst_ip"]),
                    str(t["model_used"])[:14],
                    f"{float(t['confidence_score']) * 100:.1f}%",
                ]
            )
        t_threats = Table(
            threat_rows,
            colWidths=[1.25 * inch, 1.05 * inch, 0.7 * inch, 1.05 * inch, 1.05 * inch, 0.95 * inch, 0.55 * inch],
        )
        t_threats.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, -1), 7.5),
                    ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
                    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f1f5f9")]),
                    ("PADDING", (0, 0), (-1, -1), 4),
                ]
            )
        )
        story.append(t_threats)
    else:
        story.append(Paragraph("No threat events recorded yet.", styles["Normal"]))
    story.append(Spacer(1, 10))

    story.append(Paragraph("3. Machine Learning Model Evaluation (Actual Test-Split Metrics)", section_style))
    if models:
        model_rows = [["Model", "Type", "Accuracy", "Precision", "Recall", "F1-Score", "ROC-AUC / Extra"]]
        for m in models:
            extra_metric = (
                f"{m['roc_auc']*100:.1f}%"
                if m.get("roc_auc") is not None
                else (
                    f"Sil: {m['silhouette_score']:.3f}"
                    if m.get("silhouette_score") is not None
                    else (f"Var: {m['explained_variance']*100:.1f}%" if m.get("explained_variance") is not None else "N/A")
                )
            )
            model_rows.append(
                [
                    str(m["model_name"]),
                    str(m["model_type"])[:12],
                    f"{m['accuracy']*100:.2f}%" if m.get("accuracy") is not None else "N/A",
                    f"{m['precision_score']*100:.2f}%" if m.get("precision_score") is not None else "N/A",
                    f"{m['recall_score']*100:.2f}%" if m.get("recall_score") is not None else "N/A",
                    f"{m['f1_score']*100:.2f}%" if m.get("f1_score") is not None else "N/A",
                    extra_metric,
                ]
            )
        t_models = Table(
            model_rows,
            colWidths=[1.35 * inch, 0.95 * inch, 0.8 * inch, 0.8 * inch, 0.75 * inch, 0.8 * inch, 1.15 * inch],
        )
        t_models.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0369a1")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, -1), 8),
                    ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
                    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8fafc")]),
                    ("PADDING", (0, 0), (-1, -1), 5),
                ]
            )
        )
        story.append(t_models)
    else:
        story.append(Paragraph("Models have not been trained yet.", styles["Normal"]))

    comp_chart = Config.IMAGES_DIR / "model_comparison.png"
    if comp_chart.exists():
        story.append(Spacer(1, 12))
        story.append(Paragraph("4. Visual Model Comparison", section_style))
        story.append(Image(str(comp_chart), width=6.2 * inch, height=3.1 * inch))

    doc.build(story)
    return pdf_path
