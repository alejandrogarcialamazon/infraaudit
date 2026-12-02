"""Aceptación temporal sin alterar evidencia, severidad, evaluación ni cobertura."""

from __future__ import annotations

from datetime import datetime

from infraaudit.config import FindingException
from infraaudit.models import AuditReport, ExceptionAnnotation, ExceptionEvaluation


def apply_exceptions(
    report: AuditReport,
    exceptions: list[FindingException],
    at: datetime,
) -> None:
    """Evaluar una vez al finalizar; regenerar un reporte conserva esa instantánea."""
    if at.utcoffset() is None:
        raise ValueError("La evaluación requiere zona horaria")
    report.exceptions = []
    for finding in report.all_findings:
        finding.exceptions = []
    for item in exceptions:
        annotation = ExceptionAnnotation(
            id=item.id,
            owner=item.owner,
            reason=item.reason,
            expires_at=item.expires_at,
            status="active" if at < item.expires_at else "expired",
        )
        matched = []
        for finding in report.all_findings:
            if finding.check != item.check or finding.target != item.target:
                continue
            if (item.finding_id is not None and item.finding_id == finding.finding_id) or (
                item.rule_id is not None and item.rule_id == finding.rule_id
            ):
                finding.exceptions.append(annotation.model_copy())
                matched.append(finding.finding_id)
        report.exceptions.append(
            ExceptionEvaluation(
                **annotation.model_dump(),
                check=item.check,
                target=item.target,
                rule_id=item.rule_id,
                finding_id=item.finding_id,
                matched_findings=sorted(set(matched)),
            )
        )
