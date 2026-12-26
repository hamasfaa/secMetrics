from __future__ import annotations

from typing import Any

from ..models import ComplianceCheck, ReportFormatError

BENCHMARK = "cis-docker"

_KNOWN_STATUSES = ("pass", "warn", "info", "note")


def _normalize_status(raw: str | None) -> str:
    value = (raw or "").strip().lower()
    return value if value in _KNOWN_STATUSES else "info"


def parse(data: Any, project: str) -> list[ComplianceCheck]:
    if not isinstance(data, dict) or not isinstance(data.get("tests"), list):
        raise ReportFormatError("laporan Docker Bench tidak punya daftar tests")

    checks: list[ComplianceCheck] = []

    for section in data["tests"]:
        section_label = f"{section.get('id', '?')} - {section.get('desc', 'Unknown')}"

        for result in section.get("results") or []:
            checks.append(
                ComplianceCheck(
                    tool="docker-bench",
                    project=project,
                    benchmark=BENCHMARK,
                    check_id=str(result.get("id", "?")),
                    status=_normalize_status(result.get("result")),
                    section=section_label,
                )
            )

    # Benchmark selalu menghasilkan kontrol; nol berarti audit terputus.
    if not checks:
        raise ReportFormatError("laporan Docker Bench tidak berisi satu pun kontrol")

    return checks
