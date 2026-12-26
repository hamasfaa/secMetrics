from __future__ import annotations

from typing import Any

from ..models import Finding, ReportFormatError, normalize_severity, relative_path


def _short_rule_id(check_id: str) -> str:
    return check_id.rsplit(".", 1)[-1] if check_id else "unknown-rule"


def parse(data: Any, project: str) -> list[Finding]:
    if not isinstance(data, dict) or not isinstance(data.get("results"), list):
        raise ReportFormatError("laporan Semgrep tidak punya daftar results")

    findings: list[Finding] = []

    for result in data["results"]:
        extra = result.get("extra") or {}
        path = relative_path(result.get("path", ""))
        line = (result.get("start") or {}).get("line", 0)

        findings.append(
            Finding(
                tool="semgrep",
                project=project,
                severity=normalize_severity(extra.get("severity")),
                identifier=_short_rule_id(result.get("check_id", "")),
                target_type="code",
                package=path,
                installed_version=f"L{line}" if line else "",
                fixed_version="",
            )
        )

    return findings
