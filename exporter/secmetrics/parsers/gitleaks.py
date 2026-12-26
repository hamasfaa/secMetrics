from __future__ import annotations

from typing import Any

from ..models import Finding, ReportFormatError, relative_path

_RULE_SEVERITY = {
    "aws-access-token": "critical",
    "aws-secret-key": "critical",
    "private-key": "critical",
    "gcp-service-account": "critical",
    "azure-storage-account-key": "critical",
    "github-pat": "critical",
    "github-fine-grained-pat": "critical",
    "stripe-access-token": "critical",
    "jwt": "medium",
    "generic-api-key": "medium",
}
_DEFAULT_SEVERITY = "high"


def parse(data: Any, project: str) -> list[Finding]:
    if data is None:
        return []
    if not isinstance(data, list):
        raise ReportFormatError("laporan Gitleaks bukan sebuah daftar")

    findings: list[Finding] = []

    for leak in data:
        rule_id = leak.get("RuleID", "unknown-rule")
        line = leak.get("StartLine", 0)

        # Field `Secret` dan `Match` dari Gitleaks -- yang berisi nilai
        # kredensial aslinya -- SENGAJA tidak dibaca sama sekali.
        #
        # Mengambilnya akan menyalin secret itu ke Pushgateway, lalu ke TSDB
        # Prometheus (tersimpan 30 hari), lalu ke setiap dashboard Grafana yang
        # menampilkannya -- mengubah alat pendeteksi kebocoran menjadi penyebar
        # kebocoran. Prometheus tidak punya kontrol akses per metrik, jadi tidak
        # ada cara memperbaikinya di hilir.
        #
        # Yang diambil hanya penunjuk lokasi: aturan, file, dan nomor baris.
        findings.append(
            Finding(
                tool="gitleaks",
                project=project,
                severity=_RULE_SEVERITY.get(rule_id, _DEFAULT_SEVERITY),
                identifier=rule_id,
                target_type="secret",
                package=relative_path(leak.get("File", "")),
                installed_version=f"L{line}" if line else "",
                fixed_version="",
            )
        )

    return findings
