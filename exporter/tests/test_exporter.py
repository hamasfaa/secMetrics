from __future__ import annotations

import base64
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest
from prometheus_client import generate_latest

from main import main
from secmetrics.metrics import build_compliance_registry, build_registry
from secmetrics.models import Finding, ReportFormatError, normalize_severity
from secmetrics.parsers import ALL_TOOLS, COMPLIANCE_PARSERS, PARSERS

TRIVY = {
    "SchemaVersion": 2,
    "Results": [
        {
            "Class": "os-pkgs",
            "Vulnerabilities": [
                {
                    "VulnerabilityID": "CVE-1",
                    "Severity": "CRITICAL",
                    "PkgName": "zlib1g",
                    "InstalledVersion": "1.0",
                    "FixedVersion": "1.1",
                }
            ],
        },
        {
            "Class": "lang-pkgs",
            "Vulnerabilities": [
                {"VulnerabilityID": "CVE-2", "Severity": "LOW", "PkgName": "requests"}
            ],
        },
    ],
}
SEMGREP = {
    "results": [
        {
            "check_id": "python.lang.security.eval-detected",
            "path": "/src/legacy.py",
            "start": {"line": 7},
            "extra": {"severity": "WARNING"},
        }
    ]
}
SECRET_VALUE = "nilai-kredensial-asli"
GITLEAKS = [
    {
        "RuleID": "private-key",
        "File": "/src/config.py",
        "StartLine": line,
        "Secret": SECRET_VALUE,
        "Match": f"key={SECRET_VALUE}",
    }
    for line in (3, 9)
]
BENCH = {
    "tests": [
        {
            "id": "1",
            "desc": "Host",
            "results": [
                {"id": "1.1", "result": "PASS"},
                {"id": "1.2", "result": "PASS"},
                {"id": "1.3", "result": "PASS"},
                {"id": "1.4", "result": "WARN"},
                {"id": "1.5", "result": "INFO"},
                {"id": "1.6", "result": "NOTE"},
            ],
        }
    ]
}
REPORTS = {
    "trivy": TRIVY,
    "semgrep": SEMGREP,
    "gitleaks": GITLEAKS,
    "docker-bench": BENCH,
}


@pytest.fixture
def gateway():
    requests = []

    class Handler(BaseHTTPRequestHandler):
        def _record(self):
            body = self.rfile.read(int(self.headers["Content-Length"])).decode()
            requests.append((self.command, self.path, self.headers, body))
            self.send_response(202)
            self.end_headers()

        do_PUT = do_POST = _record

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}", requests
    server.shutdown()
    server.server_close()


def run(tmp_path, gateway_url, tool, content, *extra):
    report = tmp_path / "report.json"
    if content is not None:
        report.write_text(content, encoding="utf-8")
    return main(
        ["--tool", tool, "--input", str(report), "--project", "demo",
         "--gateway", gateway_url, *extra]
    )


def test_trivy_fields():
    os_pkg, library = PARSERS["trivy"](TRIVY, "demo")
    assert (os_pkg.severity, os_pkg.target_type, os_pkg.is_fixable) == ("critical", "os", True)
    assert (library.severity, library.target_type, library.is_fixable) == ("low", "library", False)


def test_semgrep_fields():
    (finding,) = PARSERS["semgrep"](SEMGREP, "demo")
    assert finding.identifier == "eval-detected"
    assert (finding.severity, finding.package, finding.installed_version) == (
        "medium", "legacy.py", "L7",
    )


@pytest.mark.parametrize(
    "raw, expected",
    [("ERROR", "high"), (" Moderate ", "medium"), (None, "unknown"), ("baru", "unknown")],
)
def test_normalize_severity(raw, expected):
    assert normalize_severity(raw) == expected


@pytest.mark.parametrize(
    "tool, clean",
    [("trivy", {"SchemaVersion": 2}), ("semgrep", {"results": []}), ("gitleaks", [])],
)
def test_clean_report_exports_explicit_zero(tool, clean):
    registry = build_registry(PARSERS[tool](clean, "demo"), "demo", tool)
    text = generate_latest(registry).decode()
    zeros = [
        line for line in text.splitlines()
        if line.startswith("secmetrics_vulnerabilities{") and 'severity="critical"' in line
    ]
    assert zeros and all(line.endswith(" 0.0") for line in zeros)


@pytest.mark.parametrize("tool", ALL_TOOLS)
@pytest.mark.parametrize("bad", [{}, "teks", 5])
def test_unknown_format_is_rejected(tool, bad):
    with pytest.raises(ReportFormatError):
        {**PARSERS, **COMPLIANCE_PARSERS}[tool](bad, "demo")


def test_compliance_score_ignores_info_and_note():
    checks = COMPLIANCE_PARSERS["docker-bench"](BENCH, "host")
    registry = build_compliance_registry(checks, "host", "docker-bench", "cis-docker")
    labels = {"project": "host", "tool": "docker-bench", "benchmark": "cis-docker"}
    assert registry.get_sample_value("secmetrics_compliance_score", labels) == 75.0


def test_detail_limit_keeps_worst_but_counts_all():
    findings = [Finding("trivy", "demo", "low", f"L{i}", "os") for i in range(5)]
    findings.append(Finding("trivy", "demo", "critical", "PARAH", "os"))
    registry = build_registry(findings, "demo", "trivy", detail_limit=1)
    details = [
        line for line in generate_latest(registry).decode().splitlines()
        if line.startswith("secmetrics_finding_info{")
    ]
    assert len(details) == 1 and "PARAH" in details[0]
    assert registry.get_sample_value(
        "secmetrics_risk_score", {"project": "demo", "tool": "trivy"}
    ) == 105


@pytest.mark.parametrize("tool", ALL_TOOLS)
def test_success_replaces_group(tmp_path, gateway, tool):
    url, requests = gateway
    assert run(tmp_path, url, tool, json.dumps(REPORTS[tool])) == 0
    ((method, path, _, body),) = requests
    assert method == "PUT"
    assert "/project/demo" in path and f"/tool/{tool}" in path
    assert f'secmetrics_scan_success{{project="demo",tool="{tool}"}} 1.0' in body


def test_secret_value_never_leaves_exporter(tmp_path, gateway, capsys):
    url, requests = gateway
    run(tmp_path, url, "gitleaks", json.dumps(GITLEAKS))
    body = requests[0][3]
    output = capsys.readouterr()
    assert SECRET_VALUE not in body + output.out + output.err
    # Dua secret di file yang sama tetap muncul sebagai dua baris.
    assert body.count("secmetrics_finding_info{") == 2


@pytest.mark.parametrize("tool", ALL_TOOLS)
@pytest.mark.parametrize("content", [None, "", "bukan json", "{}", '{"results": [1]}'])
def test_failed_scan_only_reports_failure(tmp_path, gateway, tool, content):
    url, requests = gateway
    assert run(tmp_path, url, tool, content) == 1
    ((method, _, _, body),) = requests
    assert method == "POST"
    samples = [line for line in body.splitlines() if not line.startswith("#")]
    assert samples == [f'secmetrics_scan_success{{project="demo",tool="{tool}"}} 0.0']


def test_basic_auth_is_sent(tmp_path, gateway):
    url, requests = gateway
    run(tmp_path, url, "trivy", json.dumps(TRIVY),
        "--gateway-user", "ci", "--gateway-password", "pw")
    expected = "Basic " + base64.b64encode(b"ci:pw").decode()
    assert requests[0][2]["Authorization"] == expected


def test_unreachable_gateway_returns_2(tmp_path):
    assert run(tmp_path, "http://127.0.0.1:1", "trivy", json.dumps(TRIVY)) == 2
