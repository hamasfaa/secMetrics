#!/usr/bin/env bash
# =============================================================================
# demo.sh - skenario demo "sebelum vs sesudah"
# =============================================================================
# Membangun DUA image dari kode aplikasi yang sama:
#
#   demo-api-vulnerable  : base image EOL + dependency usang + jalan sebagai root
#   demo-api-hardened    : base image terkini + dependency mutakhir + non-root
#
# Keduanya di-scan sebagai project TERPISAH, sehingga muncul berdampingan di
# dashboard dan selisihnya bisa dilihat langsung. Ini menjawab pertanyaan yang
# sebenarnya ingin dijawab dashboard keamanan: "apakah tindakan kita berdampak?"
#
# Pemakaian:
#   ./scripts/demo.sh
# =============================================================================

set -euo pipefail
export MSYS_NO_PATHCONV=1
export MSYS2_ARG_CONV_EXCL='*'

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"
mkdir -p reports

log()  { printf '\n\033[1;36m==> %s\033[0m\n' "$*"; }
step() { printf '\033[1;33m    %s\033[0m\n' "$*"; }

scan_image() {
  local project="$1" image="$2" dockerfile="$3"

  step "build ${image}"
  docker build -q -f "app/${dockerfile}" -t "$image" ./app >/dev/null

  step "Trivy scan -> reports/trivy-${project}.json"
  docker compose run --rm trivy image \
    --scanners vuln \
    --format json \
    --output "/reports/trivy-${project}.json" \
    --exit-code 0 \
    --quiet \
    "$image" >/dev/null

  step "push metrik sebagai project=${project}"
  docker compose run --rm exporter \
    --tool trivy \
    --input "/reports/trivy-${project}.json" \
    --project "$project" \
    --gateway http://pushgateway:9091
}

log "1/2  Versi RENTAN (python:3.9-slim-buster, dependency usang, root)"
scan_image "demo-api-vulnerable" "secmetrics/demo-api:vulnerable" "Dockerfile"

log "2/2  Versi HARDENED (python:3.13-slim, dependency mutakhir, non-root)"
scan_image "demo-api-hardened" "secmetrics/demo-api:hardened" "Dockerfile.hardened"

log "Selesai."
cat <<'EOF'

  Bandingkan keduanya di Grafana -> dropdown "Project".

  Atau langsung lewat PromQL di http://localhost:9090/graph :

    sum by (project) (secmetrics_vulnerabilities)
    sum by (project) (secmetrics_risk_score)
    sum by (project, severity) (secmetrics_vulnerabilities)

EOF
