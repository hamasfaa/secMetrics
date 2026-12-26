#!/usr/bin/env bash
# =============================================================================
# scan.sh - orkestrasi satu siklus scan lengkap
# =============================================================================
# Alur: build image -> scan dengan Trivy -> exporter push metrik ke Pushgateway
#
# Semua langkah dijalankan lewat `docker compose run`, bukan `docker run`,
# supaya path bind-mount dan networking ditangani Compose secara konsisten di
# Windows, macOS, dan Linux.
#
# Pemakaian:
#   ./scripts/scan.sh                 # scan semua tool yang tersedia
#   ./scripts/scan.sh trivy           # scan satu tool saja
#
# MEMINDAI APLIKASI LAIN (bukan aplikasi contoh di folder app/):
#
#   PROJECT_NAME=api-pembayaran \
#   SOURCE_DIR=/home/hamas/kerja/api-pembayaran \
#   IMAGE_NAME=ghcr.io/perusahaan/api-pembayaran:1.4.2 \
#   BUILD_CONTEXT= \
#     ./scripts/scan.sh all
#
# Aplikasi TIDAK perlu disalin ke dalam folder project ini. Semua target
# ditentukan lewat environment variable; salin .env.example menjadi .env kalau
# ingin menyimpannya permanen. Lihat .env.example untuk daftar lengkapnya.
# =============================================================================

set -euo pipefail

# -----------------------------------------------------------------------------
# Git Bash di Windows (MSYS) otomatis menerjemahkan argumen yang berbentuk path
# Unix menjadi path Windows. Argumen `/reports/x.json` yang ditujukan untuk
# DALAM container jadi berubah menjadi `C:/Program Files/Git/reports/x.json`,
# dan Trivy gagal menulis output dengan pesan yang membingungkan.
# Dua variabel di bawah mematikan perilaku itu; keduanya diabaikan di Linux
# dan macOS, jadi aman ditulis tanpa syarat.
# -----------------------------------------------------------------------------
export MSYS_NO_PATHCONV=1
export MSYS2_ARG_CONV_EXCL='*'

# Selalu bekerja dari root project, apa pun direktori pemanggilnya.
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

# -----------------------------------------------------------------------------
# Konfigurasi target scan.
#
# Urutan prioritas: environment variable -> file .env -> nilai default di bawah.
# Nilai default menunjuk ke aplikasi contoh, sehingga repo ini tetap bisa
# dijalankan apa adanya tanpa konfigurasi apa pun.
# -----------------------------------------------------------------------------
if [ -f .env ]; then
  # shellcheck disable=SC1091
  set -a; . ./.env; set +a
fi

PROJECT_NAME="${PROJECT_NAME:-demo-api}"
IMAGE_NAME="${IMAGE_NAME:-secmetrics/demo-api:vulnerable}"
SOURCE_DIR="${SOURCE_DIR:-./app}"
# Kosongkan BUILD_CONTEXT untuk memindai image yang sudah ada tanpa membangun
# ulang -- kasus yang paling lazim saat memakai image dari registry.
BUILD_CONTEXT="${BUILD_CONTEXT-./app}"
DOCKERFILE="${DOCKERFILE:-Dockerfile}"

# Mode scan Trivy:
#   image = pindai container image (butuh Dockerfile / image yang sudah ada)
#   fs    = pindai file dependency langsung di SOURCE_DIR (package-lock.json,
#           requirements.txt, go.sum, dsb). Dipakai untuk project yang belum
#           dikontainerkan.
SCAN_MODE="${SCAN_MODE:-image}"

# Ruleset Semgrep, dipisah koma. Default-nya berfokus Python karena aplikasi
# contoh memakai Python. Untuk bahasa lain WAJIB diganti, mis:
#   SEMGREP_CONFIG=p/javascript,p/typescript
#   SEMGREP_CONFIG=p/golang
#   SEMGREP_CONFIG=p/default          (semua bahasa, lebih lambat)
SEMGREP_CONFIG="${SEMGREP_CONFIG:-p/python,p/security-audit,p/owasp-top-ten}"
# Kepatuhan menggambarkan host, bukan aplikasi -- karena itu label project-nya
# berbeda. Lihat penjelasan di run_compliance().
HOST_PROJECT="${HOST_PROJECT:-docker-host}"
REPORT_DIR="reports"

# Compose membaca variabel ini untuk menentukan folder mana yang di-mount ke
# /src pada container Semgrep dan Gitleaks. Inilah yang membuat aplikasi tidak
# perlu berada di dalam folder project ini.
export SECMETRICS_SOURCE_DIR="$SOURCE_DIR"

mkdir -p "$REPORT_DIR"

log() { printf '\n\033[1;36m==> %s\033[0m\n' "$*"; }

# -----------------------------------------------------------------------------
run_trivy() {
  # Mode filesystem: tidak ada image sama sekali. Trivy membaca file lock
  # (package-lock.json, requirements.txt, go.sum, Gemfile.lock, ...) langsung
  # dari source. Cocok untuk project yang belum dikontainerkan, dan jauh lebih
  # cepat karena tidak perlu build.
  if [ "$SCAN_MODE" = "fs" ]; then
    log "Trivy: scan dependency pada filesystem ${SOURCE_DIR}"
    docker compose run --rm trivy filesystem \
      --scanners vuln \
      --format json \
      --output "/reports/trivy-${PROJECT_NAME}.json" \
      --exit-code 0 \
      --quiet \
      /src

    log "Exporter: kirim hasil Trivy ke Pushgateway"
    docker compose run --rm exporter \
      --tool trivy \
      --input "/reports/trivy-${PROJECT_NAME}.json" \
      --project "$PROJECT_NAME" \
      --gateway http://pushgateway:9091
    return
  fi

  if [ -n "$BUILD_CONTEXT" ]; then
    log "Build image target: ${IMAGE_NAME}"
    docker build -f "${BUILD_CONTEXT}/${DOCKERFILE}" -t "$IMAGE_NAME" "$BUILD_CONTEXT"
  else
    log "BUILD_CONTEXT kosong -> memindai image yang sudah ada: ${IMAGE_NAME}"
    # Tarik dari registry kalau belum ada secara lokal. `|| true` supaya image
    # yang memang hanya ada di lokal (hasil build pipeline lain) tidak membuat
    # script gagal hanya karena tidak ditemukan di registry.
    docker image inspect "$IMAGE_NAME" >/dev/null 2>&1 || docker pull "$IMAGE_NAME" || true
  fi

  log "Trivy: scan kerentanan pada ${IMAGE_NAME}"
  # --scanners vuln  : hanya CVE. Secret & misconfig ditangani tool khusus
  #                    (Gitleaks di M4, Docker Bench di M5) supaya tiap tool
  #                    punya tanggung jawab tunggal dan metriknya tidak tumpang
  #                    tindih.
  # --exit-code 0    : jangan gagalkan script kalau ada temuan. Menemukan CVE
  #                    adalah HASIL yang diharapkan di sini, bukan error.
  #                    Kebijakan "gagalkan build kalau ada critical" adalah
  #                    keputusan terpisah dan ditempatkan di policy gate CI.
  # --quiet          : tekan progress bar agar log CI bersih.
  docker compose run --rm trivy image \
    --scanners vuln \
    --format json \
    --output "/reports/trivy-${PROJECT_NAME}.json" \
    --exit-code 0 \
    --quiet \
    "$IMAGE_NAME"

  log "Exporter: kirim hasil Trivy ke Pushgateway"
  docker compose run --rm exporter \
    --tool trivy \
    --input "/reports/trivy-${PROJECT_NAME}.json" \
    --project "$PROJECT_NAME" \
    --gateway http://pushgateway:9091
}

# -----------------------------------------------------------------------------
run_semgrep() {
  log "Semgrep: scan pola berbahaya pada source code"
  # Tiga ruleset komunitas, diunduh dari registry Semgrep:
  #   p/python         - idiom Python yang tidak aman (md5, file permission)
  #   p/security-audit - pola berbahaya lintas bahasa (eval, pickle, shell=True)
  #   p/owasp-top-ten  - dipetakan ke kategori OWASP, berguna untuk laporan
  #
  # p/python saja hanya menemukan 4 dari 8 pola yang sengaja kita tanam --
  # bukti bahwa cakupan ruleset perlu diverifikasi, bukan diasumsikan.
  #
  # Sengaja TIDAK memakai p/secrets: secret scanning adalah tanggung jawab
  # Gitleaks. Satu tool satu peran, supaya metriknya tidak tumpang tindih.
  #
  # `|| true`: Semgrep keluar dengan kode 1 saat menemukan sesuatu. Sama
  # alasannya seperti pada Trivy -- menemukan temuan adalah hasil yang
  # diharapkan di sini, bukan error.
  # Ubah daftar berkoma menjadi rentetan argumen --config.
  CONFIG_ARGS=""
  IFS=',' read -ra _cfgs <<< "$SEMGREP_CONFIG"
  for c in "${_cfgs[@]}"; do
    CONFIG_ARGS="$CONFIG_ARGS --config $(echo "$c" | xargs)"
  done

  # Hapus laporan lama. Karena ada `|| true`, Semgrep yang crash akan membuat
  # laporan kemarin terkirim ulang seolah-olah hasil scan hari ini.
  rm -f "${REPORT_DIR}/semgrep-${PROJECT_NAME}.json"

  # shellcheck disable=SC2086
  docker compose run --rm semgrep semgrep scan \
    $CONFIG_ARGS \
    --json \
    --output "/reports/semgrep-${PROJECT_NAME}.json" \
    --metrics=off \
    --quiet \
    /src || true

  log "Exporter: kirim hasil Semgrep ke Pushgateway"
  docker compose run --rm exporter \
    --tool semgrep \
    --input "/reports/semgrep-${PROJECT_NAME}.json" \
    --project "$PROJECT_NAME" \
    --gateway http://pushgateway:9091
}

# -----------------------------------------------------------------------------
run_gitleaks() {
  log "Gitleaks: scan kredensial yang ikut ter-commit"
  # `dir` memindai direktori apa adanya. Ada juga subcommand `git` yang
  # menelusuri SELURUH riwayat commit -- itu yang sesungguhnya penting, karena
  # secret yang sudah dihapus di commit terbaru tetap bisa diambil dari riwayat.
  # Di sini dipakai `dir` supaya demo tetap berjalan meski folder ini belum
  # dijadikan repo git.
  docker compose run --rm gitleaks dir \
    --report-format json \
    --report-path "/reports/gitleaks-${PROJECT_NAME}.json" \
    --exit-code 0 \
    --no-banner \
    /src

  log "Exporter: kirim hasil Gitleaks ke Pushgateway"
  docker compose run --rm exporter \
    --tool gitleaks \
    --input "/reports/gitleaks-${PROJECT_NAME}.json" \
    --project "$PROJECT_NAME" \
    --gateway http://pushgateway:9091
}

# -----------------------------------------------------------------------------
run_compliance() {
  log "Docker Bench: audit CIS Docker Benchmark pada host"
  # -b : tanpa warna ANSI, supaya log bersih saat dijalankan di CI.
  # -l : file log. Docker Bench otomatis menulis DUA file -- <file> dalam bentuk
  #      teks, dan <file>.json yang kita parse.
  #
  # Catatan: labelnya project="docker-host", BUKAN "demo-api". Skor kepatuhan
  # menggambarkan konfigurasi HOST DOCKER, bukan aplikasi yang berjalan di
  # atasnya. Memberinya label demo-api akan membuat dashboard menyiratkan
  # bahwa aplikasi itu yang gagal audit, padahal yang bermasalah adalah
  # konfigurasi daemon dan host.
  docker compose run --rm docker-bench \
    -b \
    -l "/reports/docker-bench-${HOST_PROJECT}.log"

  log "Exporter: kirim skor kepatuhan ke Pushgateway"
  docker compose run --rm exporter \
    --tool docker-bench \
    --input "/reports/docker-bench-${HOST_PROJECT}.log.json" \
    --project "$HOST_PROJECT" \
    --gateway http://pushgateway:9091
}

# -----------------------------------------------------------------------------
TOOL="${1:-all}"

case "$TOOL" in
  trivy)      run_trivy ;;
  semgrep)    run_semgrep ;;
  gitleaks)   run_gitleaks ;;
  compliance) run_compliance ;;
  all)        run_trivy; run_semgrep; run_gitleaks; run_compliance ;;
  *)          echo "Tool tidak dikenal: $TOOL (pilihan: trivy, semgrep, gitleaks, compliance, all)" >&2; exit 1 ;;
esac

log "Selesai. Cek hasilnya:"
echo "  Pushgateway : http://localhost:9091"
echo "  Prometheus  : http://localhost:9090/graph?g0.expr=secmetrics_vulnerabilities"
echo "  Grafana     : http://localhost:3000"
