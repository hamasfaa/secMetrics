# secMetrics — DevSecOps Monitoring & Compliance Dashboard

Menyatukan output dari empat security tool yang formatnya berbeda-beda ke dalam
**satu dashboard Grafana**, lengkap dengan **compliance scoring** otomatis
terhadap CIS Docker Benchmark, **alerting**, dan **scan terjadwal** lewat CI.

Seluruh stack dijalankan dengan satu perintah: `docker compose up -d`.

```
                    Trivy      Semgrep     Gitleaks    Docker Bench
                  (CVE dep)   (pola kode)  (secret)    (CIS Benchmark)
                      │           │           │            │
                      │  JSON     │  JSON     │  JSON      │  JSON
                      └───────────┴─────┬─────┴────────────┘
                                        ▼
                        ┌───────────────────────────────┐
                        │   Exporter Python (sendiri)   │
                        │  parser/  → Finding kanonik   │
                        │  metrics/ → metrik Prometheus │
                        └───────────────┬───────────────┘
                                        │ HTTP push
                                        ▼
                                  Pushgateway  :9091
                                        │ scrape tiap 15s
                                        ▼
                                  Prometheus   :9090
                                   │         │
                     query PromQL  │         │  evaluasi alert rules
                                   ▼         ▼
                              Grafana    Alertmanager :9093
                               :3000            │
                          17 panel dashboard    ▼
                                          Slack / webhook
```

**Status: selesai, seluruh 7 milestone terverifikasi berjalan.**

---

## Daftar isi

- [Masalah yang diselesaikan](#masalah-yang-diselesaikan)
- [Menjalankan](#menjalankan)
- [Memakai untuk aplikasi Anda sendiri](#memakai-untuk-aplikasi-anda-sendiri)
- [Flow untuk tim yang memakai secMetrics](#flow-untuk-tim-yang-memakai-secmetrics)
- [Skenario demo: apakah hardening benar-benar berdampak?](#skenario-demo-apakah-hardening-benar-benar-berdampak)
- [Struktur folder](#struktur-folder)
- [Kenapa tool-tool ini yang dipilih](#kenapa-tool-tool-ini-yang-dipilih)
- [Metrik yang diekspor](#metrik-yang-diekspor)
- [Dashboard & query PromQL](#dashboard--query-promql)
- [Compliance scoring](#compliance-scoring)
- [Alerting](#alerting)
- [Otomasi CI](#otomasi-ci)
- [Threat model](#threat-model)
- [Keputusan desain](#keputusan-desain)
- [Batasan yang diketahui](#batasan-yang-diketahui)
- [Menjalankan di Linux](#menjalankan-di-linux)

---

## Masalah yang diselesaikan

Setiap security tool punya format output sendiri: Trivy JSON, Semgrep JSON,
Gitleaks JSON dengan skema berbeda, Docker Bench teks + JSON. Akibatnya:

- Tidak ada satu tempat untuk melihat postur keamanan secara utuh.
- Tidak ada data historis — hanya "apa yang terjadi saat scan terakhir".
- Tidak bisa menjawab pertanyaan yang sebenarnya penting: *"apakah utang
  keamanan kita membaik atau memburuk?"*

secMetrics menormalkan semua output itu menjadi **metrik Prometheus dengan
skema label yang seragam**, sehingga temuan lintas tool bisa diagregasi,
ditrenkan, dan di-alert.

---

## Menjalankan

```bash
docker compose up -d        # Prometheus, Grafana, Pushgateway, Alertmanager
./scripts/scan.sh all       # jalankan keempat scanner
```

Windows PowerShell: `.\scripts\scan.ps1 -Tool trivy`

| Service      | URL                     | Kredensial        |
|--------------|-------------------------|-------------------|
| Grafana      | http://localhost:3000   | `admin` / `admin` |
| Prometheus   | http://localhost:9090   | —                 |
| Pushgateway  | http://localhost:9091   | —                 |
| Alertmanager | http://localhost:9093   | —                 |

Dashboard ada di Grafana → folder **secMetrics** → *Security Overview*.
Setiap panel punya deskripsi berisi query dan alasan pemilihannya — arahkan
kursor ke ikon **(i)** di pojok panel.

Perintah lain:

```bash
./scripts/scan.sh trivy | semgrep | gitleaks | compliance   # satu tool saja
./scripts/demo.sh                        # demo sebelum vs sesudah hardening
docker compose logs -f alert-sink        # lihat alert yang terkirim
docker compose down                      # hentikan, data tetap tersimpan
docker compose down -v                   # reset total
```

---

## Memakai untuk aplikasi Anda sendiri

**Aplikasi Anda tidak perlu disalin ke dalam folder ini.** Folder `app/` adalah
aplikasi contoh yang sengaja dibuat rentan untuk demo — bukan tempat Anda
menaruh kode. Semua target scan ditentukan lewat environment variable:

```bash
PROJECT_NAME=api-pembayaran \
SOURCE_DIR=/home/hamas/kerja/api-pembayaran \
IMAGE_NAME=ghcr.io/perusahaan/api-pembayaran:1.4.2 \
BUILD_CONTEXT= \
  ./scripts/scan.sh all
```

Atau simpan permanen — salin `.env.example` menjadi `.env` lalu sesuaikan:

```bash
cp .env.example .env
./scripts/scan.sh all
```

PowerShell:

```powershell
.\scripts\scan.ps1 -Tool all `
    -ProjectName api-pembayaran `
    -SourceDir  C:\Users\hamas\Projects\api-pembayaran `
    -ImageName  ghcr.io/perusahaan/api-pembayaran:1.4.2 `
    -BuildContext ""
```

### Variabel yang tersedia

| Variabel | Default | Fungsi |
|---|---|---|
| `PROJECT_NAME` | `demo-api` | Label `project` pada metrik & dropdown dashboard |
| `SOURCE_DIR` | `./app` | Folder source code untuk Semgrep & Gitleaks. Boleh path absolut di luar repo ini |
| `IMAGE_NAME` | `secmetrics/demo-api:vulnerable` | Image yang dipindai Trivy. Boleh dari registry mana pun |
| `BUILD_CONTEXT` | `./app` | Konteks build. **Kosongkan** untuk memindai image yang sudah jadi tanpa membangun ulang |
| `DOCKERFILE` | `Dockerfile` | Nama Dockerfile di dalam `BUILD_CONTEXT` |
| `SCAN_MODE` | `image` | `fs` = pindai file dependency langsung, untuk project tanpa Dockerfile |
| `SEMGREP_CONFIG` | `p/python,…` | **Wajib diganti untuk bahasa selain Python** — `p/javascript,p/typescript`, `p/golang`, `p/default` |
| `HOST_PROJECT` | `docker-host` | Label untuk hasil compliance scan |

### Memantau beberapa aplikasi sekaligus

Label `project` yang berbeda otomatis menjadi baris terpisah — dashboard sudah
menyediakan dropdown **Project** dan tidak perlu diubah sama sekali:

```bash
PROJECT_NAME=api-pembayaran SOURCE_DIR=~/kerja/api-pembayaran \
  IMAGE_NAME=ghcr.io/perusahaan/api-pembayaran:1.4.2 BUILD_CONTEXT= ./scripts/scan.sh all

PROJECT_NAME=portal-admin   SOURCE_DIR=~/kerja/portal-admin \
  IMAGE_NAME=ghcr.io/perusahaan/portal-admin:2.0.1  BUILD_CONTEXT= ./scripts/scan.sh all
```

Lalu bandingkan keduanya:

```promql
sum by (project) (secmetrics_vulnerabilities)
sum by (project) (secmetrics_vulnerabilities_fixable)
```

Contoh nyata — memindai aplikasi yang berada sepenuhnya di luar repo ini
(`C:/tmp/aplikasi-user-lain`) menghasilkan:

```
[trivy/aplikasi-user-lain]    307 temuan | critical=8 high=54 medium=106 low=128
[semgrep/aplikasi-user-lain]    3 temuan | high=2 medium=1
[gitleaks/aplikasi-user-lain]   1 temuan | medium=1
```

### Catatan untuk pemakaian nyata

- **Semgrep** default-nya ruleset Python. Untuk bahasa lain set
  `SEMGREP_CONFIG` — mis. `p/javascript,p/typescript`, `p/golang`, atau
  `p/default` untuk semua bahasa sekaligus. Ruleset yang salah bahasa
  menghasilkan nol temuan, dan nol itu menyesatkan.
- **Project tanpa Dockerfile** pakai `SCAN_MODE=fs`. Trivy akan membaca
  `package-lock.json`, `requirements.txt`, `go.sum`, `Gemfile.lock` langsung
  dari source, tanpa perlu build.
- **Gitleaks** lokal memindai direktori (`dir`). Untuk memindai seluruh riwayat
  commit, jadikan aplikasi Anda repo git lalu ganti ke subcommand `git`.
- **Docker Bench** selalu mengaudit host tempat Docker berjalan, bukan aplikasi
  tertentu — karena itu label project-nya terpisah dan tidak ikut berubah.

---

## Flow untuk tim yang memakai secMetrics

Pembagian yang perlu dipahami sejak awal:

| | Dipasang berapa kali | Di mana |
|---|---|---|
| **Stack secMetrics** | **sekali** untuk seluruh organisasi | satu server yang bisa dijangkau CI |
| **Action `secmetrics-scan`** | sekali **per repo aplikasi** | `.github/workflows/` milik tim masing-masing |

Kode aplikasi tidak pernah berpindah. Yang berpindah hanya **metriknya**.

```
   Repo aplikasi A          Repo aplikasi B          Repo aplikasi C
   (GitHub Actions)         (GitHub Actions)         (GitHub Actions)
         │                        │                        │
         │  scan lalu push metrik (HTTPS + basic auth)     │
         └────────────┬───────────┴────────────┬───────────┘
                      ▼                        ▼
              ┌──────────────────────────────────────┐
              │  Server secMetrics (dipasang sekali) │
              │  Caddy :443  →  Pushgateway          │
              │  Prometheus  →  Grafana, Alertmanager│
              └──────────────────────────────────────┘
```

### Fase 1 — Pasang stack (sekali, oleh tim platform)

```bash
git clone https://github.com/hamasfaa/secMetrics.git
cd secMetrics

export SECMETRICS_CI_USER=ci-runner
export SECMETRICS_CI_PASSWORD_HASH="$(docker run --rm caddy:2.10-alpine \
    caddy hash-password --plaintext 'password-yang-kuat')"

docker compose -f docker-compose.yml -f docker-compose.secure.yml up -d
```

Overlay `docker-compose.secure.yml` menambahkan reverse proxy Caddy dengan basic
auth di depan Pushgateway, **dan menutup port 9091 dari host**.

Ini bukan pelengkap opsional. Pushgateway tidak punya autentikasi bawaan. Begitu
ia dijangkau CI runner dari internet, siapa pun yang menemukan alamatnya bisa:

- **membaca** seluruh daftar kerentanan Anda — peta serangan yang lengkap;
- **menimpa** metrik dengan angka "0 critical" untuk menutupi jejak.

Yang kedua lebih berbahaya: dashboard akan tampak tenang justru saat Anda paling
perlu waspada.

Untuk produksi, ganti `:9092` di [Caddyfile](monitoring/caddy/Caddyfile) dengan
domain sungguhan — Caddy otomatis menerbitkan dan memperbarui sertifikat TLS
Let's Encrypt. Kredensial basic auth lewat HTTP polos sama saja dengan tanpa
autentikasi.

Verifikasi bahwa proteksinya bekerja:

```bash
curl -o /dev/null -w '%{http_code}\n' http://localhost:9092/metrics                  # 401
curl -o /dev/null -w '%{http_code}\n' -u ci-runner:pw http://localhost:9092/metrics  # 200
curl -o /dev/null -w '%{http_code}\n' --max-time 5 http://localhost:9091/metrics     # tertutup
```

**Jangan pernah** mengekspos port 9090 (Prometheus), 9091 (Pushgateway), atau
9093 (Alertmanager) langsung ke internet. Ketiganya tanpa autentikasi.

### Fase 2 — Simpan kredensial di repo aplikasi

*Settings → Secrets and variables → Actions*, pada repo **aplikasi**:

| Secret | Isi |
|---|---|
| `SECMETRICS_PUSHGATEWAY_URL` | `https://secmetrics.perusahaan.com` |
| `SECMETRICS_PUSHGATEWAY_USER` | `ci-runner` |
| `SECMETRICS_PUSHGATEWAY_PASSWORD` | password polos (bukan hash-nya) |

Untuk beberapa repo sekaligus, pakai **organization secret** — satu kali set,
dipakai semua repo, dan rotasinya cukup di satu tempat.

### Fase 3 — Tambahkan action ke pipeline aplikasi

Salin [examples/user-repo-workflow.yml](examples/user-repo-workflow.yml) menjadi
`.github/workflows/security-scan.yml` di repo aplikasi. Bagian intinya hanya ini:

```yaml
- uses: actions/checkout@v4
  with:
    fetch-depth: 0        # WAJIB agar Gitleaks memeriksa seluruh riwayat commit

- run: docker build -t my-app:${{ github.sha }} .

- uses: hamasfaa/secMetrics/.github/actions/secmetrics-scan@main
  with:
    project: my-app
    image: my-app:${{ github.sha }}
    semgrep-config: p/default
    pushgateway-url: ${{ secrets.SECMETRICS_PUSHGATEWAY_URL }}
    pushgateway-user: ${{ secrets.SECMETRICS_PUSHGATEWAY_USER }}
    pushgateway-password: ${{ secrets.SECMETRICS_PUSHGATEWAY_PASSWORD }}
    fail-on-critical: "false"
```

Tim tidak perlu meng-clone secMetrics, menyalin script, atau memindahkan kode ke
mana pun.

#### Parameter action

| Input | Default | Keterangan |
|---|---|---|
| `project` | — (wajib) | Label `project`; jadi dropdown di dashboard |
| `image` | `""` | Image untuk Trivy. Kosongkan bila repo tanpa container |
| `source-dir` | `.` | Direktori untuk Semgrep & Gitleaks |
| `tools` | `trivy,semgrep,gitleaks` | Pilih sebagian bila perlu |
| `semgrep-config` | `p/default` | `p/python`, `p/javascript`, `p/golang`, … |
| `pushgateway-url` | `""` | Kosong = scan tetap jalan, hasil hanya ke log & artifact |
| `fail-on-critical` | `"false"` | `true` = blokir bila ada CRITICAL yang **sudah ada fix**-nya |
| `upload-artifact` | `"true"` | Unggah JSON mentah sebagai artifact |

### Fase 4 — Verifikasi

Setelah workflow pertama jalan, buka Grafana → dropdown **Project** akan berisi
nama project baru itu. Atau lewat PromQL:

```promql
sum by (project) (secmetrics_vulnerabilities)
time() - secmetrics_scan_timestamp_seconds        # harus kecil bila baru scan
```

### Saran urutan adopsi

1. **Minggu 1–2:** `fail-on-critical: "false"`. Kumpulkan data dulu.
2. Sepakati ambang batas berdasarkan angka nyata, bukan tebakan.
3. Baru nyalakan gate-nya.

Menyalakan gate di hari pertama pada aplikasi yang sudah lama berjalan hampir
selalu langsung memerahkan build karena utang keamanan yang menumpuk — dan
reaksi tim yang paling mungkin adalah **mematikan gate-nya**, bukan memperbaiki
temuannya.

### Kalau tidak boleh mengekspos Pushgateway sama sekali

Sebagian organisasi melarang layanan internal dijangkau dari internet. Dua
alternatif:

- **Self-hosted runner** di dalam jaringan Anda. Runner menjangkau Pushgateway
  lewat alamat internal; tidak ada yang perlu dibuka ke luar. Paling aman, dan
  action ini bekerja apa adanya — cukup isi `pushgateway-url` dengan alamat
  internal.
- **Artifact lalu tarik.** Biarkan `pushgateway-url` kosong; action tetap
  mengunggah JSON mentah sebagai artifact. Sebuah job terjadwal di server
  secMetrics mengunduhnya lewat GitHub API lalu menjalankan exporter secara
  lokal. Lebih rumit dan datanya tertunda, tapi nol permukaan masuk.

---

## Skenario demo: apakah hardening benar-benar berdampak?

Jalankan `./scripts/demo.sh`. Script ini membangun **dua image dari kode
aplikasi yang sama**, lalu memindai keduanya sebagai project terpisah:

| | `demo-api-vulnerable` | `demo-api-hardened` |
|---|---|---|
| Base image | `python:3.9-slim-buster` (Debian 10, **EOL**) | `python:3.13-slim` (Debian 13) |
| Dependency | versi 2018–2021 | versi mutakhir |
| User | root | `appuser` (uid 10001) |
| HEALTHCHECK | tidak ada | ada |

### Hasil nyata

| Metrik | Rentan | Hardened | Perubahan |
|---|---:|---:|---|
| Total temuan | 182 | **196** | 🔺 +8 % |
| CVE OS | 125 | **173** | 🔺 +38 % |
| CVE library | 57 | **23** | 🔻 −60 % |
| Skor risiko | 1107 | **988** | 🔻 −11 % |
| **Bisa ditindaklanjuti** | **110** | **23** | 🔻 **−79 %** |

### Kenapa hasilnya berlawanan dengan dugaan — dan kenapa justru ini poinnya

Kalau ukurannya **total temuan**, hardening tampak **memperburuk** keadaan.
Itu kesimpulan yang salah, dan asal-usulnya penting dipahami:

- Debian 13 masih aktif dipelihara, sehingga CVE baru terus **dilaporkan**
  terhadapnya — termasuk yang belum ada patch-nya.
- Debian 10 sudah EOL. Tidak ada lagi yang mengajukan CVE baru terhadapnya.
  Angkanya terlihat lebih rendah **justru karena tidak ada yang memeriksanya
  lagi** — dan itu tanda bahaya, bukan tanda aman.

Yang berubah nyata adalah **beban kerja yang bisa dikerjakan**: dari 110 temuan
yang punya perbaikan tersedia, tinggal 23. Empat temuan critical yang tersisa di
versi hardened semuanya CVE `perl-base` tahun 2026 yang **belum ada patch-nya
dari siapa pun** — tidak ada yang bisa dilakukan hari ini selain memantau.

> **Pelajaran yang dibawa ke desain dashboard:** total temuan mentah adalah KPI
> yang menyesatkan. Karena itu dashboard ini menampilkan panel **"Bisa
> ditindaklanjuti"** sebagai angka absolut, bukan hanya persentase — sebab rasio
> pun ikut menyesatkan saat membandingkan dua sistem (versi hardened punya rasio
> patch *lebih rendah*, tepatnya karena semua yang bisa diperbaiki sudah
> diperbaiki).

Bandingkan sendiri lewat dropdown **Project** di dashboard, atau:

```promql
sum by (project) (secmetrics_vulnerabilities{tool="trivy"})           # total
sum by (project) (secmetrics_vulnerabilities_fixable{tool="trivy"})   # yang nyata
```

### Skenario demo kedua: alert dari ujung ke ujung

```bash
docker compose logs -f alert-sink       # di terminal terpisah

mv app/config.sample.py /tmp/           # "perbaiki" kebocoran secret
./scripts/scan.sh gitleaks              # -> 0 temuan
# tunggu ~1 menit
mv /tmp/config.sample.py app/           # kembalikan
./scripts/scan.sh gitleaks              # -> 2 temuan
```

Log `alert-sink` akan menampilkan siklus penuhnya:

```
=== webhook diterima: receiver=critical status=firing jumlah_alert=1 ===
[FIRING ] SecretExposed | severity=critical category=vulnerability project=demo-api
          2 secret terekspos di project demo-api

=== webhook diterima: receiver=critical status=resolved jumlah_alert=1 ===
[RESOLVED] SecretExposed | severity=critical category=vulnerability project=demo-api
```

`receiver=critical`, bukan `default` — routing berdasarkan severity bekerja.

---

## Struktur folder

```
secMetrics/
├── docker-compose.yml            # seluruh stack
├── docker-compose.secure.yml     # overlay: proxy ber-auth untuk akses dari CI
├── .env.example                  # konfigurasi target scan
├── .gitattributes                # paksa LF, agar script jalan di Linux
├── monitoring/
│   ├── prometheus/
│   │   ├── prometheus.yml        # scrape config + alerting
│   │   └── rules/security.yml    # 8 alert rule
│   ├── alertmanager/
│   │   ├── alertmanager.yml      # routing, grouping, inhibition
│   │   └── alert_sink.py         # penerima webhook, pengganti Slack
│   └── grafana/
│       ├── provisioning/         # data source & loader dashboard
│       └── dashboards/
│           └── secmetrics-overview.json    # 17 panel
├── app/                          # aplikasi contoh, sengaja rentan
│   ├── main.py                   # FastAPI
│   ├── legacy_utils.py           # pola berbahaya, umpan Semgrep
│   ├── config.sample.py          # kredensial palsu, umpan Gitleaks
│   ├── requirements.txt          # versi usang -> CVE library
│   ├── Dockerfile                # base image EOL, jalan sebagai root
│   ├── requirements-hardened.txt # pembanding: versi mutakhir
│   └── Dockerfile.hardened       # pembanding: base terkini, non-root
├── exporter/                     # exporter Python buatan sendiri
│   ├── main.py                   # CLI
│   ├── Dockerfile
│   ├── tests/                    # pytest
│   └── secmetrics/
│       ├── models.py             # Finding & ComplianceCheck  <- inti desain
│       ├── metrics.py            # model -> metrik Prometheus
│       ├── pusher.py             # push ke Pushgateway
│       └── parsers/              # satu modul per scanner
│           ├── trivy.py
│           ├── semgrep.py
│           ├── gitleaks.py
│           └── docker_bench.py
├── scripts/
│   ├── scan.sh                   # orkestrasi (kanonik, dipakai CI)
│   ├── scan.ps1                  # padanan untuk Windows
│   └── demo.sh                   # demo sebelum vs sesudah hardening
├── reports/                      # output scanner (gitignored)
├── examples/
│   └── user-repo-workflow.yml    # template untuk repo aplikasi tim lain
└── .github/
    ├── actions/secmetrics-scan/  # composite action yang dipakai repo lain
    └── workflows/
        ├── tests.yml             # unit test exporter
        ├── security-scan.yml     # scan repo ini sendiri + policy gate
        └── publish-exporter.yml  # terbitkan image exporter ke GHCR
```

---

## Kenapa tool-tool ini yang dipilih

Keempatnya menutup sumber risiko yang berbeda dan **tidak saling menggantikan**:

| Tool | Menjawab | Temuan nyata di project ini |
|---|---|---|
| **Trivy** | Apakah paket yang saya *pakai* punya CVE? | 182 — `zlib1g`, `setuptools`, `requests` |
| **Semgrep** | Apakah kode yang saya *tulis* berbahaya? | 8 — `eval()`, `shell=True`, `pickle.loads` |
| **Gitleaks** | Apakah ada kredensial ter-*commit*? | 2 — GitHub PAT, private key |
| **Docker Bench** | Apakah konfigurasi sesuai *standar*? | 105 kontrol CIS, 23 gagal |

Dependency sempurna tidak menolong kalau kodenya memanggil `eval()` pada input
user; kode sempurna tidak menolong kalau kunci AWS-nya ada di dalam repo; dan
keduanya tidak menolong kalau daemon Docker-nya mendengarkan di TCP tanpa TLS.

**Jumlah temuan bukan ukuran kepentingan.** Trivy menghasilkan 182 temuan,
Gitleaks hanya 2 — tapi skor risiko Gitleaks (200) sudah hampir seperlima Trivy (1107)
hanya dari 2 temuan, karena keduanya critical. Satu private key bocor
lebih mendesak daripada 100 CVE medium di paket OS.

### Kenapa Prometheus + Pushgateway

Prometheus memakai model **pull**: ia mendatangi endpoint `/metrics` setiap
target pada interval tetap. Keuntungannya, ia selalu tahu target mana yang
hidup, dan konfigurasi target terpusat di satu file.

Tapi security scanner adalah **batch job** — Trivy berjalan 40 detik lalu mati.
Prometheus tidak akan sempat men-scrape-nya. **Pushgateway** adalah jawaban
resmi Prometheus untuk kasus ini: penampung yang menerima push dari job berumur
pendek dan menahan nilainya.

**Alternatif yang dipertimbangkan:** menulis file `.prom` lalu dibaca
`node_exporter` lewat textfile collector. Lebih sederhana dan tanpa service
tambahan, tapi mengharuskan exporter berjalan di mesin yang sama dengan
node_exporter — tidak bisa dipakai dari GitHub Actions runner. Karena otomasi CI
adalah tujuan akhir project ini, Pushgateway yang dipilih.

**Harga yang dibayar:** Pushgateway menahan nilai **selamanya**. Kalau scan
berhenti berjalan, angka lama tetap tersaji dan dashboard terlihat segar padahal
basi. Mitigasinya ada tiga lapis: metrik `secmetrics_scan_timestamp_seconds`,
panel "Scan terakhir", dan alert `SecurityScanStale`.

---

## Metrik yang diekspor

### Kerentanan

| Metrik | Label | Kegunaan |
|---|---|---|
| `secmetrics_vulnerabilities` | `project, tool, severity, target_type` | Metrik utama |
| `secmetrics_vulnerabilities_fixable` | `project, tool, severity` | Yang bisa dikerjakan hari ini |
| `secmetrics_risk_score` | `project, tool` | Skor berbobot, untuk tren |
| `secmetrics_scan_timestamp_seconds` | `project, tool` | Deteksi data basi |
| `secmetrics_scan_success` | `project, tool` | Bedakan "aman" dari "scan gagal" |
| `secmetrics_finding_info` | `+ identifier, package, versi` | Detail 50 temuan terparah |
| `secmetrics_severity_weight` | `project, tool, severity` | Pembantu pengurutan (lihat PromQL) |

### Kepatuhan

| Metrik | Label | Kegunaan |
|---|---|---|
| `secmetrics_compliance_score` | `project, tool, benchmark` | Gauge 0–100 |
| `secmetrics_compliance_checks` | `+ section, status` | Breakdown per section |
| `secmetrics_compliance_check_info` | `+ check_id, section` | Daftar kontrol WARN |

Metrik kepatuhan **sengaja terpisah** dari metrik kerentanan. Memaksa keduanya
jadi satu akan mencampur 23 kegagalan kepatuhan dengan 192 kerentanan — dua hal
yang jalur perbaikannya berbeda total.

### Saat scan gagal

Laporan yang hilang, rusak, atau formatnya tidak dikenal **tidak pernah**
dianggap "0 temuan". Exporter hanya mengirim `secmetrics_scan_success = 0` lewat
`POST` (bukan `PUT`), sehingga angka dan timestamp dari scan valid terakhir tetap
utuh. `SecurityScanFailed` menyala, dan `SecurityScanStale` menyusul kalau
dibiarkan.

### Prinsip: tidak ada metrik yang bisa diturunkan dari metrik lain

Setiap metrik di atas membawa informasi yang **tidak bisa dihitung** dari metrik
lain. Yang bisa diturunkan lewat PromQL sengaja tidak diekspor — ia hanya
menambah deret di memori Prometheus tanpa menambah informasi:

```promql
sum(secmetrics_vulnerabilities)                          # total temuan
sum(secmetrics_compliance_checks{status=~"pass|warn"})   # pembagi skor kepatuhan
sum by (status) (secmetrics_compliance_checks)           # total per status
```

### Catatan penamaan

Metrik utama bernama `secmetrics_vulnerabilities`, **bukan** `..._total`.
Konvensi Prometheus memakai akhiran `_total` khusus untuk **counter** (hanya
bisa naik). Angka kita jelas bisa turun setelah dependency diperbaiki, jadi
menamainya `_total` akan menyesatkan siapa pun yang membaca dashboard ini.

---

## Dashboard & query PromQL

**1. Angka per severity**

```promql
sum(secmetrics_vulnerabilities{severity="critical"})
```

`sum()` tanpa `by` meruntuhkan seluruh label jadi satu angka. Inilah yang
membuat dashboard tetap benar saat tool baru ditambahkan — temuan Semgrep dan
Gitleaks otomatis ikut terjumlah **tanpa satu pun panel diubah**.

**2. Tren dari waktu ke waktu**

```promql
sum by (severity) (secmetrics_vulnerabilities)
```

Garisnya berbentuk tangga (`stepAfter`), bukan kurva halus — nilai hanya berubah
saat scan dijalankan, dan kurva halus akan menyiratkan perubahan bertahap yang
tidak pernah terjadi.

**3. Asal temuan**

```promql
sum by (target_type) (secmetrics_vulnerabilities)
```

Menjawab *siapa yang harus mengerjakan*, bukan *berapa banyak*:

| `target_type` | Cara memperbaiki |
|---|---|
| `os` | Ganti base image — satu perubahan menghapus ratusan temuan |
| `library` | Naikkan versi di `requirements.txt`, satu per satu |
| `code` | Tulis ulang kodenya; tidak ada versi yang bisa dinaikkan |
| `secret` | **Rotasi kredensialnya.** Menghapus barisnya tidak cukup |

**4. Deteksi data basi**

```promql
time() - max(secmetrics_scan_timestamp_seconds)
```

Panel ini yang membedakan **"aman"** dari **"tidak ada yang memeriksa"**.

**5. Tabel temuan, diurutkan menurut keparahan**

```promql
secmetrics_finding_info
  * on (project, tool, severity) group_left() secmetrics_severity_weight
```

Bagian PromQL paling menarik di project ini. Masalahnya: bagi Prometheus,
`severity="critical"` hanyalah teks — tidak "lebih besar" dari `"low"`, sehingga
tabel tidak bisa diurutkan menurut keparahan.

Solusinya **vector matching**: kalikan metrik detail (nilainya selalu `1`) dengan
metrik bobot severity.

- `on (project, tool, severity)` — cocokkan hanya lewat tiga label ini; label
  lain (`identifier`, `package`, …) diabaikan saat pencocokan.
- `group_left()` — sisi kiri adalah sisi **"banyak"**. Ada ratusan temuan tapi
  hanya lima nilai bobot, jadi ini pencocokan many-to-one. Tanpa `group_left`,
  Prometheus menolak dengan *"many-to-many matching not allowed"*.

Hasilnya deret yang sama persis, tapi nilainya kini berupa angka bobot — dan
Grafana bisa mengurutkannya secara numerik.

---

## Compliance scoring

Docker Bench for Security mengaudit host terhadap **CIS Docker Benchmark**.
Perbedaannya dari tiga scanner lain bersifat mendasar: mereka mencari
**kerentanan** (sesuatu yang rusak), Docker Bench memeriksa **kepatuhan**
(apakah konfigurasi sesuai standar). Sistem bisa nol CVE tapi tetap gagal audit.

Hasil pada mesin pengembangan: **105 kontrol** — 37 PASS, 23 WARN, 36 INFO,
9 NOTE.

### Rumus skor

```
skor = 100 × pass / (pass + warn)   →   100 × 37 / 60  =  61,7 %
```

Docker Bench punya skor bawaannya sendiri (+1 tiap PASS, −1 tiap WARN) yang di
sini menghasilkan angka **12**. Angka itu sengaja diabaikan karena:

1. **Tidak berbatas** — bisa negatif, tidak punya nilai maksimum, jadi tidak
   bisa jadi gauge 0–100 maupun dibandingkan antar-sistem.
2. **Tidak bisa ditafsirkan** — "12" tidak menjawab pertanyaan auditor: *berapa
   persen kontrol yang lulus?*
3. **Tidak stabil** — menambah kontrol baru ke benchmark mengubah skor meski
   konfigurasi sistem tidak berubah sama sekali.

**INFO dan NOTE dikeluarkan dari pembagi.** Docker Bench memakainya untuk kontrol
yang tidak bisa diputuskan otomatis (mis. *"pastikan image dipindai berkala"* —
ia tidak tahu apakah itu dilakukan). Menghitungnya sebagai kegagalan akan
menghukum sistem atas hal yang belum tentu salah, dan membuat skor mustahil
mencapai 100 betapa pun rapinya konfigurasi.

Label `project` untuk compliance adalah **`docker-host`**, bukan `demo-api` —
skor ini menggambarkan konfigurasi host Docker, bukan aplikasi di atasnya.

---

## Alerting

Pembagian tugas yang sering disalahpahami: **Prometheus** memutuskan sebuah
alert *menyala* (mengevaluasi PromQL); **Alertmanager** memutuskan alert itu
*dikirim ke mana*, digabung dengan apa, dan kapan boleh diulang. Prometheus
tidak tahu apa itu Slack; Alertmanager tidak tahu apa itu PromQL.

| Alert | `for` | Kenapa durasinya segitu |
|---|---|---|
| `SecretExposed` | **0m** | Kebocoran, bukan risiko — tanpa peredam sama sekali |
| `CriticalVulnerabilityPresent` | 10m | Beri ruang bagi scan perbaikan masuk dulu |
| `NewCriticalVulnerability` | 0m | Regresi — periksa selagi penyebabnya mudah dilacak |
| `RiskScoreSpike` | 15m | Menangkap tren, bukan lonjakan |
| `SecurityScanStale` | 30m | Pipeline mati = dashboard buta |
| `SecurityScanFailed` | 5m | Biasanya format output scanner berubah |
| `PushgatewayDown` | 5m | Semua metrik keamanan lewat sini |
| `ComplianceScoreBelowTarget` | 15m | Target kepatuhan |

Alert paling berharga adalah **`NewCriticalVulnerability`**, karena mendeteksi
**perubahan**, bukan keadaan:

```promql
sum by (project) (secmetrics_vulnerabilities{severity="critical"})
- sum by (project) (secmetrics_vulnerabilities{severity="critical"} offset 1h)
> 0
```

Angka critical yang stabil di 2 kemungkinan sudah diketahui dan diterima sebagai
risiko. Angka yang naik dari 2 ke 5 berarti ada perubahan baru yang memperburuk
keadaan — dan itu perlu diperiksa sekarang, selagi penyebabnya masih mudah
dilacak ke satu commit.

### Tiga mekanisme Alertmanager yang dipakai

**Grouping** — alert dengan `alertname` + `project` sama digabung jadi satu
notifikasi. Tanpa ini, satu base image bermasalah bisa memicu puluhan notifikasi
sekaligus, dan semua orang akan mematikan notifikasinya.

**Routing per severity** — `severity="critical"` masuk jalur sendiri dengan
`group_wait: 5s` dan `repeat_interval: 1h`; sisanya 30s / 12h. Inilah alasan
memakai Alertmanager alih-alih webhook biasa.

**Inhibition** — membungkam alert yang merupakan *akibat* dari alert lain yang
lebih mendasar:

```yaml
- source_matchers: [alertname = "SecurityScanFailed"]
  target_matchers: [category = "vulnerability"]
  equal: ["project"]
```

Kalau scan gagal, angka kerentanan sudah tidak bisa dipercaya — mengirim alert
"2 kerentanan critical" dari data basi hanya menyesatkan. Prinsipnya: **beri
tahu sebab, bukan akibat**.

### Mengganti ke Slack

Ganti `webhook_configs` dengan `slack_configs` di
[alertmanager.yml](monitoring/alertmanager/alertmanager.yml) (contohnya sudah
ada dalam bentuk komentar). Gunakan **`api_url_file`, bukan `api_url`** —
menulis URL webhook Slack langsung di file config berarti menyimpan kredensial
di dalam repo, persis jenis kesalahan yang Gitleaks di project ini bertugas
menemukan.

---

## Otomasi CI

[.github/workflows/security-scan.yml](.github/workflows/security-scan.yml)
menjalankan keempat scanner pada setiap push, pull request, dan **setiap hari
pukul 02:00 UTC**.

Scan terjadwal itu wajib, bukan pelengkap: kerentanan baru diumumkan setiap hari
pada kode yang **tidak berubah sama sekali**. Dependency yang aman hari ini bisa
punya CVE critical besok. Pipeline yang hanya berjalan saat ada commit buta
terhadap seluruh kelas risiko ini.

**`policy-gate` adalah job terpisah dari `scan`.** Memindai dan memblokir adalah
dua keputusan berbeda. Job `scan` selalu mengumpulkan data apa pun hasilnya,
sehingga dashboard tetap terisi. Menggabungkan keduanya berarti setiap kegagalan
kebijakan ikut menghapus datanya — persis saat data itu paling dibutuhkan.

**Gate memakai `--ignore-unfixed`.** Hanya memblokir kerentanan critical yang
sudah ada perbaikannya. Memblokir kerentanan tanpa patch hanya menghentikan
rilis tanpa memberi jalan keluar, dan kebijakan seperti itu pasti akan
di-*bypass* oleh siapa pun yang sedang dikejar tenggat.

**Gitleaks di CI memakai subcommand `git`** (bukan `dir`) dengan
`fetch-depth: 0`, sehingga menelusuri **seluruh riwayat commit**. Secret yang
sudah dihapus di commit terbaru tetap bisa diambil dari riwayat — dan itu justru
kasus paling berbahaya, karena orang mengira sudah aman setelah menghapusnya.

Langkah push metrik dikondisikan pada secret `PUSHGATEWAY_URL`. Kalau tidak
diset, langkah itu dilewati dan workflow tetap hijau.

---

## Threat model

### Aset yang dilindungi

Source code aplikasi, container image yang dirilis, kredensial yang dipakai
aplikasi, dan konfigurasi host Docker.

### Ancaman yang ditangani sistem ini

| Ancaman | Ditangani oleh |
|---|---|
| Penyerang mengeksploitasi CVE pada dependency/base image | Trivy + alert critical |
| Kode sendiri mengandung injeksi (`eval`, SQL, `shell=True`) | Semgrep |
| Kredensial bocor lewat repo lalu dipakai penyerang | Gitleaks + alert `SecretExposed` |
| Konfigurasi host lemah (daemon tanpa TLS, container root) | Docker Bench |
| Utang keamanan menumpuk tanpa disadari | Tren + `NewCriticalVulnerability` |
| Pipeline keamanan mati diam-diam | `scan_timestamp` + `SecurityScanStale` |

### Ancaman yang **tidak** ditangani

Penting disebutkan supaya tidak menimbulkan rasa aman yang keliru:

- **Serangan saat runtime.** Tidak ada IDS, eBPF monitoring, atau deteksi
  anomali. Sistem ini melihat *artefak*, bukan *perilaku*.
- **Supply chain attack.** Tidak ada SBOM bertanda tangan, tidak ada verifikasi
  provenance (Sigstore/SLSA). Kalau paket upstream disusupi tapi belum ada
  CVE-nya, Trivy tidak akan tahu.
- **Kelemahan logika aplikasi.** SAST menemukan pola berbahaya, bukan logika
  otorisasi yang salah. Tidak ada DAST maupun pengujian penetrasi.
- **Ancaman orang dalam** dan penyalahgunaan kredensial yang sah.
- **Serangan jaringan** terhadap aplikasi maupun host.

### Permukaan serangan secMetrics itu sendiri

Sistem monitoring keamanan adalah target bernilai tinggi — ia memuat peta
lengkap kelemahan Anda. Untuk lingkungan demo lokal ini dapat diterima; untuk
produksi **wajib** diperbaiki:

| Masalah | Risiko | Perbaikan untuk produksi |
|---|---|---|
| Grafana `admin`/`admin` di compose file | Akses penuh ke data kerentanan | Secret manager, SSO/OAuth |
| Prometheus & Pushgateway tanpa autentikasi | Siapa pun di jaringan bisa **membaca** daftar kelemahan Anda | Reverse proxy + autentikasi, jangan ekspos port |
| Pushgateway menerima push dari siapa saja | Penyerang bisa **memalsukan** metrik "0 critical" untuk menutupi jejak | Autentikasi pada Pushgateway, jaringan terisolasi |
| `docker.sock` di-mount ke Trivy & Docker Bench | Setara akses root pada host | Di CI, pindai tarball `docker save` alih-alih memakai socket |
| Ruleset Semgrep & DB Trivy diunduh dari internet | Supply chain scanner-nya sendiri | Mirror internal, versi di-pin (sudah dilakukan untuk image) |
| `reports/` memuat detail kerentanan | Peta serangan bila bocor | Sudah masuk `.gitignore`; jangan diunggah ke tempat publik |

### Satu aturan mutlak yang sudah diterapkan

**Nilai secret tidak pernah masuk ke metrik.** Gitleaks melaporkan field `Secret`
dan `Match` berisi kredensial aslinya;
[parser kita](exporter/secmetrics/parsers/gitleaks.py) sengaja tidak
mengambilnya.

Kalau diambil, secret itu akan tersalin ke Pushgateway → TSDB Prometheus
(tersimpan 30 hari) → setiap dashboard Grafana yang menampilkannya. Alat
pendeteksi kebocoran berubah menjadi **penyebar kebocoran**, dan Prometheus
tidak punya kontrol akses per metrik untuk memperbaikinya di hilir.

Yang diekspor hanya nama aturan, path file, dan nomor baris — cukup untuk memperbaiki, tanpa pernah menyalin kredensialnya.
Verifikasi:

```bash
curl -s http://localhost:9091/metrics | grep -c "ghp_\|sk_live_\|BEGIN RSA"   # -> 0
```

---

## Keputusan desain

**1. Satu bentuk kanonik `Finding` untuk semua scanner.**
[models.py](exporter/secmetrics/models.py) mendefinisikan satu dataclass; setiap
parser menerjemahkan format asalnya ke sana. Konsekuensinya: menambah scanner
baru = menulis **satu file parser**, tanpa menyentuh kode metrik atau dashboard.
Terbukti saat Semgrep dan Gitleaks ditambahkan — angka di panel `Critical` naik
dari 2 ke 4 tanpa satu pun query diubah.

**2. `ComplianceCheck` sengaja dipisah dari `Finding`.** Pengecualian dari
prinsip di atas, dan disengaja: `Finding` menjawab *"apa yang rusak?"* dan punya
severity; `ComplianceCheck` menjawab *"apakah konfigurasi sesuai standar?"* dan
hanya punya lulus/tidak.

**3. Inisialisasi nol yang eksplisit.** Kalau tidak ada temuan critical, tanpa
inisialisasi nol deret itu tidak akan ada, dan Grafana menampilkan **"No data"**
— yang secara visual mudah disalahartikan sebagai "monitoring rusak" alih-alih
"aman". Membedakan *nol temuan* dari *tidak ada data* itu krusial.

**4. Cardinality dibatasi 50 temuan detail.** Setiap kombinasi label unik = satu
deret di memori Prometheus. Image dengan 800 CVE = 800 deret yang terus
menumpuk — penyebab klasik Prometheus kehabisan RAM. Angka agregat tetap
menghitung **semua** temuan; yang dibatasi hanya daftar rinciannya.

**5. Grouping key Pushgateway `{project, tool}`.** Satu push mengganti seluruh
isi grup. Kalau grouping key hanya `{job}`, scan Gitleaks akan menghapus hasil
Trivy beberapa detik setelahnya — tanpa error apa pun.

**6. `honor_labels: true` pada scrape Pushgateway.** Tanpa ini, Prometheus
menimpa label `job` kita dengan `"pushgateway"`, sehingga semua tool tampak
berasal dari satu sumber. Kegagalan senyap — tidak ada error, hanya label yang
"salah sendiri".

**7. Semua konfigurasi sebagai kode.** Data source dan dashboard Grafana
di-provision dari file, dengan `allowUiUpdates: false`. Dashboard yang dibuat
lewat UI hidup di database internal Grafana — tidak ter-review, tidak
ter-versioning, hilang saat volume dihapus.

---

## Batasan yang diketahui

Disebutkan sendiri, bukan disembunyikan:

1. **Workflow terbukti di repo ini, belum di repo tim lain.** Run pertama di
   GitHub mengungkap dua masalah yang tidak terlihat lokal: Docker CLI di image
   Docker Bench terlalu tua untuk daemon di runner, dan image exporter ikut
   membawa CVE dari pustaka bawaan `pip`. Pengiriman metrik dari CI ke
   Pushgateway juga belum pernah diuji, karena butuh server yang bisa dijangkau
   dari internet.

2. **Skor kepatuhan di Docker Desktop mengaudit VM Linux internal**, bukan
   Windows. Sebagian kontrol tidak relevan (tidak ada systemd host, tidak ada
   auditd). Sahih sebagai demo dan garis dasar tren, tapi jangan dikutip sebagai
   hasil audit yang sesungguhnya. Di Linux server angkanya akan berbeda.

3. **Docker Bench di CI mengaudit VM runner GitHub** yang berumur beberapa
   menit. Nilainya terbatas sebagai audit, tapi berguna sebagai *regression
   test* bila ada perubahan Compose yang menurunkan skor.

4. **Gitleaks lokal memakai `dir`, bukan `git`.** Subcommand `git` menelusuri
   seluruh riwayat commit dan itulah pemakaian yang sesungguhnya penting; `dir`
   dipakai agar demo tetap jalan meski folder ini belum dijadikan repo git. CI
   sudah memakai `git`.

5. **Gitleaks v8.30.1 tidak mendeteksi AWS access key sintetis** dalam format
   apa pun yang dicoba, termasuk dengan `--enable-rule aws-access-token`. Yang
   terdeteksi: GitHub PAT, private key. Belum diselidiki lebih
   jauh.

6. **Ruleset Semgrep perlu diverifikasi, bukan diasumsikan.** `p/python` saja
   hanya menangkap **4 dari 8** pola berbahaya yang sengaja ditanam. Baru setelah
   ditambah `p/security-audit` dan `p/owasp-top-ten` cakupannya penuh. Memasang
   SAST tidak sama dengan mendapat perlindungan SAST.

7. **Single-node, tanpa HA.** Retensi Prometheus 30 hari, tanpa remote storage.
   Untuk analisis tren tahunan perlu Thanos atau Mimir.

8. **Tidak ada SBOM maupun penandatanganan image.** Lihat bagian threat model.

---

## Menjalankan di Linux

Stack ini dikembangkan di Windows/Docker Desktop tapi dirancang portabel.
Yang sudah ditangani:

- **Line ending** — [.gitattributes](.gitattributes) memaksa LF untuk `.sh`,
  `.py`, `.yml`, `.json`. Tanpa ini, kloning di Windows dengan
  `core.autocrlf=true` membuat `scan.sh` gagal di Linux dengan pesan
  menyesatkan: `/usr/bin/env: 'bash\r': No such file or directory`.
- **SELinux** (Fedora/RHEL/CentOS) — bind mount milik project diberi opsi `:z`.
  Mount ke path sistem (`/etc`, `/var/lib`, `docker.sock`) **sengaja tidak**
  diberi `:z` — memberi opsi itu pada path sistem akan me-relabel file host.
  Pada sistem tanpa SELinux, opsi ini diabaikan.
- **Permission named volume** — ditangani `pushgateway-init` dan
  `alertmanager-init`. Image Prometheus dkk berjalan sebagai `nobody` (uid
  65534) sedangkan named volume dimiliki root; tanpa init container, persistence
  gagal **diam-diam** — proses tetap jalan, metrik tetap diterima, tapi semuanya
  hidup di memori dan lenyap saat restart.

Yang perlu disesuaikan sendiri:

| Kondisi | Penyesuaian |
|---|---|
| **Rootless Docker** | Socket ada di `$XDG_RUNTIME_DIR/docker.sock`. Sesuaikan mount pada service `trivy` dan `docker-bench`. |
| **Distro tanpa systemd** | Mount `/usr/lib/systemd` akan dibuat sebagai direktori kosong; kontrol CIS terkait cukup dilaporkan gagal. |
| **`docker` butuh sudo** | Tambahkan user ke grup `docker`. |

---

## Status milestone

- [x] **M1** — Fondasi monitoring: Prometheus + Grafana + provisioning data source
- [x] **M2** — Aplikasi contoh FastAPI, scan Trivy, exporter Python → Pushgateway
- [x] **M3** — Dashboard Grafana ter-provision (severity + tren)
- [x] **M4** — Integrasi Semgrep & Gitleaks
- [x] **M5** — Compliance scanning CIS Docker Benchmark + gauge score
- [x] **M6** — GitHub Actions + Alertmanager
- [x] **M7** — Dokumentasi: threat model, alasan desain, skenario demo
