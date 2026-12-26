# =============================================================================
# scan.ps1 - versi PowerShell dari scan.sh, untuk pengembangan di Windows
#            tanpa Git Bash / WSL.
#
# scan.sh tetap versi kanonik karena itu yang dipakai GitHub Actions.
#
# Memindai aplikasi lain (tidak perlu menyalinnya ke folder ini):
#
#   .\scripts\scan.ps1 -Tool all `
#       -ProjectName api-pembayaran `
#       -SourceDir  C:\Users\hamas\Projects\api-pembayaran `
#       -ImageName  ghcr.io/perusahaan/api-pembayaran:1.4.2 `
#       -BuildContext ""
# =============================================================================

param(
    [ValidateSet("trivy", "semgrep", "gitleaks", "compliance", "all")]
    [string]$Tool = "all",

    [string]$ProjectName = $(if ($env:PROJECT_NAME) { $env:PROJECT_NAME } else { "demo-api" }),
    [string]$SourceDir   = $(if ($env:SOURCE_DIR)   { $env:SOURCE_DIR }   else { "./app" }),
    [string]$ImageName   = $(if ($env:IMAGE_NAME)   { $env:IMAGE_NAME }   else { "secmetrics/demo-api:vulnerable" }),

    # Kosongkan untuk memindai image yang sudah ada tanpa membangun ulang.
    [string]$BuildContext = $(if ($null -ne $env:BUILD_CONTEXT) { $env:BUILD_CONTEXT } else { "./app" }),
    [string]$Dockerfile   = $(if ($env:DOCKERFILE)   { $env:DOCKERFILE }   else { "Dockerfile" }),
    [string]$HostProject  = $(if ($env:HOST_PROJECT) { $env:HOST_PROJECT } else { "docker-host" }),

    # image = pindai container image; fs = pindai file dependency di SourceDir
    # (untuk project yang belum dikontainerkan).
    [ValidateSet("image", "fs")]
    [string]$ScanMode = $(if ($env:SCAN_MODE) { $env:SCAN_MODE } else { "image" }),

    # Ruleset Semgrep, dipisah koma. WAJIB diganti untuk bahasa selain Python,
    # mis. "p/javascript,p/typescript" atau "p/golang".
    [string]$SemgrepConfig = $(if ($env:SEMGREP_CONFIG) { $env:SEMGREP_CONFIG } else { "p/python,p/security-audit,p/owasp-top-ten" })
)

$ErrorActionPreference = "Stop"

$RootDir = Split-Path -Parent $PSScriptRoot
Set-Location $RootDir

if (-not (Test-Path "reports")) { New-Item -ItemType Directory "reports" | Out-Null }

# Compose membaca variabel ini untuk menentukan folder yang di-mount ke /src.
$env:SECMETRICS_SOURCE_DIR = $SourceDir

function Log($msg) { Write-Host "`n==> $msg" -ForegroundColor Cyan }

function Invoke-Exporter($ToolName, $InputPath, $Project) {
    Log "Exporter: kirim hasil $ToolName ke Pushgateway"
    docker compose run --rm exporter `
        --tool $ToolName `
        --input $InputPath `
        --project $Project `
        --gateway http://pushgateway:9091
    if ($LASTEXITCODE -ne 0) { throw "exporter $ToolName gagal" }
}

function Invoke-Trivy {
    if ($ScanMode -eq "fs") {
        Log "Trivy: scan dependency pada filesystem $SourceDir"
        docker compose run --rm trivy filesystem `
            --scanners vuln `
            --format json `
            --output "/reports/trivy-$ProjectName.json" `
            --exit-code 0 `
            --quiet `
            /src
        if ($LASTEXITCODE -ne 0) { throw "trivy gagal" }

        Invoke-Exporter "trivy" "/reports/trivy-$ProjectName.json" $ProjectName
        return
    }

    if ($BuildContext) {
        Log "Build image target: $ImageName"
        docker build -f "$BuildContext/$Dockerfile" -t $ImageName $BuildContext
        if ($LASTEXITCODE -ne 0) { throw "docker build gagal" }
    }
    else {
        Log "BuildContext kosong -> memindai image yang sudah ada: $ImageName"
        docker image inspect $ImageName 2>$null | Out-Null
        if ($LASTEXITCODE -ne 0) { docker pull $ImageName }
    }

    Log "Trivy: scan kerentanan pada $ImageName"
    docker compose run --rm trivy image `
        --scanners vuln `
        --format json `
        --output "/reports/trivy-$ProjectName.json" `
        --exit-code 0 `
        --quiet `
        $ImageName
    if ($LASTEXITCODE -ne 0) { throw "trivy gagal" }

    Invoke-Exporter "trivy" "/reports/trivy-$ProjectName.json" $ProjectName
}

function Invoke-Semgrep {
    Log "Semgrep: scan pola berbahaya pada $SourceDir"

    # Ubah daftar berkoma menjadi rentetan argumen --config.
    $configArgs = @()
    foreach ($c in $SemgrepConfig.Split(",")) {
        $t = $c.Trim()
        if ($t) { $configArgs += @("--config", $t) }
    }

    # Hapus laporan lama supaya Semgrep yang crash tidak mengirim ulang hasil basi.
    Remove-Item "reports/semgrep-$ProjectName.json" -Force -ErrorAction Ignore

    docker compose run --rm semgrep semgrep scan `
        @configArgs `
        --json `
        --output "/reports/semgrep-$ProjectName.json" `
        --metrics=off `
        --quiet `
        /src
    # Semgrep keluar dengan kode 1 saat menemukan sesuatu -- itu hasil yang
    # diharapkan, bukan error.

    Invoke-Exporter "semgrep" "/reports/semgrep-$ProjectName.json" $ProjectName
}

function Invoke-Gitleaks {
    Log "Gitleaks: scan kredensial pada $SourceDir"
    docker compose run --rm gitleaks dir `
        --report-format json `
        --report-path "/reports/gitleaks-$ProjectName.json" `
        --exit-code 0 `
        --no-banner `
        /src
    if ($LASTEXITCODE -ne 0) { throw "gitleaks gagal" }

    Invoke-Exporter "gitleaks" "/reports/gitleaks-$ProjectName.json" $ProjectName
}

function Invoke-Compliance {
    Log "Docker Bench: audit CIS Docker Benchmark pada host"
    docker compose run --rm docker-bench -b -l "/reports/docker-bench-$HostProject.log"
    if ($LASTEXITCODE -ne 0) { throw "docker-bench gagal" }

    Invoke-Exporter "docker-bench" "/reports/docker-bench-$HostProject.log.json" $HostProject
}

switch ($Tool) {
    "trivy"      { Invoke-Trivy }
    "semgrep"    { Invoke-Semgrep }
    "gitleaks"   { Invoke-Gitleaks }
    "compliance" { Invoke-Compliance }
    "all"        { Invoke-Trivy; Invoke-Semgrep; Invoke-Gitleaks; Invoke-Compliance }
}

Log "Selesai. Cek hasilnya:"
Write-Host "  Pushgateway : http://localhost:9091"
Write-Host "  Prometheus  : http://localhost:9090/graph?g0.expr=secmetrics_vulnerabilities"
Write-Host "  Grafana     : http://localhost:3000"
