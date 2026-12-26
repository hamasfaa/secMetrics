# =============================================================================
# Dockerfile aplikasi contoh - SENGAJA DIBUAT TIDAK AMAN
# =============================================================================
# Ada tiga kelemahan yang ditanam di sini secara sadar, masing-masing mewakili
# satu kategori temuan yang berbeda:
#
#   1. Base image usang  -> Debian 10 "buster" sudah EOL, tidak lagi menerima
#      patch keamanan. Ini menghasilkan puluhan CVE tingkat OS (paket seperti
#      openssl, glibc, zlib). Kategori: vulnerability paket sistem.
#
#   2. Dependency usang  -> lihat requirements.txt.
#      Kategori: vulnerability paket bahasa/aplikasi.
#
#   3. Berjalan sebagai root -> tidak ada instruksi USER, sehingga container
#      jalan sebagai uid 0. Ini bukan CVE, melainkan MISCONFIGURATION, dan akan
#      terdeteksi Docker Bench di Milestone 5 (CIS Docker Benchmark 4.1).
#
# Di Milestone 5 kita akan membuat versi "hardened" dari Dockerfile ini untuk
# menunjukkan penurunan angka di dashboard secara langsung.
# =============================================================================

FROM python:3.9-slim-buster

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY main.py .

EXPOSE 8000

# Tidak ada `USER appuser` -> sengaja, supaya jadi temuan misconfiguration.
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
