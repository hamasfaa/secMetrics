"""Contoh konfigurasi - SENGAJA BERISI KREDENSIAL PALSU.

Semua nilai di bawah ini karangan dan tidak pernah valid di mana pun. Tujuannya
memberi Gitleaks sesuatu yang nyata untuk ditemukan, sehingga panel secret
scanning di dashboard terisi data betulan alih-alih angka nol.

Ini juga mensimulasikan kesalahan yang sangat sering terjadi: file "sample"
atau "example" yang tanpa sadar diisi kredensial asli lalu ikut ter-commit.
"""

AWS_ACCESS_KEY_ID = "AKIA2E0A8F3B244C9986"
AWS_SECRET_ACCESS_KEY = "wJalrXUtnFEMI2K7MDENGbPxRfiCYEXAMPLEKEY99"

GITHUB_TOKEN = "ghp_9tKq2WmXbL4vNc8dRfYzP1sQ7eHjA3uG5iZ0"

DATABASE_URL = "postgresql://admin:P4ssw0rd_Pr0d_2024@db.internal.example.com:5432/orders"

JWT_SIGNING_KEY = "supersecret123"

PRIVATE_KEY = """-----BEGIN RSA PRIVATE KEY-----
MIIEowIBAAKCAQEA1fakekeyfakekeyfakekeyfakekeyfakekeyfakekeyfakeke
yfakekeyfakekeyfakekeyfakekeyfakekeyfakekeyfakekeyfakekeyfakekeyf
akekeyfakekeyfakekeyfakekeyfakekeyfakekeyfakekeyfakekeyfakekeyfak
-----END RSA PRIVATE KEY-----"""
