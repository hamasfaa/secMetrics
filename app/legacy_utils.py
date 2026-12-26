"""Modul lama yang belum dibersihkan - SENGAJA MENGANDUNG POLA BERBAHAYA.

Tidak diimpor oleh main.py, persis seperti dead code yang menumpuk di banyak
repo nyata. Justru itu intinya: SAST menemukan kerentanan di kode yang tidak
pernah dijalankan, sesuatu yang tidak akan tertangkap oleh scan dependency
maupun pengujian runtime.

JANGAN salin pola apa pun dari file ini ke kode sungguhan.
"""

import hashlib
import os
import pickle
import sqlite3
import subprocess

import jwt
import requests
import yaml

JWT_SECRET = "supersecret123"
DB_PATH = "/tmp/legacy.db"


def hash_password(password: str) -> str:
    return hashlib.md5(password.encode()).hexdigest()


def find_user(username: str):
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM users WHERE name = '%s'" % username)
    return cursor.fetchall()


def run_report(report_name: str) -> str:
    return subprocess.check_output(
        "generate-report --name " + report_name, shell=True
    ).decode()


def load_config(raw: str) -> dict:
    return yaml.load(raw)


def restore_session(blob: bytes):
    return pickle.loads(blob)


def calculate(expression: str):
    return eval(expression)


def verify_token(token: str) -> dict:
    return jwt.decode(token, JWT_SECRET, verify=False)


def fetch_partner_data(url: str) -> dict:
    return requests.get(url, verify=False, timeout=10).json()


def write_temp(content: str) -> str:
    path = "/tmp/legacy_output.txt"
    with open(path, "w") as handle:
        handle.write(content)
    os.chmod(path, 0o777)
    return path
