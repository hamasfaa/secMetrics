from __future__ import annotations

from prometheus_client import CollectorRegistry, push_to_gateway, pushadd_to_gateway
from prometheus_client.exposition import basic_auth_handler, default_handler

DEFAULT_JOB = "security_scan"


def _make_handler(username: str | None, password: str | None):
    """Pilih handler HTTP: dengan basic auth kalau kredensial diberikan.

    Kenapa ini perlu: Pushgateway tidak punya autentikasi bawaan. Begitu ia
    dijangkau CI runner dari internet, siapa pun yang menemukan alamatnya bisa
    MEMBACA seluruh peta kelemahan sistem, dan yang lebih berbahaya, bisa
    MENIMPA metrik dengan angka "0 critical" untuk menutupi jejak.

    Pola yang dipakai di produksi: taruh reverse proxy ber-basic-auth di depan
    Pushgateway, lalu exporter mengirim kredensialnya lewat handler ini.
    """
    if username and password:
        def handler(url, method, timeout, headers, data):
            return basic_auth_handler(
                url, method, timeout, headers, data, username, password
            )

        return handler
    return default_handler


def push(
    registry: CollectorRegistry,
    gateway: str,
    project: str,
    tool: str,
    job: str = DEFAULT_JOB,
    timeout: int = 15,
    username: str | None = None,
    password: str | None = None,
    replace: bool = True,
) -> None:
    # replace=False (POST) hanya menimpa metrik bernama sama. Dipakai saat scan
    # gagal, supaya hasil scan terakhir yang valid tidak ikut terhapus.
    send = push_to_gateway if replace else pushadd_to_gateway
    send(
        gateway=gateway,
        job=job,
        registry=registry,
        grouping_key={"project": project, "tool": tool},
        timeout=timeout,
        handler=_make_handler(username, password),
    )
