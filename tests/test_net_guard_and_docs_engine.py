"""Pruebas de Slice 2: anti-SSRF con DNS pinning de 3 pasos, SQLite FTS5 y parser lineal objects.inv v2."""

from __future__ import annotations

import socket
import time
import zlib
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import httpx
import pytest

from fdc_pydev_mcp.docs_engine import (
    index_entries_in_db,
    introspect_venv_symbol,
    parse_llms_txt,
    parse_sphinx_inventory_v2,
    query_docs_local,
    sanitize_fts5_query,
)
from fdc_pydev_mcp.net_guard import NetGuardError, fetch_pinned_https, validate_public_ip


def _fake_addrinfo(*ips: str):
    def _resolver(_host: str, _port: int, type: int = 0):
        del type
        return [(socket.AF_INET6 if ":" in ip else socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 443)) for ip in ips]

    return _resolver


@pytest.mark.parametrize(
    "blocked_ip",
    [
        "0.0.0.0",
        "127.0.0.1",
        "10.0.0.5",
        "172.16.1.2",
        "192.168.1.10",
        "100.64.0.1",
        "100.100.100.200",
        "168.63.129.16",
        "169.254.169.254",
        "::1",
        "::",
        "::ffff:127.0.0.1",
        "64:ff9b::10.0.0.1",
        "64:ff9b::169.254.169.254",
        "64:ff9b::8.8.8.8",
        "64:ff9b:1::1",
        "2002:7f00:0001::1",
        "2002:0808:0808::1",
        "fe80::1",
        "fd00:ec2::254",
        "fd20:ce::254",
        "fd7a:115c:a1e0::1",
        "fe80::1%eth0",
    ],
)
def test_validate_public_ip_blocks_never_cidrs(blocked_ip: str) -> None:
    """Rechaza todos los rangos privados, IMDS, CGNAT, NAT64, 6to4 y direcciones con zona."""
    with pytest.raises(NetGuardError):
        validate_public_ip(blocked_ip)


def test_fetch_pinned_https_pins_ip_sni_and_handles_redirects(monkeypatch: pytest.MonkeyPatch) -> None:
    """Comprueba DNS pinning de 3 pasos, redirección relativa, bloqueo HTTPS->HTTP y proxy env."""
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:9999")
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:9999")
    seen_requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_requests.append(request)
        if request.url.path == "/inicio":
            return httpx.Response(302, headers={"Location": "/final/llms.txt"})
        return httpx.Response(200, content=b"- [Docs](https://docs.python.org/3.14/) - Referencia")

    res = fetch_pinned_https(
        "https://docs.python.org/inicio",
        addrinfo_fn=_fake_addrinfo("93.184.216.34"),
        transport=httpx.MockTransport(handler),
    )
    assert res["status_code"] == 200
    assert res["url"] == "https://docs.python.org/final/llms.txt"
    assert len(seen_requests) == 2
    assert seen_requests[0].url.host == "93.184.216.34"
    assert seen_requests[0].headers["Host"] == "docs.python.org"
    assert seen_requests[0].extensions["sni_hostname"] == "docs.python.org"
    assert seen_requests[1].url.path == "/final/llms.txt"

    # DNS mixto (IP pública + IP privada) debe abortar fail-closed.
    with pytest.raises(NetGuardError):
        fetch_pinned_https(
            "https://docs.python.org/llms.txt",
            addrinfo_fn=_fake_addrinfo("93.184.216.34", "10.0.0.1"),
            transport=httpx.MockTransport(handler),
        )

    # Degradación HTTPS -> HTTP debe bloquearse.
    def downgrade_handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(301, headers={"Location": "http://docs.python.org/inseguro"})

    with pytest.raises(NetGuardError):
        fetch_pinned_https(
            "https://docs.python.org/inicio",
            addrinfo_fn=_fake_addrinfo("93.184.216.34"),
            transport=httpx.MockTransport(downgrade_handler),
        )

    # Credenciales embebidas y host fuera de lista blanca deben rechazarse.
    with pytest.raises(NetGuardError):
        fetch_pinned_https("https://usuario:clave@docs.python.org/llms.txt")
    with pytest.raises(NetGuardError):
        fetch_pinned_https("https://atacante.example/llms.txt")


def test_sphinx_inventory_linear_parser_and_zip_bomb() -> None:
    """Valida parsing lineal O(n) con nombres con ':' y espacios, anti-ReDoS y anti-zip-bomb."""
    header = (
        b"# Sphinx inventory version 2\n"
        b"# Project: Python\n"
        b"# Version: 3.15\n"
        b"# The remainder of this file is compressed using zlib.\n"
    )
    body = (
        "pep: 758 std:label -1 whatsnew/3.14.html#pep-$ PEP 758\n"
        "datetime.UTC py:data 1 library/datetime.html#$ -\n"
        + ("a" * 5000 + " py:data 1 x.html -\n")
    ).encode("utf-8")
    inv = header + zlib.compress(body)
    entries = parse_sphinx_inventory_v2(inv, base_url="https://docs.python.org/3.15")
    assert len(entries) == 2
    assert entries[0]["symbol"] == "pep: 758"
    assert entries[0]["uri"] == "https://docs.python.org/3.15/whatsnew/3.14.html#pep-pep: 758"
    assert entries[1]["summary"] == "datetime.UTC"

    # Anti-ReDoS: línea hostil cerca del límite de 4096 caracteres debe procesarse en < 50 ms.
    evil_line = ("x:" * 1800) + " " + ("y" * 200) + "\n"
    evil_inv = header + zlib.compress(evil_line.encode("utf-8"))
    start = time.perf_counter()
    evil_entries = parse_sphinx_inventory_v2(evil_inv)
    elapsed_ms = (time.perf_counter() - start) * 1000
    assert evil_entries == []
    assert elapsed_ms < 50.0

    # Anti-zip-bomb: contenido descomprimido superior a max_decompressed_bytes se rechaza.
    bomb_inv = header + zlib.compress(b"A" * 50_000)
    with pytest.raises(ValueError):
        parse_sphinx_inventory_v2(bomb_inv, max_decompressed_bytes=1024)


def test_fts5_sanitization_and_multithreaded_queries(tmp_path: Path) -> None:
    """Comprueba saneo FTS5, parser llms.txt, concurrencia multi-hilo e introspección .venv."""
    assert sanitize_fts5_query("") is None
    assert sanitize_fts5_query("   ") is None
    assert sanitize_fts5_query("!!! --- ***") is None
    assert sanitize_fts5_query("abc\x00def") is None
    assert sanitize_fts5_query("a" * 600) is None
    assert sanitize_fts5_query('pep "758"') == '"pep" AND """758"""'

    db_path = tmp_path / "docs.sqlite3"
    llms_entries = parse_llms_txt(
        "- [FastAPI Response Model](https://fastapi.tiangolo.com/tutorial/response-model/): DTO explícito\n"
    )
    index_entries_in_db(db_path, "fastapi", "0.115", llms_entries, source_url="https://fastapi.tiangolo.com/llms.txt")

    def worker(idx: int) -> str:
        res = query_docs_local("fastapi", "response", db_path=db_path)
        assert idx >= 0
        return res["status"]

    with ThreadPoolExecutor(max_workers=6) as pool:
        statuses = list(pool.map(worker, range(12)))
    assert all(item == "ok" for item in statuses)

    bad = query_docs_local("fastapi", "   ", db_path=db_path)
    assert bad["status"] == "invalid"

    missing = query_docs_local("libreria_inexistente", "algo", db_path=db_path)
    assert missing["status"] == "not_found"

    import sys

    venv_info = introspect_venv_symbol(sys.executable, "json", "loads")
    assert venv_info["available"] is True
    assert venv_info["found"] is True
