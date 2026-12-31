"""Suite adversarial hostil y *dogfooding* integral de `fdc-pydev-mcp` (`v1.0.0`)."""

from __future__ import annotations

import json
import socket
import subprocess
import sys
import time
import zlib
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import httpx
import pytest
from jsonschema import Draft202012Validator
from mcp import Client

from fdc_pydev_mcp.anti_hallucination import run_disprove_pass, verify_evidence_on_disk, verify_hmac_token
from fdc_pydev_mcp.clean_lexicon import analyze_clean_code_and_lexicon
from fdc_pydev_mcp.cpython_matrix import check_cpython_compat
from fdc_pydev_mcp.docs_engine import (
    index_entries_in_db,
    parse_sphinx_inventory_v2,
    query_docs_local,
    sanitize_fts5_query,
)
from fdc_pydev_mcp.harmony_graph import scan_harmony_graph
from fdc_pydev_mcp.models import Finding, ToolResponse, finalize_tool_response, redact_secrets_in_text
from fdc_pydev_mcp.net_guard import NetGuardError, fetch_pinned_https, validate_public_ip
from fdc_pydev_mcp.safe_exec import (
    detect_project_profile,
    is_confined_regular_file,
    iter_repo_files,
    read_text_safe,
    resolve_confined_path,
)
from fdc_pydev_mcp.security_rules import analyze_security_rules
from fdc_pydev_mcp.server import mcp
from fdc_pydev_mcp.transactions import floor_guard_diff

REPO_ROOT = Path(__file__).resolve().parents[1]


def _addrinfo_stub(*ips: str):
    def _resolve(_host: str, _port: int, type: int = 0):
        del type
        return [(socket.AF_INET6 if ":" in ip else socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 443)) for ip in ips]

    return _resolve


def test_hostile_filesystem_symlinks_nulls_binaries_syntax_and_latin1(tmp_path: Path) -> None:
    """Somete el escáner y lectura confinada a entradas hostiles del sistema de archivos."""
    outside_dir = tmp_path.parent / f"{tmp_path.name}_externo"
    outside_dir.mkdir(exist_ok=True)
    outside_file = outside_dir / "secreto.py"
    outside_file.write_text("SECRET = 1\n", encoding="utf-8")
    try:
        file_link = tmp_path / "link_archivo.py"
        dir_link = tmp_path / "link_dir"
        file_link.symlink_to(outside_file)
        dir_link.symlink_to(outside_dir, target_is_directory=True)

        with pytest.raises(ValueError):
            resolve_confined_path(tmp_path, "link_archivo.py")
        with pytest.raises(ValueError):
            resolve_confined_path(tmp_path, "link_dir/secreto.py")
        with pytest.raises(ValueError):
            resolve_confined_path(tmp_path, "../otro.py")
        with pytest.raises(ValueError):
            resolve_confined_path(tmp_path, "a\x00b.py")
        assert is_confined_regular_file(tmp_path, file_link) is False

        (tmp_path / "binario.py").write_bytes(b"\x00\x01\x02def roto():\n")
        (tmp_path / "sintaxis.py").write_text("def roto(:\n", encoding="utf-8")
        (tmp_path / "latino.py").write_bytes("texto = 'canción'\n".encode("latin-1"))

        assert read_text_safe(tmp_path / "binario.py")[0] is None
        text_lat, enc_lat = read_text_safe(tmp_path / "latino.py")
        assert text_lat is not None and "canción" in text_lat and enc_lat == "latin-1"

        _files, skipped = iter_repo_files(tmp_path)
        skipped_paths = {item["path"] for item in skipped}
        assert {"link_archivo.py", "link_dir"} <= skipped_paths

        cpy = check_cpython_compat(tmp_path, target_python="3.12")
        # sintaxis.py (SyntaxError) y latino.py (no UTF-8 sin cabecera coding) fallan en compile().
        assert cpy["compile_errors_count"] == 2
        assert "latino.py" in cpy["non_utf8_files"]
    finally:
        outside_file.unlink(missing_ok=True)
        outside_dir.rmdir()


def test_adversarial_ssrf_redirects_and_proxy_immunity(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fuerza bypasses de SSRF: NAT64, 6to4, ::ffff, DNS mixto, redirects y proxy env."""
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:8888")
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:8888")

    for ip in (
        "127.0.0.1",
        "10.0.0.2",
        "172.16.0.1",
        "192.168.0.1",
        "100.64.0.10",
        "100.100.100.200",
        "168.63.129.16",
        "169.254.169.254",
        "::1",
        "::ffff:8.8.8.8",
        "::ffff:127.0.0.1",
        "64:ff9b::10.0.0.1",
        "64:ff9b::169.254.169.254",
        "64:ff9b::8.8.8.8",
        "64:ff9b:1::1",
        "2002:0a00:0001::1",
        "2002:0808:0808::1",
        "fd00:ec2::254",
        "fd20:ce::254",
        "fd7a:115c:a1e0::1",
    ):
        with pytest.raises(NetGuardError):
            validate_public_ip(ip)

    # DNS mixto (IP pública + privada) debe fallar cerrado.
    def ok_handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"ok")

    with pytest.raises(NetGuardError):
        fetch_pinned_https(
            "https://docs.python.org/3.15/objects.inv",
            addrinfo_fn=_addrinfo_stub("93.184.216.34", "169.254.169.254"),
            transport=httpx.MockTransport(ok_handler),
        )

    # Redirección relativa conserva logical_url, Host y sni_hostname.
    seen: list[httpx.Request] = []

    def rel_redirect(req: httpx.Request) -> httpx.Response:
        seen.append(req)
        if req.url.path == "/a/b":
            return httpx.Response(307, headers={"Location": "../c/doc.txt"})
        return httpx.Response(200, content=b"ok")

    res = fetch_pinned_https(
        "https://docs.python.org/a/b",
        addrinfo_fn=_addrinfo_stub("93.184.216.34"),
        transport=httpx.MockTransport(rel_redirect),
    )
    assert res["url"] == "https://docs.python.org/c/doc.txt"
    assert seen[0].headers["Host"] == "docs.python.org"
    assert seen[0].extensions["sni_hostname"] == "docs.python.org"

    # Bucle > 3 saltos.
    def loop_handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"Location": "/loop"})

    with pytest.raises(NetGuardError):
        fetch_pinned_https(
            "https://docs.python.org/loop",
            max_redirects=3,
            addrinfo_fn=_addrinfo_stub("93.184.216.34"),
            transport=httpx.MockTransport(loop_handler),
        )

    # Redirección a host no permitido y degradación HTTPS -> HTTP.
    def evil_host(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"Location": "https://127.0.0.1/admin"})

    with pytest.raises(NetGuardError):
        fetch_pinned_https(
            "https://docs.python.org/inicio",
            addrinfo_fn=_addrinfo_stub("93.184.216.34"),
            transport=httpx.MockTransport(evil_host),
        )

    def downgrade(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"Location": "http://docs.python.org/plano"})

    with pytest.raises(NetGuardError):
        fetch_pinned_https(
            "https://docs.python.org/inicio",
            addrinfo_fn=_addrinfo_stub("93.184.216.34"),
            transport=httpx.MockTransport(downgrade),
        )


def test_fts5_hostile_objects_inv_redos_zipbomb_and_concurrency(tmp_path: Path) -> None:
    """Evalúa FTS5 hostil, parser lineal < 50 ms, anti-zip-bomb y concurrencia SQLite."""
    for bad_q in ("", "   ", "a\x00b", "OR AND NOT", '"""', "x" * 600):
        if bad_q == "OR AND NOT":
            assert sanitize_fts5_query(bad_q) == '"OR" AND "AND" AND "NOT"'
        else:
            assert sanitize_fts5_query(bad_q) is None

    header = (
        b"# Sphinx inventory version 2\n"
        b"# Project: Demo\n"
        b"# Version: 1.0\n"
        b"# The remainder of this file is compressed using zlib.\n"
    )
    payload = b"pep: 758 std:label -1 pep.html#pep-$ -\n" + (("z" * 4500 + " py:data 1 u -\n").encode())
    parsed = parse_sphinx_inventory_v2(header + zlib.compress(payload), base_url="https://docs.python.org/3.15")
    assert len(parsed) == 1
    assert parsed[0]["symbol"] == "pep: 758"

    evil = ("a:" * 1950 + " b\n").encode("utf-8")
    t0 = time.perf_counter()
    assert parse_sphinx_inventory_v2(header + zlib.compress(evil)) == []
    assert (time.perf_counter() - t0) * 1000 < 50.0

    with pytest.raises(ValueError):
        parse_sphinx_inventory_v2(header + zlib.compress(b"B" * 40_000), max_decompressed_bytes=4096)

    db_path = tmp_path / "fts.sqlite3"
    index_entries_in_db(db_path, "python", "3.15", parsed, source_url="https://docs.python.org/3.15/objects.inv")

    def run_query(_idx: int) -> str:
        return query_docs_local("python", "pep 758", db_path=db_path)["status"]

    with ThreadPoolExecutor(max_workers=8) as pool:
        assert all(status == "ok" for status in pool.map(run_query, range(24)))


def test_real_four_cpython_binaries_and_anti_hallucination(tmp_path: Path) -> None:
    """Confirma matriz real CPython 3.12-3.15, anti-alucinación, redacción y Floor Guard."""
    sample = tmp_path / "pep_case.py"
    sample.write_text("lazy import json\n", encoding="utf-8")
    for ver, expect_err in (("3.12", True), ("3.13", True), ("3.14", True), ("3.15", False)):
        res = check_cpython_compat(tmp_path, target_python=ver)
        assert (res["compile_errors_count"] > 0) is expect_err

    secret_file = tmp_path / "cfg.py"
    aws_key = "AKIA" + "0123456789ABCDEF"
    gh_tok = "ghp_" + "A" * 36
    secret_file.write_text(f"AWS = '{aws_key}'\nGH = '{gh_tok}'\n", encoding="utf-8")
    redacted = redact_secrets_in_text(secret_file.read_text(encoding="utf-8"))
    assert aws_key not in redacted and gh_tok not in redacted

    assert verify_evidence_on_disk(tmp_path, "cfg.py", 1, 2, "NO_EXISTE")["verified"] is False
    dis = run_disprove_pass(tmp_path, "cfg.py", 1, 2, "secrets", "credenciales", f"AWS = '{aws_key}'")
    assert dis["verified"] is True
    assert aws_key not in dis["actual_excerpt"]
    assert verify_hmac_token(dis["verification_token"], str(tmp_path.resolve()), "cfg.py", 1, 2, dis["file_sha256"])
    assert not verify_hmac_token(dis["verification_token"], str(tmp_path.resolve()), "cfg.py", 1, 2, "0" * 64)

    # Floor Guard hostil.
    subprocess.run(["git", "init", "-b", "main"], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "T"], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "t@t"], cwd=tmp_path, check=True, capture_output=True)
    (tmp_path / "CONSTRAINTS.md").write_text("- max_complexity <= 15\n", encoding="utf-8")
    (tmp_path / "test_ok.py").write_text("def test_a():\n    assert 1 == 1\n", encoding="utf-8")
    subprocess.run(["git", "add", "-A"], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=tmp_path, check=True, capture_output=True)

    (tmp_path / "CONSTRAINTS.md").write_text("- max_complexity <= 50\n", encoding="utf-8")
    (tmp_path / "test_ok.py").unlink()
    (tmp_path / "nuevo.py").write_text(
        "def roto():  # noqa\n"
        "    assert True\n"
        "    raise NotImplementedError\n",
        encoding="utf-8",
    )
    fg = floor_guard_diff(tmp_path)
    kinds = {item["kind"] for item in fg["violations"]}
    assert fg["passed"] is False
    assert {"umbral_constraints_relajado", "test_eliminado", "supresion_nueva", "asercion_vacua", "stub_nuevo"} <= kinds


@pytest.mark.anyio
async def test_mcp_2026_07_28_readonly_no_cache_and_schema_validation(tmp_path: Path) -> None:
    """Ejecuta las 10 herramientas readOnly verificando cero cachés y esquemas 2020-12."""
    (tmp_path / "app.py").write_text("def saludar() -> str:\n    return 'hola'\n", encoding="utf-8")
    before = sorted(p.relative_to(tmp_path).as_posix() for p in tmp_path.rglob("*"))

    async with Client(mcp, raise_exceptions=True) as client:
        listed = await client.list_tools()
        tools = {tool.name: tool for tool in listed.tools}
        assert len(tools) == 12
        for tool in listed.tools:
            assert tool.input_schema.get("additionalProperties") is False
            Draft202012Validator.check_schema(tool.input_schema)
            Draft202012Validator.check_schema(tool.output_schema)

        readonly_calls = [
            ("pydev_detect_project", {"project_root": str(tmp_path)}),
            ("pydev_docs_resolve_and_query", {"project_root": str(tmp_path), "library": "python", "query": "PEP 758"}),
            ("pydev_check_cpython_compat", {"project_root": str(tmp_path)}),
            ("pydev_security_by_design_audit", {"project_root": str(tmp_path)}),
            ("pydev_harmony_graph_scan", {"project_root": str(tmp_path)}),
            ("pydev_clean_code_and_lexicon", {"project_root": str(tmp_path)}),
            ("pydev_preflight_edit", {"project_root": str(tmp_path), "target_files": ["app.py"]}),
            ("pydev_postflight_verify", {"project_root": str(tmp_path), "run_ruff": True, "run_pytest": False}),
            (
                "pydev_verify_evidence",
                {
                    "project_root": str(tmp_path),
                    "file_rel": "app.py",
                    "start_line": 1,
                    "end_line": 2,
                    "literal_excerpt": "def saludar() -> str:",
                },
            ),
            ("pydev_scaffold_blueprint", {"project_root": str(tmp_path), "profile_name": "mcp"}),
        ]
        for tool_name, args in readonly_calls:
            assert tools[tool_name].annotations.read_only_hint is True
            res = await client.call_tool(tool_name, args)
            assert res.is_error is False, f"Falló {tool_name}: {res.content}"
            Draft202012Validator(tools[tool_name].output_schema).validate(res.structured_content)

    after = sorted(p.relative_to(tmp_path).as_posix() for p in tmp_path.rglob("*"))
    assert after == before


def test_stdio_wire_2026_07_28_and_truncated_wire_budget(tmp_path: Path) -> None:
    """Valida subproceso stdio crudo, -32601/-32602, EOF limpio y carga truncada bajo 10 MiB."""
    huge_findings = [
        Finding(
            id=f"H-{i}",
            severity="high",
            layer="E3",
            rule_id="OVERFLOW",
            message="M" * 4000,
            evidence="E" * 4000,
            remediation="R" * 1000,
        )
        for i in range(700)
    ]
    bounded = finalize_tool_response(
        ToolResponse(
            tool="pydev_security_by_design_audit",
            status="ok",
            project_root=str(tmp_path),
            target_python="3.12",
            summary="Prueba de truncamiento",
            findings=huge_findings,
        )
    )
    payload_bytes = bounded.model_dump_json().encode("utf-8")
    assert len(payload_bytes) <= 4 * 1024 * 1024
    assert bounded.metrics["truncated"] is True
    simulated_wire = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 99,
            "result": {
                "resultType": "complete",
                "isError": False,
                "structuredContent": bounded.model_dump(mode="json"),
                "content": [{"type": "text", "text": bounded.model_dump_json()}],
            },
        }
    ).encode("utf-8")
    assert len(simulated_wire) < 10 * 1024 * 1024
    Draft202012Validator(ToolResponse.model_json_schema()).validate(bounded.model_dump(mode="json"))

    meta = {
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientCapabilities": {},
        "io.modelcontextprotocol/clientInfo": {"name": "fdc-stress", "version": "1.0.0"},
    }
    proc = subprocess.Popen(
        [sys.executable, "-m", "fdc_pydev_mcp.cli", "serve"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert proc.stdin is not None and proc.stdout is not None
    try:
        def rpc(msg: dict) -> dict:
            proc.stdin.write(json.dumps(msg) + "\n")
            proc.stdin.flush()
            line = proc.stdout.readline()
            assert len(line.encode("utf-8")) < 10 * 1024 * 1024
            return json.loads(line)

        disc = rpc({"jsonrpc": "2.0", "id": 1, "method": "server/discover", "params": {"_meta": meta}})
        caps = disc["result"]["capabilities"]
        assert not caps.get("resources", {}).get("subscribe")
        assert not caps.get("tools", {}).get("listChanged")
        sub_resp = rpc(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "subscriptions/listen",
                "params": {"notifications": {"toolsListChanged": True}, "_meta": meta},
            }
        )
        assert sub_resp["error"]["code"] == -32601
        bad_resp = rpc({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"arguments": {}, "_meta": meta}})
        assert bad_resp["error"]["code"] == -32602
        unk = rpc(
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "no_existe", "arguments": {}, "_meta": meta},
            }
        )
        assert unk["result"]["isError"] is True
        assert "Unknown tool:" in unk["result"]["content"][0]["text"]
        proc.stdin.close()
        assert proc.wait(timeout=5) == 0
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)


def test_dogfooding_self_audit_clean() -> None:
    """Audita el propio src/fdc_pydev_mcp garantizando 0 critical/high/dead_code/duplicados."""
    profile = detect_project_profile(REPO_ROOT)
    assert profile["frameworks"] == ["mcp"]
    assert profile["htmx_version"] == "none"

    sec = analyze_security_rules(REPO_ROOT, frameworks=set(profile["frameworks"]), scope=("src",))
    harm = scan_harmony_graph(REPO_ROOT, scope=("src",))
    cln = analyze_clean_code_and_lexicon(REPO_ROOT, scope=("src",))
    cpy = check_cpython_compat(REPO_ROOT, target_python=profile["target_python"], scope=("src",))

    all_findings = sec["findings"] + harm["findings"] + cln["findings"] + cpy["findings"]
    severe = [item for item in all_findings if item["severity"] in {"critical", "high"}]
    assert severe == [], f"Dogfooding detectó severidad alta/crítica: {severe}"
    assert cln["dead_code"] == 0, f"Código muerto en src/: {cln['findings']}"
    assert cln["duplicate_clusters"] == 0, f"Duplicados AST en src/: {cln['duplicate_details']}"
    assert cln["high_complexity"] == 0, f"Complejidad > 15 en src/: {cln['findings']}"
