"""Pruebas de Slice 1: protocolo MCP 2026-07-28, esquemas estrictos, safe_exec, ledger y anti-alucinación."""

from __future__ import annotations

import inspect
import json
import subprocess
import sys
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator
from mcp import Client
from mcp.server import MCPServer
from mcp.types import ToolAnnotations
from pydantic import ValidationError

from fdc_pydev_mcp.anti_hallucination import run_disprove_pass, verify_evidence_on_disk, verify_hmac_token
from fdc_pydev_mcp.ledger import init_or_update_ledger
from fdc_pydev_mcp.models import (
    Finding,
    StrictModel,
    ToolResponse,
    finalize_tool_response,
    lookup_attack,
    lookup_cwe,
    lookup_wstg,
    redact_secrets_in_text,
    taxonomy_counts,
)
from fdc_pydev_mcp.safe_exec import (
    detect_project_profile,
    is_confined_regular_file,
    iter_repo_files,
    read_text_safe,
    resolve_confined_path,
    resolve_confined_state_dir,
    run_cmd_safe,
)
from fdc_pydev_mcp.server import build_http_app, mcp


def test_sdk_signatures_and_taxonomies() -> None:
    """Comprueba firmas instaladas de mcp 2.4.1 y carga de taxonomías vía importlib.resources."""
    init_sig = inspect.signature(MCPServer.__init__)
    assert "log_level" in init_sig.parameters
    assert "subscriptions" in init_sig.parameters
    assert "port" not in init_sig.parameters
    http_sig = inspect.signature(MCPServer.streamable_http_app)
    assert "stateless_http" in http_sig.parameters
    assert "port" not in http_sig.parameters
    assert "read_only_hint" in ToolAnnotations.model_fields

    app = build_http_app(stateless_http=True, json_response=True)
    assert app is not None

    counts = taxonomy_counts()
    assert counts["cwe_entries"] > 100
    assert counts["wstg_entries"] > 50
    assert counts["attack_entries"] > 100
    assert lookup_cwe("89") is not None
    assert lookup_wstg("WSTG-ATHZ-02") is not None
    assert lookup_attack("T1078") is not None


def test_strict_model_and_response_truncation() -> None:
    """Verifica rechazo de campos extras, NaN/Inf y recorte estructural bajo 4 MiB."""
    with pytest.raises(ValidationError):
        Finding(
            id="T-1",
            severity="high",
            layer="E1",
            rule_id="TEST",
            message="Error",
            campo_extra="prohibido",
        )

    class FloatHolder(StrictModel):
        value: float

    with pytest.raises(ValidationError):
        FloatHolder(value=float("nan"))
    with pytest.raises(ValidationError):
        FloatHolder(value=float("inf"))

    fake_sk = "sk-" + "live1234567890abcdefghij"
    huge_findings = [
        Finding(
            id=f"H-{idx}",
            severity="critical" if idx < 2 else "low",
            layer="E3",
            rule_id="SIZE_TEST",
            message="M" * 4000,
            evidence=f"api_key = '{fake_sk}' " + ("E" * 4000),
            remediation="R" * 1000,
        )
        for idx in range(700)
    ]
    raw = ToolResponse(
        tool="pydev_detect_project",
        status="ok",
        project_root="/tmp/demo",
        target_python="3.12",
        summary="Prueba masiva",
        findings=huge_findings,
    )
    bounded = finalize_tool_response(raw, max_json_bytes=4 * 1024 * 1024)
    serialized = bounded.model_dump_json().encode("utf-8")
    assert len(serialized) <= 4 * 1024 * 1024
    assert bounded.metrics["truncated"] is True
    assert bounded.findings[0].severity == "critical"
    assert fake_sk not in bounded.findings[0].evidence
    assert "REDACTADO" in bounded.findings[0].evidence


def test_safe_exec_confinement_and_profile(tmp_path: Path) -> None:
    """Valida confinamiento de rutas, rechazo de symlinks/null bytes y lectura tolerante."""
    outside = tmp_path.parent / f"{tmp_path.name}_fuera.txt"
    outside.write_text("secreto", encoding="utf-8")
    try:
        link = tmp_path / "escape.py"
        link.symlink_to(outside)
        with pytest.raises(ValueError):
            resolve_confined_path(tmp_path, "../escape.py")
        with pytest.raises(ValueError):
            resolve_confined_path(tmp_path, "escape.py")
        with pytest.raises(ValueError):
            resolve_confined_path(tmp_path, "mal\x00.py")
        with pytest.raises(ValueError):
            resolve_confined_state_dir(tmp_path, str(tmp_path.resolve()))
        assert is_confined_regular_file(tmp_path, link) is False

        (tmp_path / "binario.py").write_bytes(b"def f():\x00\xff\xfe")
        text_bin, reason_bin = read_text_safe(tmp_path / "binario.py")
        assert text_bin is None
        assert reason_bin == "binario"

        (tmp_path / "latino.py").write_bytes("mensaje = 'café'\n".encode("latin-1"))
        text_lat, enc_lat = read_text_safe(tmp_path / "latino.py")
        assert text_lat is not None and "café" in text_lat
        assert enc_lat == "latin-1"

        (tmp_path / "pyproject.toml").write_text(
            '[project]\nname = "demo"\nrequires-python = ">=3.13"\ndependencies = ["fastapi>=0.115"]\n',
            encoding="utf-8",
        )
        (tmp_path / "servicio.py").write_text(
            "from fastapi import APIRouter\n"
            "router = APIRouter()\n"
            "def crear_usuario_cliente():\n"
            "    return True\n"
            "def obtener_pedido_factura():\n"
            "    return True\n",
            encoding="utf-8",
        )
        files, skipped = iter_repo_files(tmp_path)
        assert any(path.name == "servicio.py" for path in files)
        assert any(item["path"] == "escape.py" for item in skipped)

        profile = detect_project_profile(tmp_path)
        assert "fastapi" in profile["frameworks"]
        assert profile["target_python"] == "3.13"
        assert profile["dominant_language"] == "es"

        cmd_res = run_cmd_safe([sys.executable, "-c", "import sys; sys.stdout.write('ok')"], cwd=tmp_path, timeout=10)
        assert cmd_res["ok"] is True
        assert cmd_res["stdout"] == "ok"
    finally:
        outside.unlink(missing_ok=True)


def test_ledger_and_anti_hallucination(tmp_path: Path) -> None:
    """Verifica ledger determinista SHA-256, anti-alucinación y token HMAC-SHA256."""
    fake_sk2 = "sk-" + "live01234567890123456789"
    src = tmp_path / "app.py"
    src.write_text(
        "def cobrar_pedido(usuario_id: int) -> int:\n"
        f"    api_key = '{fake_sk2}'\n"
        "    return usuario_id\n",
        encoding="utf-8",
    )
    ledger = init_or_update_ledger(tmp_path)
    assert ledger["total_files"] == 1
    assert (tmp_path / ".fdc-pydev" / "coverage-ledger.json").is_file()

    fake = verify_evidence_on_disk(tmp_path, "app.py", 1, 2, "def inexistente():")
    assert fake["verified"] is False
    assert fake["status"] == "not_found"

    disprove = run_disprove_pass(
        tmp_path,
        file_rel="app.py",
        start_line=1,
        end_line=3,
        category="auth",
        claim_summary="Posible secreto en código",
        literal_excerpt="def cobrar_pedido(usuario_id: int) -> int:",
    )
    assert disprove["verified"] is True
    assert fake_sk2 not in disprove["actual_excerpt"]
    token = disprove["verification_token"]
    assert verify_hmac_token(token, str(tmp_path.resolve()), "app.py", 1, 3, disprove["file_sha256"]) is True
    assert verify_hmac_token(token + "0", str(tmp_path.resolve()), "app.py", 1, 3, disprove["file_sha256"]) is False
    assert "REDACTADO" in redact_secrets_in_text("ghp_" + "a" * 36)


@pytest.mark.anyio
async def test_mcp_client_memory_strict_schemas_and_errors(tmp_path: Path) -> None:
    """Comprueba herramientas en memoria con Client(mcp, raise_exceptions=True) y JSON Schema 2020-12."""
    (tmp_path / "main.py").write_text("def saludar() -> str:\n    return 'hola'\n", encoding="utf-8")
    before = sorted(p.relative_to(tmp_path).as_posix() for p in tmp_path.rglob("*"))

    async with Client(mcp, raise_exceptions=True) as client:
        list_res = await client.list_tools()
        tools = {tool.name: tool for tool in list_res.tools}
        expected_12 = {
            "pydev_detect_project",
            "pydev_init_ledger",
            "pydev_docs_resolve_and_query",
            "pydev_docs_sync_cache",
            "pydev_check_cpython_compat",
            "pydev_security_by_design_audit",
            "pydev_harmony_graph_scan",
            "pydev_clean_code_and_lexicon",
            "pydev_preflight_edit",
            "pydev_postflight_verify",
            "pydev_verify_evidence",
            "pydev_scaffold_blueprint",
        }
        assert set(tools) == expected_12

        for tool in list_res.tools:
            assert tool.input_schema.get("additionalProperties") is False
            Draft202012Validator.check_schema(tool.input_schema)
            Draft202012Validator.check_schema(tool.output_schema)

        assert tools["pydev_detect_project"].annotations.read_only_hint is True
        assert tools["pydev_init_ledger"].annotations.read_only_hint is False
        assert tools["pydev_verify_evidence"].annotations.read_only_hint is True

        ok_res = await client.call_tool("pydev_detect_project", {"project_root": str(tmp_path)})
        assert ok_res.is_error is False
        Draft202012Validator(tools["pydev_detect_project"].output_schema).validate(ok_res.structured_content)

        ev_res = await client.call_tool(
            "pydev_verify_evidence",
            {
                "project_root": str(tmp_path),
                "file_rel": "main.py",
                "start_line": 1,
                "end_line": 2,
                "literal_excerpt": "def saludar() -> str:",
            },
        )
        assert ev_res.is_error is False
        assert ev_res.structured_content["status"] == "ok"

        # Herramientas readOnly no deben crear cachés ni archivos en project_root.
        after = sorted(p.relative_to(tmp_path).as_posix() for p in tmp_path.rglob("*"))
        assert after == before

        extra_res = await client.call_tool(
            "pydev_detect_project",
            {"project_root": str(tmp_path), "argumento_invalido": 123},
        )
        assert extra_res.is_error is True
        assert extra_res.structured_content is None

        err_res = await client.call_tool("pydev_detect_project", {"project_root": str(tmp_path / "no_existe")})
        assert err_res.is_error is True
        assert err_res.structured_content is None

        unk_res = await client.call_tool("herramienta_inexistente", {})
        assert unk_res.is_error is True
        assert unk_res.structured_content is None
        assert "Unknown tool:" in unk_res.content[0].text


def test_stdio_raw_protocol_2026_07_28_and_clean_eof(tmp_path: Path) -> None:
    """Valida tramas JSON-RPC 2026-07-28 crudas en stdio, -32601/-32602 y cierre limpio por EOF."""
    (tmp_path / "ejemplo.py").write_text("VALOR = 1\n", encoding="utf-8")
    meta = {
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientCapabilities": {},
        "io.modelcontextprotocol/clientInfo": {"name": "fdc-test", "version": "1.0.0"},
    }
    proc = subprocess.Popen(
        [sys.executable, "-m", "fdc_pydev_mcp.cli", "serve"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None
    try:
        def send_and_read(payload: dict) -> dict:
            proc.stdin.write(json.dumps(payload) + "\n")
            proc.stdin.flush()
            line = proc.stdout.readline()
            assert line, "stdout cerró prematuramente"
            assert len(line.encode("utf-8")) < 10 * 1024 * 1024
            return json.loads(line)

        discover = send_and_read({"jsonrpc": "2.0", "id": 1, "method": "server/discover", "params": {"_meta": meta}})
        caps = discover["result"]["capabilities"]
        assert discover["result"]["resultType"] == "complete"
        assert not caps.get("resources", {}).get("subscribe")
        assert not caps.get("tools", {}).get("listChanged")

        listed = send_and_read({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {"_meta": meta}})
        assert listed["result"]["resultType"] == "complete"
        listed_tools = {t["name"]: t for t in listed["result"]["tools"]}
        assert listed_tools["pydev_detect_project"]["inputSchema"]["additionalProperties"] is False
        assert listed_tools["pydev_detect_project"]["annotations"]["readOnlyHint"] is True

        called = send_and_read(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "pydev_detect_project", "arguments": {"project_root": str(tmp_path)}, "_meta": meta},
            }
        )
        assert called["result"]["isError"] is False
        assert called["result"]["resultType"] == "complete"
        assert called["result"]["structuredContent"]["status"] == "ok"

        sub_err = send_and_read(
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "subscriptions/listen",
                "params": {"notifications": {"toolsListChanged": True}, "_meta": meta},
            }
        )
        assert sub_err["error"]["code"] == -32601

        bad_params = send_and_read(
            {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"arguments": {}, "_meta": meta}}
        )
        assert bad_params["error"]["code"] == -32602

        proc.stdin.close()
        assert proc.wait(timeout=5) == 0
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)
