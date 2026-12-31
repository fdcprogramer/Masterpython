"""Pruebas de regresión de auditoría integral de Masterpython (`v1.0.0`)."""

from __future__ import annotations

import ast
import json
import subprocess
import sys
from pathlib import Path

from fdc_pydev_mcp.anti_hallucination import run_disprove_pass
from fdc_pydev_mcp.clean_lexicon import analyze_clean_code_and_lexicon
from fdc_pydev_mcp.cpython_matrix import _scan_ast_compat_rules, check_cpython_compat
from fdc_pydev_mcp.docs_engine import introspect_venv_symbol
from fdc_pydev_mcp.harmony_graph import scan_harmony_graph
from fdc_pydev_mcp.security_rules import analyze_security_rules
from fdc_pydev_mcp.server import mcp
from fdc_pydev_mcp.transactions import postflight_verify


def test_masterpython_identity_and_stdio_server_info() -> None:
    """Verifica el renombrado del servidor MCP a `Masterpython` en memoria y stdio."""
    assert mcp.name == "Masterpython"
    meta = {
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientCapabilities": {},
        "io.modelcontextprotocol/clientInfo": {"name": "audit-check", "version": "1.0.0"},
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
        proc.stdin.write(
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "server/discover", "params": {"_meta": meta}}) + "\n"
        )
        proc.stdin.flush()
        resp = json.loads(proc.stdout.readline())
        server_info = resp["result"]["_meta"]["io.modelcontextprotocol/serverInfo"]
        assert server_info["name"] == "Masterpython"
        proc.stdin.close()
        assert proc.wait(timeout=5) == 0
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)


def test_non_executable_comment_evidence_flagged(tmp_path: Path) -> None:
    """Comprueba que citas compuestas solo por comentarios marquen executable_lines_present=False."""
    (tmp_path / "solo_comentario.py").write_text("# linea solo comentada\nvalor = 1\n", encoding="utf-8")
    res = run_disprove_pass(
        tmp_path,
        file_rel="solo_comentario.py",
        start_line=1,
        end_line=1,
        category="security",
        claim_summary="Posible vulnerabilidad en comentario",
        literal_excerpt="# linea solo comentada",
    )
    assert res["verified"] is True
    assert res["executable_lines_present"] is False


def test_venv_introspection_uses_importlib_metadata() -> None:
    """Verifica que la introspección `.venv` obtenga versión de paquetes sin `__version__`."""
    info = introspect_venv_symbol(sys.executable, "mcp", "Client")
    assert info["available"] is True
    assert info["found"] is True
    assert info["version"].startswith("2.")


def test_extended_pep_ast_rules(tmp_path: Path) -> None:
    """Valida reglas AST para PEPs 649, 779, 803, 814 y 798 (sintaxis real en Python 3.12+)."""
    code = (
        "import annotationlib\n"
        "import ctypes\n"
        "import sys\n"
        "gil = sys._is_gil_enabled()\n"
        "tabla = frozendict({'a': 1})\n"
    )
    (tmp_path / "peps.py").write_text(code, encoding="utf-8")
    res_312 = check_cpython_compat(tmp_path, target_python="3.12")
    rules_312 = {item["rule_id"] for item in res_312["findings"]}
    assert {
        "PEP649_ANNOTATIONLIB_UNSUPPORTED",
        "PEP779_FREE_THREAD_API_UNSUPPORTED",
        "PEP814_FROZENDICT_UNSUPPORTED",
    } <= rules_312

    (tmp_path / "abi.py").write_text("import ctypes\nlib = ctypes.PyDLL('libc.so.6')\n", encoding="utf-8")
    res_314 = check_cpython_compat(tmp_path, target_python="3.14")
    assert any(item["rule_id"] == "PEP803_FREETHREAD_ABI_REVIEW" for item in res_314["findings"])

    comp_ast = ast.ListComp(
        elt=ast.Starred(value=ast.Name(id="x", ctx=ast.Load()), ctx=ast.Load(), lineno=1, col_offset=1),
        generators=[],
        lineno=1,
        col_offset=0,
    )
    mod = ast.Module(body=[ast.Expr(value=comp_ast, lineno=1, col_offset=0)], type_ignores=[])
    hits = _scan_ast_compat_rules(mod, "comp.py", ["[*x for x in []]"], (3, 12))
    assert any(item["rule_id"] == "PEP798_COMP_UNPACKING_UNSUPPORTED" for item in hits)


def test_security_interprocedural_aead_env_csp_and_cookies(tmp_path: Path) -> None:
    """Verifica trazado interprocedural, AES-256-GCM, os.environ, CSP y cookies Django."""
    (tmp_path / "servicio.py").write_text(
        "import os\n"
        "from fastapi import FastAPI\n"
        "from cryptography.hazmat.primitives.ciphers.aead import AESGCM\n"
        "app = FastAPI()\n"
        "SESSION_COOKIE_HTTPONLY = False\n"
        "SECURE_CSP = \"default-src 'self' 'unsafe-eval'\"\n"
        "os.environ['API_SECRET'] = 'supersecreto12345'\n"
        "cipher = AESGCM(b'clave_corta_16by')\n"
        "def ejecutar_sql(cursor, filtro):\n"
        "    cursor.execute(f'SELECT * FROM items WHERE nombre = {filtro}')\n"
        "@app.get('/items')\n"
        "def listar(cursor, filtro: str):\n"
        "    return ejecutar_sql(cursor, filtro)\n",
        encoding="utf-8",
    )
    sec = analyze_security_rules(tmp_path, frameworks={"fastapi", "django"})
    rules = {item["rule_id"] for item in sec["findings"]}
    assert {
        "DJANGO_INSECURE_COOKIE_SETTING",
        "SEC_CSP_UNSAFE_DIRECTIVE",
        "SEC_ENVIRON_SECRET_EXPOSURE",
        "SEC_AES256GCM_INVALID_KEY_SIZE",
        "SEC_INTERPROCEDURAL_TAINT_SINK",
    } <= rules


def test_harmony_e4_flet_services_dart_utc_and_pep8_naming(tmp_path: Path) -> None:
    """Verifica nodos E4, servicios Flet <1.0, DateTime sin toUtc y clases snake_case."""
    (tmp_path / "api.py").write_text(
        "from datetime import datetime\n"
        "from fastapi import Depends, FastAPI\n"
        "from pydantic import BaseModel\n"
        "import flet as ft\n"
        "app = FastAPI()\n"
        "class modelo_invalido(BaseModel):\n"
        "    created_at: datetime\n"
        "def vista(page, user=Depends(lambda: 'ok')):\n"
        "    page.set_clipboard('x')\n"
        "    return ft.run(lambda p: None)\n",
        encoding="utf-8",
    )
    (tmp_path / "cliente.dart").write_text(
        "class Evento {\n"
        "  final DateTime createdAt;\n"
        "  Evento(this.createdAt);\n"
        "  factory Evento.crear(String iso) => Evento(DateTime.parse(iso));\n"
        "}\n",
        encoding="utf-8",
    )
    graph = scan_harmony_graph(tmp_path)
    rules = {item["rule_id"] for item in graph["findings"]}
    assert graph["node_counts"]["E4"] >= 1
    assert "FLET1_DEPRECATED_PAGE_SERVICE" in rules
    assert "DART_DATETIME_MISSING_UTC" in rules

    cln = analyze_clean_code_and_lexicon(tmp_path)
    assert any(item["rule_id"] == "CLEAN_PEP8_NAMING" for item in cln["findings"])


def test_postflight_runs_django_check_deploy_when_present(tmp_path: Path) -> None:
    """Comprueba que postflight_verify ejecute `manage.py check --deploy` si existe .venv."""
    import venv

    venv.create(tmp_path / ".venv", with_pip=False)
    (tmp_path / "manage.py").write_text(
        "import sys\nprint('deploy_checked:', ' '.join(sys.argv[1:]))\n",
        encoding="utf-8",
    )
    res = postflight_verify(tmp_path, target_python="3.12", run_ruff=False, run_pytest=False)
    assert "django_check_deploy" in res["checks"]
    assert res["checks"]["django_check_deploy"]["ok"] is True
    assert "check --deploy" in res["checks"]["django_check_deploy"]["output"]
