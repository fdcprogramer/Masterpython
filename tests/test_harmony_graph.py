"""Pruebas de Slice 4: grafo E1..E5 sensible a versión HTMX 2.x/4.0, Flet 1.0+ y Dart."""

from __future__ import annotations

from pathlib import Path

from fdc_pydev_mcp.blueprints import get_scaffold_blueprint
from fdc_pydev_mcp.harmony_graph import scan_harmony_graph


def test_htmx4_vs_htmx2_version_sensitivity(tmp_path: Path) -> None:
    """Distingue reglas HTMX 4.0 de HTMX 2.x sin falsos positivos en :inherited."""
    v4_dir = tmp_path / "v4"
    v4_dir.mkdir()
    (v4_dir / "app.py").write_text(
        "from fasthtml.common import fast_app\n"
        "app, rt = fast_app(htmx4=True)\n"
        "@rt('/guardar')\n"
        "def guardar():\n"
        "    return 'ok'\n",
        encoding="utf-8",
    )
    (v4_dir / "base.html").write_text(
        '<script src="/static/htmx-4.0.min.js"></script>\n'
        '<body hx-headers=\'javascript:alert(1)\'>\n'
        '<form><button hx-delete="/inexistente">Borrar</button></form>\n'
        '<script>document.addEventListener("htmx:configRequest", () => {});</script>\n'
        "</body>\n",
        encoding="utf-8",
    )
    v4_res = scan_harmony_graph(v4_dir)
    v4_rules = {item["rule_id"] for item in v4_res["findings"]}
    assert v4_res["htmx_version"] == "4.x"
    assert {
        "HTMX4_INHERITED_HEADERS",
        "HTMX4_HEADERS_JS_SCHEME",
        "HTMX4_DELETE_MISSING_INCLUDE",
        "HTMX4_LEGACY_V2_EVENT",
        "HARM_ORPHAN_CONSUMER_ROUTE",
    } <= v4_rules

    v2_dir = tmp_path / "v2"
    v2_dir.mkdir()
    (v2_dir / "app.py").write_text(
        "from fasthtml.common import fast_app\n"
        "app, rt = fast_app(htmx4=False)\n"
        "@rt('/guardar')\n"
        "def guardar():\n"
        "    return 'ok'\n",
        encoding="utf-8",
    )
    (v2_dir / "base.html").write_text(
        '<script src="https://unpkg.com/htmx.org@2.0.4/dist/htmx.min.js"></script>\n'
        '<div hx-headers=\'{"X-CSRFToken": "abc"}\' hx-post="/guardar">OK</div>\n',
        encoding="utf-8",
    )
    v2_res = scan_harmony_graph(v2_dir)
    v2_rules = {item["rule_id"] for item in v2_res["findings"]}
    assert v2_res["htmx_version"] == "2.x"
    assert "HTMX4_INHERITED_HEADERS" not in v2_rules
    assert v2_rules == set()


def test_flet1_and_dart_contract_alignment(tmp_path: Path) -> None:
    """Detecta APIs obsoletas Flet 1.0+, desajustes Dart/DTO y valida planos."""
    (tmp_path / "dto.py").write_text(
        "from pydantic import BaseModel\n"
        "class PedidoOut(BaseModel):\n"
        "    total_price: float\n"
        "    customer_note: str | None = None\n"
        "def ruta():\n"
        "    return PedidoOut(total_price=1.0)\n",
        encoding="utf-8",
    )
    (tmp_path / "movil.py").write_text(
        "import flet as ft\n"
        "import subprocess\n"
        "def main(page):\n"
        "    page.go('/home')\n"
        "    return ft.ElevatedButton(text='Enviar')\n"
        "ft.app(main)\n",
        encoding="utf-8",
    )
    (tmp_path / "pedido.dart").write_text(
        "class Pedido {\n"
        "  final double totalPrice;\n"
        "  final String customerNote;\n"
        "  Pedido(this.totalPrice, this.customerNote);\n"
        "  factory Pedido.fromJson(Map<String, dynamic> json) =>\n"
        "    Pedido(json['totalPrice'], json['customerNote']);\n"
        "}\n",
        encoding="utf-8",
    )
    res = scan_harmony_graph(tmp_path)
    rules = {item["rule_id"] for item in res["findings"]}
    assert {
        "HARM_MONEY_FLOAT_PRECISION",
        "FLET1_DEPRECATED_FT_APP",
        "FLET1_DEPRECATED_PAGE_GO",
        "FLET1_BUTTON_TEXT_ARG",
        "FLET_MOBILE_BLOCKED_MODULE",
        "DART_MONEY_DOUBLE_PRECISION",
        "DART_NULLABILITY_MISMATCH",
        "DART_JSON_KEY_MISMATCH",
    } <= rules

    assert get_scaffold_blueprint("django")["status"] == "ok"
    assert get_scaffold_blueprint("inexistente")["status"] == "invalid"
