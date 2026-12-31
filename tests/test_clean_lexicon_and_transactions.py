"""Pruebas de Slice 3 (clean_lexicon) — se ampliará con transacciones en Slice 4."""

from __future__ import annotations

from pathlib import Path

from fdc_pydev_mcp.clean_lexicon import analyze_clean_code_and_lexicon


def test_clean_lexicon_detects_dead_code_duplicates_and_spanglish(tmp_path: Path) -> None:
    """Detecta imports sin uso, código inalcanzable, duplicados AST, open sin with y Spanglish."""
    (tmp_path / "sucio.py").write_text(
        "import os\n"
        "def obtener_user_order(dato):\n"
        "    a = dato + 1\n"
        "    b = a * 2\n"
        "    c = b - 3\n"
        "    d = str(c)\n"
        "    return d\n"
        "def calcular_precio_cliente(valor):\n"
        "    p = valor + 1\n"
        "    q = p * 2\n"
        "    r = q - 3\n"
        "    s = str(r)\n"
        "    return s\n"
        "def con_muerto():\n"
        "    return 1\n"
        "    x = 99\n"
        "def foo(ruta):\n"
        "    fh = open(ruta, 'r', encoding='utf-8')\n"
        "    return fh.read()\n"
        "async def lenta():\n"
        "    import time\n"
        "    time.sleep(1)\n",
        encoding="utf-8",
    )
    res = analyze_clean_code_and_lexicon(tmp_path)
    rules = {item["rule_id"] for item in res["findings"]}
    assert "CLEAN_UNUSED_IMPORT" in rules
    assert "CLEAN_UNREACHABLE_CODE" in rules
    assert "CLEAN_DUPLICATE_AST" in rules
    assert "CLEAN_OPEN_WITHOUT_WITH" in rules
    assert "CLEAN_SYNC_BLOCKING_IN_ASYNC" in rules
    assert "LEXICON_SPANGLISH_IDENTIFIER" in rules
    assert "LEXICON_GENERIC_PLACEHOLDER" in rules
    assert res["dead_code"] >= 2
    assert res["duplicate_clusters"] == 1


def test_preflight_floor_guard_and_postflight_no_cache(tmp_path: Path) -> None:
    """Valida preflight E1..E5, floor_guard_diff y postflight sin crear cachés en disco."""
    import subprocess

    from fdc_pydev_mcp.transactions import floor_guard_diff, postflight_verify, preflight_edit

    (tmp_path / "CONSTRAINTS.md").write_text("- min_coverage >= 80\n", encoding="utf-8")
    (tmp_path / "modelos.py").write_text(
        "def calcular_impuesto(monto: int) -> int:\n"
        "    return monto\n",
        encoding="utf-8",
    )
    (tmp_path / "servicio.py").write_text(
        "from modelos import calcular_impuesto\n"
        "def procesar(total: int) -> int:\n"
        "    return calcular_impuesto(total)\n",
        encoding="utf-8",
    )
    (tmp_path / "test_servicio.py").write_text(
        "from servicio import procesar\n"
        "def test_ok() -> None:\n"
        "    assert procesar(5) == 5\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "init", "-b", "main"], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "T"], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "t@t"], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(["git", "add", "-A"], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "base"], cwd=tmp_path, check=True, capture_output=True)

    pre = preflight_edit(tmp_path, ["modelos.py"], ["calcular_impuesto"])
    assert pre["status"] == "ok"
    assert "servicio.py" in pre["importers"]
    assert any(item["file"] == "servicio.py" for item in pre["symbol_callers"])

    before = sorted(p.relative_to(tmp_path).as_posix() for p in tmp_path.rglob("*") if ".git" not in p.parts)
    post = postflight_verify(tmp_path, target_python="3.12", run_ruff=True, run_pytest=True)
    after = sorted(p.relative_to(tmp_path).as_posix() for p in tmp_path.rglob("*") if ".git" not in p.parts)
    assert post["status"] == "ok"
    assert after == before
    assert not (tmp_path / ".ruff_cache").exists()
    assert not (tmp_path / ".pytest_cache").exists()
    assert not list(tmp_path.rglob("__pycache__"))

    # Provoca violaciones de Floor Guard (supresión, relajación de CONSTRAINTS y print).
    bad_ref = floor_guard_diff(tmp_path, base_ref="--exec=evil")
    assert bad_ref["passed"] is False

    (tmp_path / "CONSTRAINTS.md").write_text("- min_coverage >= 40\n", encoding="utf-8")
    (tmp_path / "servicio.py").write_text(
        "from modelos import calcular_impuesto\n"
        "def procesar(total: int) -> int:  # type: ignore\n"
        "    print(total)\n"
        "    return calcular_impuesto(total)\n",
        encoding="utf-8",
    )
    fg = floor_guard_diff(tmp_path)
    kinds = {item["kind"] for item in fg["violations"]}
    assert fg["passed"] is False
    assert "umbral_constraints_relajado" in kinds
    assert "supresion_nueva" in kinds
    assert "print_produccion" in kinds

