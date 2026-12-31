"""Pruebas empíricas sobre los 4 binarios CPython reales locales (3.12, 3.13, 3.14 y 3.15)."""

from __future__ import annotations

from pathlib import Path

from fdc_pydev_mcp.cpython_matrix import check_cpython_compat, resolve_cpython_binary


def test_all_four_cpython_binaries_present() -> None:
    """Confirma que los 4 intérpretes CPython objetivo están disponibles en disco."""
    for version in ("3.12", "3.13", "3.14", "3.15"):
        binary = resolve_cpython_binary(version)
        assert binary, f"Falta binario real para CPython {version}"
        assert Path(binary).is_file()


def test_real_compile_matrix_peps_750_758_798_810(tmp_path: Path) -> None:
    """Valida PEP 750, PEP 758, PEP 798 y PEP 810 con compile() real por versión."""
    cases = {
        "pep750.py": ("s = t'hola {1}'\n", {"3.12": True, "3.13": True, "3.14": False, "3.15": False}),
        "pep758_sin_as.py": (
            "try:\n    pass\nexcept ValueError, TypeError:\n    pass\n",
            {"3.12": True, "3.13": True, "3.14": False, "3.15": False},
        ),
        "pep758_con_as.py": (
            "try:\n    pass\nexcept ValueError, TypeError as exc:\n    raise exc\n",
            {"3.12": True, "3.13": True, "3.14": True, "3.15": True},
        ),
        "pep798.py": (
            "vals = [*[1, 2] for _ in range(2)]\n",
            {"3.12": True, "3.13": True, "3.14": True, "3.15": False},
        ),
        "pep810.py": (
            "lazy import json\n",
            {"3.12": True, "3.13": True, "3.14": True, "3.15": False},
        ),
    }

    for filename, (source, expectations) in cases.items():
        case_dir = tmp_path / filename.replace(".py", "")
        case_dir.mkdir(parents=True, exist_ok=True)
        (case_dir / filename).write_text(source, encoding="utf-8")
        for version, should_fail in expectations.items():
            result = check_cpython_compat(case_dir, target_python=version)
            has_compile_error = result["compile_errors_count"] > 0
            assert has_compile_error is should_fail, (
                f"{filename} en Python {version}: esperado error={should_fail}, obtenido={result}"
            )


def test_ast_compat_rules_and_typing_distinction(tmp_path: Path) -> None:
    """Distingue typing.no_type_check_decorator eliminado vs typing.ByteString deprecado y datetime.UTC."""
    (tmp_path / "legado.py").write_text(
        "import cgi\n"
        "from datetime import datetime\n"
        "from typing import ByteString, no_type_check_decorator\n"
        "from compression import zstd\n"
        "def ahora():\n"
        "    return datetime.utcnow()\n"
        "def leer(ruta):\n"
        "    with open(ruta, 'r') as fh:\n"
        "        return fh.read()\n",
        encoding="utf-8",
    )
    res_312 = check_cpython_compat(tmp_path, target_python="3.12")
    rules = {item["rule_id"] for item in res_312["findings"]}
    assert "PEP594_REMOVED_STDLIB" in rules
    assert "PY314_COMPRESSION_ZSTD_UNSUPPORTED" in rules
    assert "PY315_TYPING_NO_TYPE_CHECK_DECORATOR_REMOVED" in rules
    assert "PY_TYPING_BYTESTRING_DEPRECATED" in rules
    assert "PY_DATETIME_UTCNOW_DEPRECATED" in rules
    assert "PEP686_MISSING_UTF8_ENCODING" in rules
