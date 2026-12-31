"""Verificación empírica CPython `3.12`–`3.15` usando `compile()` real y reglas AST por PEP."""

from __future__ import annotations

import ast
import json
import os
import shutil
import sys
from pathlib import Path
from typing import Any

from .safe_exec import ast_dotted_name, iter_repo_files, read_text_safe, run_cmd_safe

_POSIX_SYSTEM_PY_DIRS: tuple[str, ...] = ("/usr/bin", "/usr/local/bin", "/opt/homebrew/bin")


def _uv_python_dirs() -> list[Path]:
    """Devuelve las carpetas multiplataforma donde `uv` almacena intérpretes CPython."""
    dirs: list[Path] = []
    override = os.environ.get("UV_PYTHON_INSTALL_DIR", "").strip()
    if override:
        dirs.append(Path(override).expanduser())
    home = Path.home()
    dirs.append(home / ".local" / "share" / "uv" / "python")
    dirs.append(home / "Library" / "Application Support" / "uv" / "python")
    for env_key in ("APPDATA", "LOCALAPPDATA"):
        base = os.environ.get(env_key, "").strip()
        if base:
            dirs.append(Path(base) / "uv" / "python")
    return dirs


def _find_uv_python(key: str) -> list[str]:
    """Busca ejecutables CPython gestionados por `uv` compatibles con `key` (p. ej. '3.14')."""
    found: list[str] = []
    rel_candidates = (f"bin/python{key}", "bin/python", "python.exe")
    for base in _uv_python_dirs():
        if not base.is_dir():
            continue
        for entry in sorted(base.glob(f"cpython-{key}*"), reverse=True):
            for rel in rel_candidates:
                candidate = entry / rel
                if candidate.is_file():
                    found.append(str(candidate))
    return found

_PEP594_REMOVED_313: frozenset[str] = frozenset(
    {
        "aifc",
        "audioop",
        "cgi",
        "cgitb",
        "chunk",
        "crypt",
        "imghdr",
        "mailcap",
        "msilib",
        "nis",
        "nntplib",
        "ossaudiodev",
        "pipes",
        "sndhdr",
        "spwd",
        "sunau",
        "telnetlib",
        "uu",
        "xdrlib",
    }
)
_REMOVED_315_STDLIB: frozenset[str] = frozenset({"sre_compile", "sre_constants", "sre_parse"})
_LEGACY_AST_NODES: frozenset[str] = frozenset({"Num", "Str", "Bytes", "NameConstant", "Ellipsis"})
_PATHLIB_313: frozenset[str] = frozenset({"full_match", "parser", "from_uri", "UnsupportedOperation"})
_PATHLIB_314: frozenset[str] = frozenset({"info", "copy", "copy_into", "move", "move_into"})


def _parse_minor(version: str) -> tuple[int, int]:
    parts = (version or "3.12").split(".")
    try:
        major = int(parts[0])
        minor = int(parts[1]) if len(parts) > 1 else 12
        return major, minor
    except ValueError:
        return (3, 12)


def resolve_cpython_binary(target_version: str) -> str:
    """Resuelve dinámicamente el binario CPython real más cercano a `target_version`."""
    major, minor = _parse_minor(target_version)
    key = f"{major}.{minor}"
    candidates: list[str] = []
    which_hit = shutil.which(f"python{key}")
    if which_hit:
        candidates.append(which_hit)
    candidates.extend(_find_uv_python(key))
    for sys_dir in _POSIX_SYSTEM_PY_DIRS:
        candidates.append(f"{sys_dir}/python{key}")
    for candidate in candidates:
        if candidate and Path(candidate).is_file():
            return candidate
    if sys.version_info[:2] == (major, minor):
        return sys.executable
    return ""


def _compile_files_with_binary(python_bin: str, file_paths: list[tuple[str, str]], cwd: Path) -> list[dict[str, Any]]:
    """Compila una lista de `(rel, ruta_abs)` ejecutando `compile()` en el binario CPython real."""
    if not file_paths or not python_bin:
        return []
    script = (
        "import json, sys\n"
        "payload = json.loads(sys.argv[1])\n"
        "errors = []\n"
        "for rel, abspath in payload:\n"
        "    try:\n"
        "        with open(abspath, 'rb') as fh:\n"
        "            raw = fh.read()\n"
        "        if b'\\x00' in raw:\n"
        "            continue\n"
        "        compile(raw, rel, 'exec')\n"
        "    except SyntaxError as exc:\n"
        "        errors.append({'file': rel, 'line': int(exc.lineno or 1), 'message': exc.msg or 'SyntaxError'})\n"
        "    except (OSError, ValueError) as exc:\n"
        "        errors.append({'file': rel, 'line': 1, 'message': str(exc)})\n"
        "sys.stdout.write(json.dumps({'errors': errors, 'python': sys.version.split()[0]}))\n"
    )
    errors: list[dict[str, Any]] = []
    batch_size = 80
    for offset in range(0, len(file_paths), batch_size):
        chunk = file_paths[offset : offset + batch_size]
        res = run_cmd_safe(
            [python_bin, "-I", "-B", "-c", script, json.dumps(chunk)],
            cwd=cwd,
            timeout=30,
        )
        if not res["ok"]:
            errors.append(
                {
                    "file": chunk[0][0],
                    "line": 0,
                    "message": res["stderr"] or f"Fallo al invocar {python_bin}",
                }
            )
            continue
        try:
            data = json.loads(res["stdout"])
            errors.extend(data.get("errors", []))
        except json.JSONDecodeError:
            errors.append({"file": chunk[0][0], "line": 0, "message": "Respuesta JSON inválida de compile()."})
    return errors


def _make_hit(
    rel: str,
    line: int,
    rule_id: str,
    severity: str,
    message: str,
    evidence: str,
    remediation: str,
    doc_ref: str,
) -> dict[str, Any]:
    return {
        "file": rel,
        "line": line,
        "rule_id": rule_id,
        "severity": severity,
        "layer": "cross",
        "cwe": "",
        "message": message,
        "evidence": evidence.strip()[:180],
        "remediation": remediation,
        "doc_ref": doc_ref,
    }


def _scan_typing_import(
    node: ast.ImportFrom,
    rel: str,
    excerpt: str,
    hits: list[dict[str, Any]],
) -> None:
    if node.module != "typing":
        return
    for alias in node.names:
        if alias.name == "no_type_check_decorator":
            hits.append(
                _make_hit(
                    rel,
                    node.lineno,
                    "PY315_TYPING_NO_TYPE_CHECK_DECORATOR_REMOVED",
                    "high",
                    "typing.no_type_check_decorator fue eliminado en CPython 3.15.",
                    excerpt,
                    "Elimina el decorador obsoleto de typing.",
                    "https://docs.python.org/3.15/whatsnew/3.15.html",
                )
            )
        elif alias.name == "ByteString":
            hits.append(
                _make_hit(
                    rel,
                    node.lineno,
                    "PY_TYPING_BYTESTRING_DEPRECATED",
                    "medium",
                    "typing.ByteString está deprecado (retiro previsto en Python 3.17).",
                    excerpt,
                    "Usa collections.abc.Buffer o bytes | bytearray | memoryview.",
                    "https://docs.python.org/3.15/library/typing.html",
                )
            )


def _scan_zstd_import(
    node: ast.ImportFrom,
    rel: str,
    excerpt: str,
    target_tuple: tuple[int, int],
    hits: list[dict[str, Any]],
) -> None:
    if target_tuple >= (3, 14):
        return
    is_direct = node.module == "compression.zstd"
    is_from = node.module == "compression" and any(alias.name == "zstd" for alias in node.names)
    if is_direct or is_from:
        hits.append(
            _make_hit(
                rel,
                node.lineno,
                "PY314_COMPRESSION_ZSTD_UNSUPPORTED",
                "high",
                "compression.zstd requiere CPython 3.14+.",
                excerpt,
                "Usa zstandard como dependencia opcional o eleva requires-python a >=3.14.",
                "https://docs.python.org/3.14/library/compression.zstd.html",
            )
        )


def _scan_import_node(
    node: ast.Import | ast.ImportFrom,
    rel: str,
    lines: list[str],
    target_tuple: tuple[int, int],
    hits: list[dict[str, Any]],
) -> None:
    excerpt = lines[node.lineno - 1] if 1 <= node.lineno <= len(lines) else ""
    if getattr(node, "is_lazy", 0) and target_tuple < (3, 15):
        hits.append(
            _make_hit(
                rel,
                node.lineno,
                "PEP810_LAZY_IMPORT_UNSUPPORTED",
                "high",
                "lazy import (PEP 810) requiere CPython 3.15+.",
                excerpt,
                "Sustituye por importación estándar o diferida dentro de la función.",
                "https://peps.python.org/pep-0810/",
            )
        )

    if isinstance(node, ast.ImportFrom):
        _scan_zstd_import(node, rel, excerpt, target_tuple, hits)
        _scan_typing_import(node, rel, excerpt, hits)
        modules = [node.module.split(".")[0]] if node.module else []
    else:
        modules = [alias.name.split(".")[0] for alias in node.names]

    for top in modules:
        _scan_pep_version_imports(top, rel, node.lineno, excerpt, target_tuple, hits)


def _scan_pep_version_imports(
    top: str,
    rel: str,
    lineno: int,
    excerpt: str,
    target_tuple: tuple[int, int],
    hits: list[dict[str, Any]],
) -> None:
    if top == "annotationlib" and target_tuple < (3, 14):
        hits.append(
            _make_hit(
                rel,
                lineno,
                "PEP649_ANNOTATIONLIB_UNSUPPORTED",
                "high",
                "annotationlib (PEP 649/749) requiere CPython 3.14+.",
                excerpt,
                "Usa typing.get_type_hints() o eleva requires-python a >=3.14.",
                "https://peps.python.org/pep-0649/",
            )
        )
    elif top in _PEP594_REMOVED_313:
        hits.append(
            _make_hit(
                rel,
                lineno,
                "PEP594_REMOVED_STDLIB",
                "high",
                f"El módulo estándar '{top}' fue eliminado en Python 3.13 (PEP 594).",
                excerpt,
                "Reemplaza por una alternativa mantenida de biblioteca estándar o paquete externo.",
                "https://docs.python.org/3.13/whatsnew/3.13.html",
            )
        )
    elif top in _REMOVED_315_STDLIB:
        hits.append(
            _make_hit(
                rel,
                lineno,
                "PY315_REMOVED_SRE_MODULE",
                "high",
                f"El módulo interno '{top}' fue eliminado en Python 3.15.",
                excerpt,
                "Utiliza la API pública del módulo re.",
                "https://docs.python.org/3.15/whatsnew/3.15.html",
            )
        )


_PATH_RECEIVER_EXACT = frozenset({"path", "fpath", "p", "root", "candidate", "target", "base"})
_PATH_RECEIVER_SUFFIXES = ("_path", "_dir", "_file")


def _imports_pathlib(tree: ast.Module) -> bool:
    for node in ast.walk(tree):
        if isinstance(node, ast.Import) and any(a.name == "pathlib" for a in node.names):
            return True
        if isinstance(node, ast.ImportFrom) and node.module == "pathlib":
            return True
    return False


def _is_pathlib_receiver(recv_node: ast.AST) -> bool:
    if isinstance(recv_node, ast.Call):
        callee = ast_dotted_name(recv_node.func).split(".")[-1]
        return callee in {"Path", "PurePath", "PosixPath", "WindowsPath", "PurePosixPath", "PureWindowsPath"}
    if isinstance(recv_node, ast.Name):
        name = recv_node.id.lower()
        return name in _PATH_RECEIVER_EXACT or name.endswith(_PATH_RECEIVER_SUFFIXES)
    return False


def _check_open_utf8(node: ast.Call, rel: str, excerpt: str, hits: list[dict[str, Any]]) -> None:
    mode = node.args[1].value if len(node.args) >= 2 and isinstance(node.args[1], ast.Constant) else "r"
    is_binary = isinstance(mode, str) and "b" in mode
    has_enc = any(kw.arg == "encoding" for kw in node.keywords)
    if not is_binary and not has_enc:
        hits.append(
            _make_hit(
                rel,
                node.lineno,
                "PEP686_MISSING_UTF8_ENCODING",
                "low",
                "open() en modo texto sin encoding='utf-8' explícito para compatibilidad <3.15.",
                excerpt,
                "Añade encoding='utf-8' para evitar diferencias entre plataformas.",
                "https://peps.python.org/pep-0686/",
            )
        )


def _check_versioned_builtin_calls(
    dotted: str,
    lineno: int,
    rel: str,
    excerpt: str,
    target_tuple: tuple[int, int],
    hits: list[dict[str, Any]],
) -> None:
    if dotted == "sys._is_gil_enabled" and target_tuple < (3, 13):
        hits.append(
            _make_hit(
                rel,
                lineno,
                "PEP779_FREE_THREAD_API_UNSUPPORTED",
                "high",
                "sys._is_gil_enabled() (PEP 703/779) requiere CPython 3.13+.",
                excerpt,
                "Comprueba hasattr(sys, '_is_gil_enabled') antes de invocarlo.",
                "https://peps.python.org/pep-0779/",
            )
        )
    elif dotted == "ctypes.PyDLL" and target_tuple >= (3, 14):
        hits.append(
            _make_hit(
                rel,
                lineno,
                "PEP803_FREETHREAD_ABI_REVIEW",
                "info",
                "ctypes.PyDLL en 3.14+ requiere verificar compatibilidad ABI3T (PEP 803) en modo sin GIL.",
                excerpt,
                "Valida que la extensión C soporte Py_MOD_GIL_NOT_USED / abi3t.",
                "https://peps.python.org/pep-0803/",
            )
        )
    elif dotted == "frozendict" and target_tuple < (3, 15):
        hits.append(
            _make_hit(
                rel,
                lineno,
                "PEP814_FROZENDICT_UNSUPPORTED",
                "high",
                "El builtin frozendict (PEP 814) requiere CPython 3.15+.",
                excerpt,
                "Usa types.MappingProxyType en CPython 3.12-3.14.",
                "https://peps.python.org/pep-0814/",
            )
        )


def _scan_call_compat(
    node: ast.Call,
    rel: str,
    excerpt: str,
    target_tuple: tuple[int, int],
    hits: list[dict[str, Any]],
) -> None:
    dotted = ast_dotted_name(node.func)
    if dotted in {"datetime.utcnow", "datetime.datetime.utcnow"}:
        hits.append(
            _make_hit(
                rel,
                node.lineno,
                "PY_DATETIME_UTCNOW_DEPRECATED",
                "medium",
                "datetime.utcnow() está deprecado en Python 3.12-3.15.",
                excerpt,
                "Usa datetime.now(datetime.UTC).",
                "https://docs.python.org/3.12/library/datetime.html#datetime.UTC",
            )
        )
    elif dotted == "open" and target_tuple < (3, 15):
        _check_open_utf8(node, rel, excerpt, hits)
    elif dotted == "pkgutil.find_loader":
        hits.append(
            _make_hit(
                rel,
                node.lineno,
                "PY314_PKGUTIL_FIND_LOADER_REMOVED",
                "high",
                "pkgutil.find_loader() fue eliminado en Python 3.14.",
                excerpt,
                "Reemplaza por importlib.util.find_spec().",
                "https://docs.python.org/3.14/whatsnew/3.14.html",
            )
        )
    else:
        _check_versioned_builtin_calls(dotted, node.lineno, rel, excerpt, target_tuple, hits)


def _scan_attr_compat(
    node: ast.Attribute,
    rel: str,
    excerpt: str,
    target_tuple: tuple[int, int],
    has_pathlib: bool,
    hits: list[dict[str, Any]],
) -> None:
    dotted = ast_dotted_name(node)
    if dotted == "typing.no_type_check_decorator":
        hits.append(
            _make_hit(
                rel,
                node.lineno,
                "PY315_TYPING_NO_TYPE_CHECK_DECORATOR_REMOVED",
                "high",
                "typing.no_type_check_decorator fue eliminado en CPython 3.15.",
                excerpt,
                "Elimina el uso del decorador obsoleto.",
                "https://docs.python.org/3.15/whatsnew/3.15.html",
            )
        )
    elif dotted == "typing.ByteString":
        hits.append(
            _make_hit(
                rel,
                node.lineno,
                "PY_TYPING_BYTESTRING_DEPRECATED",
                "medium",
                "typing.ByteString está deprecado (retiro previsto en Python 3.17).",
                excerpt,
                "Usa collections.abc.Buffer o bytes | bytearray | memoryview.",
                "https://docs.python.org/3.15/library/typing.html",
            )
        )
    elif isinstance(node.value, ast.Name) and node.value.id == "ast" and node.attr in _LEGACY_AST_NODES:
        hits.append(
            _make_hit(
                rel,
                node.lineno,
                "PY314_AST_LEGACY_NODE",
                "high",
                f"ast.{node.attr} fue eliminado en Python 3.14.",
                excerpt,
                "Usa ast.Constant y su atributo .value.",
                "https://docs.python.org/3.14/library/ast.html",
            )
        )
    elif has_pathlib and _is_pathlib_receiver(node.value):
        _scan_pathlib_attr(node, rel, excerpt, target_tuple, hits)


def _scan_pathlib_attr(
    node: ast.Attribute,
    rel: str,
    excerpt: str,
    target_tuple: tuple[int, int],
    hits: list[dict[str, Any]],
) -> None:
    if node.attr in _PATHLIB_313 and target_tuple < (3, 13):
        hits.append(
            _make_hit(
                rel,
                node.lineno,
                "PY313_PATHLIB_API_UNSUPPORTED",
                "medium",
                f"pathlib.{node.attr} requiere CPython 3.13+.",
                excerpt,
                "Verifica la versión de Python o usa un respaldo compatible con 3.12.",
                "https://docs.python.org/3.13/library/pathlib.html",
            )
        )
    elif node.attr in _PATHLIB_314 and target_tuple < (3, 14):
        hits.append(
            _make_hit(
                rel,
                node.lineno,
                "PY314_PATHLIB_API_UNSUPPORTED",
                "medium",
                f"pathlib.{node.attr} requiere CPython 3.14+.",
                excerpt,
                "Usa shutil o eleva requires-python a >=3.14.",
                "https://docs.python.org/3.14/library/pathlib.html",
            )
        )
    elif node.attr == "is_reserved":
        hits.append(
            _make_hit(
                rel,
                node.lineno,
                "PY315_PATHLIB_IS_RESERVED_REMOVED",
                "medium",
                "PurePath.is_reserved() fue eliminado en Python 3.15.",
                excerpt,
                "Usa os.path.isreserved() cuando corresponda.",
                "https://docs.python.org/3.15/library/pathlib.html",
            )
        )


def _has_pep798_unpacking(node: ast.AST) -> bool:
    if isinstance(node, (ast.ListComp, ast.SetComp)):
        return isinstance(node.elt, ast.Starred)
    if isinstance(node, ast.DictComp):
        return node.key is None
    return False


def _has_pep758_unparenthesized_except(node: ast.ExceptHandler, lines: list[str]) -> bool:
    if node.type is None or node.name is not None or not isinstance(node.type, ast.Tuple):
        return False
    header = lines[node.lineno - 1] if 1 <= node.lineno <= len(lines) else ""
    stripped = header.lstrip()
    return stripped.startswith("except ") and not stripped.startswith("except (")


def _defines_local_frozendict(tree: ast.Module) -> bool:
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and any((a.asname or a.name) == "frozendict" for a in node.names):
            return True
        if isinstance(node, (ast.ClassDef, ast.FunctionDef)) and node.name == "frozendict":
            return True
    return False


def _scan_syntax_pep_nodes(
    node: ast.AST,
    rel: str,
    lines: list[str],
    excerpt: str,
    target_tuple: tuple[int, int],
    hits: list[dict[str, Any]],
) -> None:
    if type(node).__name__ == "TemplateStr" and target_tuple < (3, 14):
        hits.append(
            _make_hit(
                rel,
                int(getattr(node, "lineno", 1)),
                "PEP750_TSTRING_UNSUPPORTED",
                "high",
                "Las plantillas t'...' (PEP 750) requieren CPython 3.14+.",
                excerpt,
                "Usa consultas parametrizadas o eleva requires-python a >=3.14.",
                "https://peps.python.org/pep-0750/",
            )
        )
    elif isinstance(node, ast.ExceptHandler) and target_tuple < (3, 14):
        if _has_pep758_unparenthesized_except(node, lines):
            hits.append(
                _make_hit(
                    rel,
                    node.lineno,
                    "PEP758_EXCEPT_UNSUPPORTED",
                    "high",
                    "except E1, E2: sin paréntesis (PEP 758) requiere CPython 3.14+.",
                    excerpt,
                    "Envuelve las excepciones entre paréntesis: except (E1, E2):.",
                    "https://peps.python.org/pep-0758/",
                )
            )
    elif target_tuple < (3, 15) and _has_pep798_unpacking(node):
        hits.append(
            _make_hit(
                rel,
                int(getattr(node, "lineno", 1)),
                "PEP798_COMP_UNPACKING_UNSUPPORTED",
                "high",
                "Desempaquetado en comprensiones (PEP 798) requiere CPython 3.15+.",
                excerpt,
                "Sustituye por bucles o itertools.chain.from_iterable().",
                "https://peps.python.org/pep-0798/",
            )
        )


def _scan_ast_compat_rules(
    tree: ast.Module,
    rel: str,
    lines: list[str],
    target_tuple: tuple[int, int],
) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    has_pathlib = _imports_pathlib(tree)
    has_local_frozendict = _defines_local_frozendict(tree)
    for node in ast.walk(tree):
        lineno = int(getattr(node, "lineno", 0) or 0)
        excerpt = lines[lineno - 1] if 1 <= lineno <= len(lines) else ""
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            _scan_import_node(node, rel, lines, target_tuple, hits)
        elif isinstance(node, ast.Call):
            if ast_dotted_name(node.func) == "frozendict" and has_local_frozendict:
                continue
            _scan_call_compat(node, rel, excerpt, target_tuple, hits)
        elif isinstance(node, ast.Attribute):
            _scan_attr_compat(node, rel, excerpt, target_tuple, has_pathlib, hits)
        else:
            _scan_syntax_pep_nodes(node, rel, lines, excerpt, target_tuple, hits)
    return hits


def check_cpython_compat(
    repo_root: Path,
    target_python: str = "3.12",
    *,
    scope: tuple[str, ...] = (),
    include_tests: bool = False,
) -> dict[str, Any]:
    """Ejecuta `compile()` en el binario CPython real y aplica reglas AST diferenciales."""
    root = repo_root.resolve()
    target_tuple = _parse_minor(target_python)
    python_bin = resolve_cpython_binary(target_python)
    files, _ = iter_repo_files(root, scope=scope, include_tests=include_tests)
    py_files = [fpath for fpath in files if fpath.suffix.lower() == ".py"]

    compile_inputs: list[tuple[str, str]] = []
    findings: list[dict[str, Any]] = []
    non_utf8_files: list[str] = []

    for fpath in py_files:
        rel = fpath.relative_to(root).as_posix()
        text, encoding = read_text_safe(fpath)
        if text is None:
            continue
        if encoding == "latin-1":
            non_utf8_files.append(rel)
        compile_inputs.append((rel, str(fpath)))
        try:
            tree = ast.parse(text, filename=rel)
            findings.extend(_scan_ast_compat_rules(tree, rel, text.splitlines(), target_tuple))
        except SyntaxError:
            # Los errores de sintaxis los confirma el binario CPython real en compile().
            continue

    compile_errors = _compile_files_with_binary(python_bin, compile_inputs, root)
    for err in compile_errors:
        findings.append(
            _make_hit(
                err["file"],
                int(err["line"] or 1),
                "CPYTHON_COMPILE_ERROR",
                "critical",
                f"Error de compilación en Python {target_python}: {err['message']}",
                err["message"],
                f"Adapta la sintaxis para que compile limpiamente en CPython {target_python}.",
                f"https://docs.python.org/{target_python}/",
            )
        )

    return {
        "target_python": target_python,
        "python_binary": python_bin,
        "files_checked": len(compile_inputs),
        "compile_errors_count": len(compile_errors),
        "non_utf8_files": non_utf8_files,
        "findings": findings,
    }
