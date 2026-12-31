"""Auditoría de código muerto, duplicados AST, deuda PEP 8 y congruencia léxica de negocio."""

from __future__ import annotations

import ast
import hashlib
import io
import re
import tokenize
from collections import defaultdict
from pathlib import Path
from typing import Any

from .safe_exec import ast_dotted_name, iter_ast_function_scope, iter_repo_files, read_text_safe

_ES_TOKENS = frozenset(
    {
        "usuario",
        "usuarios",
        "cliente",
        "clientes",
        "pedido",
        "pedidos",
        "factura",
        "facturas",
        "cuenta",
        "cuentas",
        "saldo",
        "pago",
        "pagos",
        "producto",
        "productos",
        "inventario",
        "obtener",
        "crear",
        "actualizar",
        "eliminar",
        "guardar",
        "listar",
        "validar",
        "buscar",
        "calcular",
        "procesar",
        "enviar",
        "orden",
        "ordenes",
        "clave",
        "permiso",
        "permisos",
    }
)
_EN_TOKENS = frozenset(
    {
        "user",
        "users",
        "customer",
        "customers",
        "order",
        "orders",
        "invoice",
        "invoices",
        "account",
        "accounts",
        "balance",
        "payment",
        "payments",
        "product",
        "products",
        "inventory",
        "fetch",
        "create",
        "update",
        "delete",
        "save",
        "validate",
        "search",
        "calculate",
        "process",
        "send",
        "price",
        "password",
        "permission",
        "permissions",
    }
)
_GENERIC_NAMES = frozenset({"foo", "bar", "baz", "temp_func", "helper1", "helper2", "do_stuff", "misc_util"})
_BLOCKING_CALLS = frozenset(
    {
        "time.sleep",
        "requests.get",
        "requests.post",
        "requests.put",
        "requests.delete",
        "subprocess.run",
        "urllib.request.urlopen",
    }
)
_DEBUG_CALL_RE = re.compile(r"^\s*(?:breakpoint\s*\(|pdb\.set_trace\s*\(|ipdb\.set_trace\s*\()")
_COMMENTED_CODE_START_RE = re.compile(
    r"^#\s*(?:def |class |return |import |from |if |elif |for |while |[A-Za-z_][A-Za-z0-9_.]*\s*=)"
)


def _split_identifier_tokens(name: str) -> list[str]:
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name)
    return [tok for tok in spaced.lower().split("_") if tok]


def _cyclomatic_complexity(node: ast.AST) -> int:
    score = 1
    for child in ast.walk(node):
        if isinstance(
            child,
            (
                ast.If,
                ast.For,
                ast.AsyncFor,
                ast.While,
                ast.ExceptHandler,
                ast.With,
                ast.AsyncWith,
                ast.IfExp,
                ast.Match,
            ),
        ):
            score += 1
        elif isinstance(child, ast.BoolOp):
            score += max(0, len(child.values) - 1)
        elif isinstance(child, ast.comprehension):
            score += 1 + len(child.ifs)
    return score


def _normalized_ast_signature(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> str:
    """Calcula una firma AST estructural ignorando nombres locales pero conservando llamadas."""
    call_ids = {id(node.func) for node in ast.walk(fn) if isinstance(node, ast.Call)}
    tokens: list[str] = []
    for node in ast.walk(fn):
        if isinstance(node, ast.Constant):
            tokens.append(f"Const:{type(node.value).__name__}")
        elif isinstance(node, ast.Name):
            tokens.append(f"CallFn:{node.id}" if id(node) in call_ids else "Name")
        elif isinstance(node, ast.arg):
            tokens.append("Arg")
        elif isinstance(node, ast.Attribute):
            prefix = "CallAttr" if id(node) in call_ids else "Attr"
            tokens.append(f"{prefix}:{node.attr}")
        else:
            tokens.append(type(node).__name__)
    return hashlib.sha256("|".join(tokens).encode("utf-8")).hexdigest()[:16]


def _extract_comment_lines(text: str) -> dict[int, str]:
    comments: dict[int, str] = {}
    try:
        for tok in tokenize.generate_tokens(io.StringIO(text).readline):
            if tok.type == tokenize.COMMENT:
                comments[tok.start[0]] = tok.string
    except (tokenize.TokenError, IndentationError):
        return {}
    return comments


def _exported_all_names(tree: ast.Module) -> set[str]:
    exported: set[str] = set()
    for node in ast.walk(tree):
        value_node: ast.AST | None = None
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "__all__" for t in node.targets):
            value_node = node.value
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.target.id == "__all__":
            value_node = node.value
        if isinstance(value_node, (ast.List, ast.Tuple, ast.Set)):
            for elt in value_node.elts:
                if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                    exported.add(elt.value)
    return exported


def _make_finding(
    rel: str,
    line: int,
    rule_id: str,
    severity: str,
    message: str,
    evidence: str,
    remediation: str,
) -> dict[str, Any]:
    return {
        "file": rel,
        "line": max(1, int(line)) if rel else max(0, int(line)),
        "rule_id": rule_id,
        "severity": severity,
        "layer": "cross",
        "cwe": "",
        "message": message,
        "evidence": evidence.strip()[:180],
        "remediation": remediation,
        "doc_ref": "PEP 8",
    }


def _flush_comment_streak(
    rel: str,
    streak_start: int,
    streak: int,
    lines: list[str],
    findings: list[dict[str, Any]],
) -> int:
    if streak < 5:
        return 0
    findings.append(
        _make_finding(
            rel,
            streak_start,
            "CLEAN_COMMENTED_CODE_BLOCK",
            "low",
            f"Bloque de código comentado ({streak} líneas).",
            lines[streak_start - 1],
            "Elimina el código muerto y confía en el historial de Git.",
        )
    )
    return 1


def _scan_debug_and_commented_blocks(rel: str, text: str, lines: list[str], findings: list[dict[str, Any]]) -> int:
    comments = _extract_comment_lines(text)
    dead = 0
    streak = 0
    streak_start = 0
    for idx, line in enumerate(lines, 1):
        if _DEBUG_CALL_RE.search(line):
            findings.append(
                _make_finding(
                    rel,
                    idx,
                    "CLEAN_DEBUG_ARTIFACT",
                    "medium",
                    "Llamada de depuración olvidada en código de producción.",
                    line,
                    "Elimina breakpoint()/pdb.set_trace() antes de integrar cambios.",
                )
            )
            dead += 1
        comment_txt = comments.get(idx, "").strip()
        if comment_txt and line.strip() == comment_txt and _COMMENTED_CODE_START_RE.match(comment_txt):
            streak_start = idx if streak == 0 else streak_start
            streak += 1
        else:
            dead += _flush_comment_streak(rel, streak_start, streak, lines, findings)
            streak = 0
    dead += _flush_comment_streak(rel, streak_start, streak, lines, findings)
    return dead


def _collect_imports_and_uses(tree: ast.Module) -> tuple[dict[str, int], set[str]]:
    imported: dict[str, int] = {}
    used_names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported[alias.asname or alias.name.split(".")[0]] = node.lineno
        elif isinstance(node, ast.ImportFrom) and node.module != "__future__":
            for alias in node.names:
                if alias.name != "*":
                    imported[alias.asname or alias.name] = node.lineno
        elif isinstance(node, ast.Name):
            used_names.add(node.id)
    return imported, used_names


def _scan_unused_imports(
    fpath: Path,
    rel: str,
    tree: ast.Module,
    lines: list[str],
    findings: list[dict[str, Any]],
) -> int:
    if fpath.name == "__init__.py":
        return 0
    imported, used_names = _collect_imports_and_uses(tree)
    exported_all = _exported_all_names(tree)
    dead = 0
    for sym, lineno in imported.items():
        if sym in used_names or sym in exported_all or sym.startswith("_"):
            continue
        findings.append(
            _make_finding(
                rel,
                lineno,
                "CLEAN_UNUSED_IMPORT",
                "low",
                f"Importación no utilizada '{sym}'.",
                lines[lineno - 1] if 1 <= lineno <= len(lines) else sym,
                "Elimina la importación innecesaria.",
            )
        )
        dead += 1
    return dead


def _scan_open_leaks(rel: str, tree: ast.Module, lines: list[str], findings: list[dict[str, Any]]) -> int:
    with_calls = {
        id(sub)
        for node in ast.walk(tree)
        if isinstance(node, (ast.With, ast.AsyncWith))
        for item in node.items
        for sub in ast.walk(item.context_expr)
        if isinstance(sub, ast.Call)
    }
    leaks = 0
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and ast_dotted_name(node.func) == "open" and id(node) not in with_calls:
            findings.append(
                _make_finding(
                    rel,
                    node.lineno,
                    "CLEAN_OPEN_WITHOUT_WITH",
                    "medium",
                    "Llamada a open() fuera de un bloque 'with' (posible fuga de descriptor).",
                    lines[node.lineno - 1] if 1 <= node.lineno <= len(lines) else "",
                    "Envuelve open() en un bloque 'with open(...) as handle:'.",
                )
            )
            leaks += 1
    return leaks


def _check_unreachable_in_fn(
    fn: ast.FunctionDef | ast.AsyncFunctionDef,
    rel: str,
    lines: list[str],
    findings: list[dict[str, Any]],
) -> int:
    count = 0
    for sub in iter_ast_function_scope(fn):
        for attr in ("body", "orelse", "finalbody"):
            stmts = getattr(sub, attr, None)
            if not isinstance(stmts, list):
                continue
            terminated = False
            for stmt in stmts:
                if terminated and hasattr(stmt, "lineno"):
                    ln = int(stmt.lineno)
                    findings.append(
                        _make_finding(
                            rel,
                            ln,
                            "CLEAN_UNREACHABLE_CODE",
                            "medium",
                            f"Código inalcanzable detectado dentro de '{fn.name}'.",
                            lines[ln - 1] if 1 <= ln <= len(lines) else "",
                            "Elimina las sentencias posteriores a return, raise, break o continue.",
                        )
                    )
                    count += 1
                    break
                if isinstance(stmt, (ast.Return, ast.Raise, ast.Break, ast.Continue)):
                    terminated = True
    return count


def _check_identifier_lexicon(
    name: str,
    rel: str,
    lineno: int,
    lines: list[str],
    findings: list[dict[str, Any]],
) -> tuple[int, int]:
    if name.lower() in _GENERIC_NAMES:
        findings.append(
            _make_finding(
                rel,
                lineno,
                "LEXICON_GENERIC_PLACEHOLDER",
                "low",
                f"Nombre genérico de relleno '{name}'.",
                lines[lineno - 1] if 1 <= lineno <= len(lines) else name,
                "Renombra el identificador según su responsabilidad exacta en el dominio.",
            )
        )
        return 0, 0
    tokens = _split_identifier_tokens(name)
    es_parts = [tok for tok in tokens if tok in _ES_TOKENS]
    en_parts = [tok for tok in tokens if tok in _EN_TOKENS]
    if es_parts and en_parts:
        findings.append(
            _make_finding(
                rel,
                lineno,
                "LEXICON_SPANGLISH_IDENTIFIER",
                "medium",
                f"Identificador híbrido en dos idiomas ('{name}': {es_parts} + {en_parts}).",
                lines[lineno - 1] if 1 <= lineno <= len(lines) else name,
                "Unifica el identificador en un único idioma de negocio coherente con el proyecto.",
            )
        )
    return len(es_parts), len(en_parts)


def _scan_function_quality(
    node: ast.FunctionDef | ast.AsyncFunctionDef,
    rel: str,
    lines: list[str],
    complexity_threshold: int,
    ast_buckets: dict[str, list[dict[str, Any]]],
    findings: list[dict[str, Any]],
) -> tuple[int, int, int, int]:
    dead = _check_unreachable_in_fn(node, rel, lines, findings)
    es_cnt, en_cnt = _check_identifier_lexicon(node.name, rel, node.lineno, lines, findings)
    high_cc = 0
    cc = _cyclomatic_complexity(node)
    if cc > complexity_threshold:
        high_cc = 1
        findings.append(
            _make_finding(
                rel,
                node.lineno,
                "CLEAN_HIGH_COMPLEXITY",
                "low",
                f"Función '{node.name}' con complejidad ciclomática {cc} (> {complexity_threshold}).",
                lines[node.lineno - 1] if 1 <= node.lineno <= len(lines) else node.name,
                "Divide la lógica en funciones auxiliares cohesivas.",
            )
        )
    effective_stmts = [
        stmt
        for stmt in node.body
        if not (
            isinstance(stmt, ast.Expr)
            and isinstance(stmt.value, ast.Constant)
            and isinstance(stmt.value.value, str)
        )
    ]
    if len(effective_stmts) >= 5:
        ast_buckets[_normalized_ast_signature(node)].append({"file": rel, "line": node.lineno, "function": node.name})
    if isinstance(node, ast.AsyncFunctionDef):
        for sub in iter_ast_function_scope(node):
            if isinstance(sub, ast.Call) and (cname := ast_dotted_name(sub.func)) in _BLOCKING_CALLS:
                findings.append(
                    _make_finding(
                        rel,
                        sub.lineno,
                        "CLEAN_SYNC_BLOCKING_IN_ASYNC",
                        "medium",
                        f"Llamada bloqueante '{cname}' dentro de async def '{node.name}'.",
                        lines[sub.lineno - 1] if 1 <= sub.lineno <= len(lines) else cname,
                        "Usa su equivalente asíncrono o delega a un hilo trabajador.",
                    )
                )
    return dead, high_cc, es_cnt, en_cnt


def _scan_single_py_file(
    fpath: Path,
    root: Path,
    complexity_threshold: int,
    ast_buckets: dict[str, list[dict[str, Any]]],
    findings: list[dict[str, Any]],
) -> dict[str, int]:
    acc = {"dead": 0, "high_cc": 0, "leaks": 0, "es": 0, "en": 0}
    text, _enc = read_text_safe(fpath)
    if text is None:
        return acc
    rel = fpath.relative_to(root).as_posix()
    lines = text.splitlines()
    acc["dead"] += _scan_debug_and_commented_blocks(rel, text, lines, findings)
    try:
        tree = ast.parse(text, filename=rel)
    except SyntaxError:
        return acc
    acc["dead"] += _scan_unused_imports(fpath, rel, tree, lines, findings)
    acc["leaks"] += _scan_open_leaks(rel, tree, lines, findings)
    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef):
            if not node.name.startswith("_") and "_" in node.name:
                findings.append(
                    _make_finding(
                        rel,
                        node.lineno,
                        "CLEAN_PEP8_NAMING",
                        "low",
                        f"La clase '{node.name}' incumple la convención PEP 8 CapWords.",
                        lines[node.lineno - 1] if 1 <= node.lineno <= len(lines) else node.name,
                        "Renombra la clase usando CapWords (sin guiones bajos).",
                    )
                )
            es_cnt, en_cnt = _check_identifier_lexicon(node.name, rel, node.lineno, lines, findings)
            acc["es"] += es_cnt
            acc["en"] += en_cnt
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            dead, hcc, es_cnt, en_cnt = _scan_function_quality(
                node, rel, lines, complexity_threshold, ast_buckets, findings
            )
            acc["dead"] += dead
            acc["high_cc"] += hcc
            acc["es"] += es_cnt
            acc["en"] += en_cnt
    return acc


def analyze_clean_code_and_lexicon(
    repo_root: Path,
    *,
    scope: tuple[str, ...] = (),
    complexity_threshold: int = 15,
) -> dict[str, Any]:
    """Analiza código muerto, duplicados AST, PEP 8, complejidad y congruencia léxica."""
    root = repo_root.resolve()
    files, _ = iter_repo_files(root, scope=scope, include_tests=False)
    py_files = [item for item in files if item.suffix.lower() == ".py"]
    findings: list[dict[str, Any]] = []
    ast_buckets: dict[str, list[dict[str, Any]]] = defaultdict(list)
    totals = {"dead": 0, "high_cc": 0, "leaks": 0, "es": 0, "en": 0}

    for fpath in py_files:
        acc = _scan_single_py_file(fpath, root, complexity_threshold, ast_buckets, findings)
        for key, value in acc.items():
            totals[key] += value

    duplicate_clusters = [
        {"ast_hash": digest, "occurrences": items}
        for digest, items in ast_buckets.items()
        if len(items) >= 2
    ]
    for cluster in duplicate_clusters:
        first = cluster["occurrences"][0]
        names = ", ".join(f"{item['file']}:{item['function']}" for item in cluster["occurrences"])
        findings.append(
            _make_finding(
                first["file"],
                int(first["line"]),
                "CLEAN_DUPLICATE_AST",
                "medium",
                f"Funciones con estructura AST duplicada: {names}.",
                names,
                "Extrae la lógica compartida a una función reutilizable.",
            )
        )
    if totals["es"] >= 3 and totals["en"] >= 3:
        if min(totals["es"], totals["en"]) / max(totals["es"], totals["en"]) >= 0.4:
            findings.append(
                _make_finding(
                    "",
                    0,
                    "LEXICON_DOMAIN_DRIFT",
                    "low",
                    f"Mezcla significativa de vocabulario de dominio (español={totals['es']}, inglés={totals['en']}).",
                    f"es={totals['es']}, en={totals['en']}",
                    "Adopta un único idioma de dominio para modelos, funciones y DTOs.",
                )
            )
    return {
        "files_scanned": len(py_files),
        "dead_code": totals["dead"],
        "duplicate_clusters": len(duplicate_clusters),
        "duplicate_details": duplicate_clusters,
        "high_complexity": totals["high_cc"],
        "resource_leaks": totals["leaks"],
        "language_signals": {"es": totals["es"], "en": totals["en"]},
        "findings": findings,
    }
