"""Transacciones seguras de edición: `preflight_edit`, `floor_guard_diff` y `postflight_verify`."""

from __future__ import annotations

import ast
import json
import re
import tempfile
import tomllib
from collections import defaultdict
from pathlib import Path
from typing import Any

from .clean_lexicon import analyze_clean_code_and_lexicon
from .cpython_matrix import check_cpython_compat
from .harmony_graph import scan_harmony_graph
from .safe_exec import (
    SAFE_GIT_PREFIX,
    SKIP_DIRS,
    is_confined_regular_file,
    is_test_file,
    iter_repo_files,
    python_module_candidates,
    read_text_safe,
    resolve_confined_path,
    resolve_relative_py_module,
    run_cmd_safe,
)

_SUPPRESSION_RE = re.compile(
    r"(?:#\s*noqa\b|#\s*type:\s*ignore\b|#\s*nosec\b|#\s*pylint:\s*disable\b|"
    r"(?://|/\*+)\s*@ts-(?:ignore|expect-error)\b|"
    r"(?://|/\*+)\s*eslint-disable(?:-next-line|-line)?\b)",
    re.IGNORECASE,
)
_SKIP_TEST_RE = re.compile(
    r"(?:@pytest\.mark\.(?:skip|skipif|xfail)\b|\bpytest\.(?:skip|xfail)\s*\(|@unittest\.skip\b)"
)
_VACUOUS_ASSERT_RE = re.compile(r"^\s*(?:assert\s+True\b|self\.assertTrue\(\s*True\s*\))")
_STUB_RE = re.compile(r"\b(?:raise\s+NotImplementedError|TODO:\s*implement|FIXME:)")
_TRUNCATION_RE = re.compile(
    r"^\s*(?:#|//)\s*\.\.\.\s*(?:existing|rest\s+of|resto\s+del|omitted|c[oó]digo\s+existente)",
    re.IGNORECASE,
)
_SECRET_ADD_RE = re.compile(
    r"(?:AKIA[0-9A-Z]{16}|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36})"
)
_PRINT_ADD_RE = re.compile(r"^\s*print\s*\(")
_CONSTRAINT_RULE_RE = re.compile(
    r"(?P<metric>[A-Za-z][A-Za-z0-9_\- ]{1,40}?)\s*(?P<op>>=|>|<=|<)\s*(?P<val>\d+(?:\.\d+)?)"
)
_PROSE_EXTS = frozenset({".md", ".txt", ".rst"})


def _file_imports_target(rel: str, text: str, target_mod_cands: set[str]) -> bool:
    try:
        tree = ast.parse(text, filename=rel)
    except SyntaxError:
        return False
    for node in ast.walk(tree):
        if isinstance(node, ast.Import) and any(alias.name in target_mod_cands for alias in node.names):
            return True
        if isinstance(node, ast.ImportFrom):
            resolved = (
                resolve_relative_py_module(rel, node.module, node.level)
                if node.level > 0
                else ({node.module} if node.module else set())
            )
            if resolved & target_mod_cands:
                return True
    return False


def _find_symbol_refs(
    rel: str,
    text: str,
    sym_list: list[str],
    sym_patterns: list[re.Pattern[str]],
    symbol_callers: list[dict[str, Any]],
) -> bool:
    matched = False
    for sym, pattern in zip(sym_list, sym_patterns, strict=False):
        for idx, line in enumerate(text.splitlines(), 1):
            if pattern.search(line):
                matched = True
                if len(symbol_callers) < 60:
                    symbol_callers.append({"file": rel, "line": idx, "symbol": sym, "excerpt": line.strip()[:140]})
    return matched


def _classify_consumer_bucket(rel: str, filename: str, suffix: str) -> str:
    if is_test_file(rel, filename):
        return "tests"
    if suffix in {".html", ".htm", ".jinja", ".jinja2"}:
        return "templates"
    if suffix == ".dart":
        return "dart"
    return "importers"


def _resolve_preflight_targets(root: Path, target_files: list[str]) -> tuple[list[str], set[str]] | None:
    resolved_targets: list[str] = []
    target_mod_cands: set[str] = set()
    for rel_raw in target_files:
        path = resolve_confined_path(root, rel_raw)
        if not is_confined_regular_file(root, path):
            return None
        rel = path.relative_to(root).as_posix()
        resolved_targets.append(rel)
        target_mod_cands |= python_module_candidates(rel)
    return resolved_targets, target_mod_cands


def preflight_edit(
    repo_root: Path,
    target_files: list[str],
    symbols: list[str] | None = None,
) -> dict[str, Any]:
    """Calcula el radio de impacto en `E1..E5` antes de editar archivos o símbolos."""
    root = repo_root.resolve()
    resolved = _resolve_preflight_targets(root, target_files)
    if resolved is None:
        return {"status": "not_found", "reason": f"Archivo objetivo no encontrado o es symlink: {target_files}"}
    resolved_targets, target_mod_cands = resolved

    sym_list = [item.strip() for item in (symbols or ()) if item.strip()]
    sym_patterns = [re.compile(rf"\b{re.escape(sym)}\b") for sym in sym_list]
    target_set = set(resolved_targets)
    buckets: dict[str, set[str]] = {"importers": set(), "templates": set(), "dart": set(), "tests": set()}
    symbol_callers: list[dict[str, Any]] = []

    files, _ = iter_repo_files(root, include_tests=True)
    for fpath in files:
        rel = fpath.relative_to(root).as_posix()
        if rel in target_set:
            continue
        text, _enc = read_text_safe(fpath)
        if text is None:
            continue
        ext = fpath.suffix.lower()
        imports_target = ext == ".py" and _file_imports_target(rel, text, target_mod_cands)
        refs_symbol = _find_symbol_refs(rel, text, sym_list, sym_patterns, symbol_callers)
        if imports_target or refs_symbol:
            buckets[_classify_consumer_bucket(rel, fpath.name, ext)].add(rel)

    graph = scan_harmony_graph(root)
    impacted_set = target_set | buckets["importers"] | buckets["templates"] | buckets["dart"]
    impacted_findings = [item for item in graph["findings"] if item["file"] in impacted_set]
    return {
        "status": "ok",
        "target_files": resolved_targets,
        "symbols": sym_list,
        "importers": sorted(buckets["importers"]),
        "coupled_templates": sorted(buckets["templates"]),
        "coupled_dart_clients": sorted(buckets["dart"]),
        "related_tests": sorted(buckets["tests"]),
        "symbol_callers": symbol_callers[:50],
        "impacted_harmony_findings": impacted_findings,
        "graph_node_counts": graph["node_counts"],
    }


def _scan_added_line(
    line_body: str,
    rel_file: str,
    violations: list[dict[str, Any]],
    added_suppressions: dict[str, int],
) -> int:
    suffix = Path(rel_file).suffix.lower()
    if suffix in _PROSE_EXTS:
        if _SECRET_ADD_RE.search(line_body):
            violations.append({"kind": "nuevo_secreto", "file": rel_file, "excerpt": "[REDACTADO]"})
        return 0
    added_asserts = 1 if re.search(r"\b(?:assert\b|self\.assert)", line_body) else 0
    if _VACUOUS_ASSERT_RE.search(line_body):
        violations.append({"kind": "asercion_vacua", "file": rel_file, "excerpt": line_body.strip()[:120]})
    if _SUPPRESSION_RE.search(line_body):
        added_suppressions[rel_file] += 1
    if _SKIP_TEST_RE.search(line_body):
        violations.append({"kind": "test_omitido", "file": rel_file, "excerpt": line_body.strip()[:120]})
    if _STUB_RE.search(line_body):
        violations.append({"kind": "stub_nuevo", "file": rel_file, "excerpt": line_body.strip()[:120]})
    if _TRUNCATION_RE.search(line_body):
        violations.append({"kind": "truncamiento_llm", "file": rel_file, "excerpt": line_body.strip()[:120]})
    if _PRINT_ADD_RE.search(line_body) and not is_test_file(rel_file):
        violations.append({"kind": "print_produccion", "file": rel_file, "excerpt": line_body.strip()[:120]})
    if _SECRET_ADD_RE.search(line_body):
        violations.append({"kind": "nuevo_secreto", "file": rel_file, "excerpt": "[REDACTADO]"})
    return added_asserts


def _check_constraints_relaxation(removed: list[str], added: list[str], violations: list[dict[str, Any]]) -> None:
    def _parse(lines: list[str]) -> dict[str, tuple[str, float]]:
        rules: dict[str, tuple[str, float]] = {}
        for line in lines:
            for match in _CONSTRAINT_RULE_RE.finditer(line):
                key = re.sub(r"\s+", " ", match.group("metric").strip().lower())
                rules[key] = (match.group("op"), float(match.group("val")))
        return rules

    old_rules = _parse(removed)
    new_rules = _parse(added)
    for metric, (old_op, old_val) in old_rules.items():
        if metric not in new_rules:
            continue
        new_op, new_val = new_rules[metric]
        is_min = old_op in {">=", ">"}
        is_max = old_op in {"<=", "<"}
        if (is_min and new_val < old_val) or (is_max and new_val > old_val):
            violations.append(
                {
                    "kind": "umbral_constraints_relajado",
                    "file": "CONSTRAINTS.md",
                    "excerpt": f"{metric}: {old_op} {old_val} -> {new_op} {new_val}",
                }
            )


def _check_syntax_disk(root: Path, rel: str) -> dict[str, Any] | None:
    path = root / rel
    if not is_confined_regular_file(root, path):
        return None
    text, _enc = read_text_safe(path)
    if text is None:
        return None
    ext = path.suffix.lower()
    if ext == ".py":
        try:
            ast.parse(text, filename=rel)
        except SyntaxError as exc:
            return {"file": rel, "line": int(exc.lineno or 1), "error": exc.msg or "SyntaxError"}
    elif ext == ".json":
        try:
            json.loads(text)
        except json.JSONDecodeError as exc:
            return {"file": rel, "line": exc.lineno, "error": exc.msg}
    elif ext == ".toml":
        try:
            tomllib.loads(text)
        except tomllib.TOMLDecodeError as exc:
            return {"file": rel, "line": 1, "error": str(exc)}
    return None


def _collect_git_diff_and_status(root: Path, ref: str) -> tuple[str, str]:
    diff_flags = ["--unified=0", "--no-color", "--no-ext-diff", "--no-textconv", "--src-prefix=a/", "--dst-prefix=b/"]
    if ref:
        diff_res = run_cmd_safe(
            [*SAFE_GIT_PREFIX, "diff", *diff_flags, "--end-of-options", ref, "--"], cwd=root, timeout=20
        )
        ns_res = run_cmd_safe(
            [*SAFE_GIT_PREFIX, "diff", "--name-status", "--end-of-options", ref, "--"], cwd=root, timeout=15
        )
        return diff_res["stdout"], ns_res["stdout"] or ""
    if run_cmd_safe([*SAFE_GIT_PREFIX, "rev-parse", "--verify", "HEAD"], cwd=root, timeout=10)["ok"]:
        diff_res = run_cmd_safe([*SAFE_GIT_PREFIX, "diff", *diff_flags, "HEAD", "--"], cwd=root, timeout=20)
        ns_res = run_cmd_safe([*SAFE_GIT_PREFIX, "diff", "--name-status", "HEAD", "--"], cwd=root, timeout=15)
        return diff_res["stdout"], ns_res["stdout"] or ""
    u_res = run_cmd_safe([*SAFE_GIT_PREFIX, "diff", *diff_flags], cwd=root, timeout=20)
    c_res = run_cmd_safe([*SAFE_GIT_PREFIX, "diff", "--cached", *diff_flags], cwd=root, timeout=20)
    ns_res = run_cmd_safe([*SAFE_GIT_PREFIX, "diff", "--name-status"], cwd=root, timeout=15)
    return (u_res["stdout"] or "") + "\n" + (c_res["stdout"] or ""), ns_res["stdout"] or ""


def _process_name_status(
    ns_text: str,
    changed_files: set[str],
    violations: list[dict[str, Any]],
) -> None:
    for ns_line in ns_text.splitlines():
        parts = ns_line.split("\t")
        if len(parts) >= 2 and parts[0].strip() == "D":
            deleted_rel = parts[1].strip().strip('"')
            if is_test_file(deleted_rel):
                violations.append({"kind": "test_eliminado", "file": deleted_rel, "excerpt": deleted_rel})
            if Path(deleted_rel).name == "CONSTRAINTS.md":
                violations.append({"kind": "constraints_eliminado", "file": deleted_rel, "excerpt": deleted_rel})
        elif len(parts) >= 3 and parts[0].strip().startswith("R"):
            old_rel, new_rel = parts[1].strip().strip('"'), parts[2].strip().strip('"')
            changed_files.add(new_rel)
            if is_test_file(old_rel) and not is_test_file(new_rel):
                violations.append(
                    {"kind": "test_renombrado_fuera", "file": old_rel, "excerpt": f"{old_rel} -> {new_rel}"}
                )


def _scan_untracked_files(
    root: Path,
    changed_files: set[str],
    violations: list[dict[str, Any]],
    added_suppressions: dict[str, int],
) -> int:
    st_res = run_cmd_safe([*SAFE_GIT_PREFIX, "status", "--porcelain", "--untracked-files=all"], cwd=root, timeout=15)
    added = 0
    for st_line in (st_res["stdout"] or "").splitlines():
        if not st_line.startswith("?? "):
            continue
        urel = st_line[3:].strip().strip('"')
        if any(part in SKIP_DIRS for part in Path(urel).parts):
            continue
        upath = root / urel
        if not is_confined_regular_file(root, upath):
            continue
        changed_files.add(urel)
        utext, _enc = read_text_safe(upath)
        if utext:
            for uline in utext.splitlines():
                added += _scan_added_line(uline, urel, violations, added_suppressions)
    return added


def _parse_diff_lines(
    diff_text: str,
    changed_files: set[str],
    violations: list[dict[str, Any]],
    removed_suppressions: dict[str, int],
    added_suppressions: dict[str, int],
) -> tuple[int, int]:
    constraints_removed: list[str] = []
    constraints_added: list[str] = []
    removed_asserts = 0
    added_asserts = 0
    cur_file = ""
    for line in diff_text.splitlines():
        if line.startswith("+++ b/"):
            cur_file = line[6:].strip().strip('"')
            changed_files.add(cur_file)
        elif line.startswith("-") and not line.startswith("---"):
            body = line[1:]
            if Path(cur_file).name == "CONSTRAINTS.md":
                constraints_removed.append(body)
            elif Path(cur_file).suffix.lower() not in _PROSE_EXTS:
                removed_asserts += 1 if re.search(r"\b(?:assert\b|self\.assert)", body) else 0
                removed_suppressions[cur_file] += 1 if _SUPPRESSION_RE.search(body) else 0
        elif line.startswith("+") and not line.startswith("+++"):
            body = line[1:]
            if Path(cur_file).name == "CONSTRAINTS.md":
                constraints_added.append(body)
            else:
                added_asserts += _scan_added_line(body, cur_file, violations, added_suppressions)
    if constraints_removed and constraints_added:
        _check_constraints_relaxation(constraints_removed, constraints_added, violations)
    return removed_asserts, added_asserts


def floor_guard_diff(repo_root: Path, base_ref: str = "") -> dict[str, Any]:
    """Inspecciona el diff de Git y archivos nuevos para impedir relajaciones o trampas."""
    root = repo_root.resolve()
    ref = (base_ref or "").strip()
    if ref and (ref.startswith("-") or any(ch.isspace() or ord(ch) < 32 for ch in ref)):
        return {
            "ok": False,
            "passed": False,
            "error": "base_ref inválido: no se permiten banderas, espacios ni caracteres de control.",
            "violations": [],
            "syntax_errors": [],
            "changed_files": [],
        }
    if not (root / ".git").exists():
        return {"ok": True, "passed": True, "violations": [], "syntax_errors": [], "changed_files": []}

    diff_text, ns_text = _collect_git_diff_and_status(root, ref)
    violations: list[dict[str, Any]] = []
    changed_files: set[str] = set()
    removed_suppressions: dict[str, int] = defaultdict(int)
    added_suppressions: dict[str, int] = defaultdict(int)

    removed_asserts, added_asserts = _parse_diff_lines(
        diff_text, changed_files, violations, removed_suppressions, added_suppressions
    )
    _process_name_status(ns_text, changed_files, violations)
    added_asserts += _scan_untracked_files(root, changed_files, violations, added_suppressions)

    for rel_file, add_cnt in sorted(added_suppressions.items()):
        if add_cnt > removed_suppressions.get(rel_file, 0):
            violations.append(
                {
                    "kind": "supresion_nueva",
                    "file": rel_file,
                    "excerpt": f"supresiones añadidas={add_cnt}, eliminadas={removed_suppressions.get(rel_file, 0)}",
                }
            )
    if removed_asserts - added_asserts >= 2:
        violations.append(
            {
                "kind": "perdida_neta_aserciones",
                "file": "(diff)",
                "excerpt": f"eliminadas={removed_asserts}, añadidas={added_asserts}",
            }
        )
    syntax_errors = [err for rel in sorted(changed_files) if (err := _check_syntax_disk(root, rel)) is not None]
    return {
        "ok": True,
        "passed": not violations and not syntax_errors,
        "changed_files": sorted(changed_files),
        "violations": violations[:60],
        "syntax_errors": syntax_errors,
    }


def postflight_verify(
    repo_root: Path,
    *,
    target_python: str = "3.12",
    base_ref: str = "",
    run_ruff: bool = True,
    run_pytest: bool = True,
) -> dict[str, Any]:
    """Ejecuta Compuertas 2 y 3 sin escribir cachés ni bytecode dentro de `project_root`."""
    root = repo_root.resolve()
    compile_res = check_cpython_compat(root, target_python=target_python)
    fg_res = floor_guard_diff(root, base_ref=base_ref)
    harmony_res = scan_harmony_graph(root)
    clean_res = analyze_clean_code_and_lexicon(root)

    checks: dict[str, Any] = {}
    with tempfile.TemporaryDirectory(prefix="fdc-pydev-postflight-") as tmp_dir:
        extra_env = {"PYTHONDONTWRITEBYTECODE": "1", "TMPDIR": tmp_dir, "RUFF_NO_CACHE": "1"}
        if run_ruff:
            ruff_res = run_cmd_safe(["ruff", "check", "--no-cache", "."], cwd=root, timeout=30, extra_env=extra_env)
            checks["ruff"] = {
                "ok": ruff_res["ok"],
                "available": ruff_res["available"],
                "output": ruff_res["stdout"][:2000],
            }
        if run_pytest and (root / "tests").is_dir():
            pytest_res = run_cmd_safe(
                ["pytest", "-p", "no:cacheprovider", "-q"],
                cwd=root,
                timeout=60,
                extra_env=extra_env,
            )
            checks["pytest"] = {
                "ok": pytest_res["ok"],
                "available": pytest_res["available"],
                "output": pytest_res["stdout"][:2000],
            }
        manage_py = root / "manage.py"
        if manage_py.is_file():
            from .safe_exec import _detect_venv_python

            venv_py = _detect_venv_python(root)
            if venv_py:
                dj_res = run_cmd_safe(
                    [venv_py, "-B", str(manage_py), "check", "--deploy"],
                    cwd=root,
                    timeout=30,
                    extra_env=extra_env,
                )
                checks["django_check_deploy"] = {
                    "ok": dj_res["ok"],
                    "available": dj_res["available"],
                    "output": (dj_res["stdout"] + dj_res["stderr"])[:2000],
                }

    findings: list[dict[str, Any]] = []
    findings.extend(compile_res["findings"])
    findings.extend(harmony_res["findings"])
    findings.extend(clean_res["findings"])
    for viol in fg_res["violations"]:
        viol_file = str(viol.get("file", ""))
        findings.append(
            {
                "file": viol_file,
                "line": 1 if viol_file else 0,
                "rule_id": f"FLOOR_GUARD_{str(viol.get('kind', 'VIOLATION')).upper()}",
                "severity": "critical",
                "layer": "cross",
                "cwe": "",
                "message": f"Violación de Floor Guard: {viol.get('kind')}.",
                "evidence": str(viol.get("excerpt", "")),
                "remediation": "Revierte supresiones, omisiones o degradaciones de calidad.",
                "doc_ref": "CONSTRAINTS.md",
            }
        )

    blocked = not fg_res["passed"] or compile_res["compile_errors_count"] > 0
    return {
        "status": "blocked" if blocked else "ok",
        "floor_guard": fg_res,
        "cpython": {
            "target_python": target_python,
            "files_checked": compile_res["files_checked"],
            "compile_errors_count": compile_res["compile_errors_count"],
        },
        "harmony_summary": {
            "node_counts": harmony_res["node_counts"],
            "findings_count": len(harmony_res["findings"]),
        },
        "clean_summary": {
            "dead_code": clean_res["dead_code"],
            "duplicate_clusters": clean_res["duplicate_clusters"],
        },
        "checks": checks,
        "findings": findings,
    }
