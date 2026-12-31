"""Interfaz CLI y arranque del servidor MCP `Masterpython`."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any

from . import __version__
from .safe_exec import collect_environment_doctor, detect_project_profile, require_project_root


def _cmd_serve(transport: str, host: str, port: int) -> int:
    from .server import run_server

    run_server(transport=transport, host=host, port=port, stateless_http=True, json_response=True)
    return 0


def _cmd_doctor(as_json: bool) -> int:
    info = collect_environment_doctor()
    if as_json:
        sys.stdout.write(json.dumps(info, indent=2, ensure_ascii=False) + "\n")
    else:
        plat = info["platform"]
        tax = info["offline_taxonomies"]
        sys.stdout.write(
            f"Masterpython v{info['version']} — Diagnóstico de entorno\n"
            f"SO: {plat['system']} {plat['release']} ({plat['machine']}) | Python: {plat['python_version']}\n"
            f"Taxonomías offline: CWE={tax['cwe_entries']} | WSTG={tax['wstg_entries']} | "
            f"ATT&CK={tax['attack_entries']} | Saludable={tax['healthy']}\n"
            "Intérpretes CPython detectados:\n"
        )
        for ver, path in info["cpython_binaries"].items():
            sys.stdout.write(f"  - Python {ver}: {path or 'no disponible'}\n")
        sys.stdout.write("Herramientas locales:\n")
        for name, path in info["tools"].items():
            sys.stdout.write(f"  - {name:8s}: {path or 'no disponible'}\n")
    return 0 if info["offline_taxonomies"]["healthy"] else 1


def _cmd_check(target: str, as_json: bool) -> int:
    from .clean_lexicon import analyze_clean_code_and_lexicon
    from .cpython_matrix import check_cpython_compat
    from .harmony_graph import scan_harmony_graph
    from .security_rules import analyze_security_rules
    from .transactions import floor_guard_diff

    try:
        root = require_project_root(target)
    except ValueError as exc:
        sys.stderr.write(f"[Masterpython] ERROR: {exc}\n")
        return 2
    profile = detect_project_profile(root)
    cpython = check_cpython_compat(root, target_python=profile["target_python"])
    security = analyze_security_rules(root, frameworks=set(profile["frameworks"]))
    harmony = scan_harmony_graph(root)
    clean = analyze_clean_code_and_lexicon(root)
    fg = floor_guard_diff(root)

    all_findings = cpython["findings"] + security["findings"] + harmony["findings"] + clean["findings"]
    critical_count = sum(1 for item in all_findings if item.get("severity") == "critical")
    high_count = sum(1 for item in all_findings if item.get("severity") == "high")
    passed = critical_count == 0 and high_count == 0 and fg["passed"]

    payload: dict[str, Any] = {
        "project_root": str(root),
        "profile": profile,
        "critical_findings": critical_count,
        "high_findings": high_count,
        "dead_code": clean["dead_code"],
        "duplicate_clusters": clean["duplicate_clusters"],
        "floor_guard_passed": fg["passed"],
        "floor_guard_violations": fg["violations"],
        "findings_count": len(all_findings),
        "findings": all_findings[:50],
        "status": "ok" if passed else "blocked",
    }
    if as_json:
        sys.stdout.write(json.dumps(payload, indent=2, ensure_ascii=False) + "\n")
    else:
        word = "PASS" if passed else "BLOCKED"
        sys.stdout.write(
            f"Masterpython check [{word}] — {root.name}\n"
            f"  Frameworks: {', '.join(profile['frameworks'])} | Python: {profile['target_python']} | "
            f"HTMX: {profile['htmx_version']}\n"
            f"  Críticos: {critical_count} | Altos: {high_count} | Código muerto: {clean['dead_code']} | "
            f"Duplicados AST: {clean['duplicate_clusters']} | Floor Guard: {'PASS' if fg['passed'] else 'FAIL'}\n"
        )
    return 0 if passed else 1


def _cmd_sync_docs(as_json: bool) -> int:
    from .docs_engine import sync_docs_cache

    result = sync_docs_cache()
    if as_json:
        sys.stdout.write(json.dumps(result, indent=2, ensure_ascii=False) + "\n")
    else:
        sys.stdout.write(
            f"Masterpython sync-docs — db={result['db_path']} | "
            f"sincronizadas={result['synced_count']} | errores={len(result['errors'])}\n"
        )
    return 0 if result["status"] == "ok" else 1


def build_parser() -> argparse.ArgumentParser:
    """Construye el analizador de argumentos de línea de comandos."""
    parser = argparse.ArgumentParser(
        prog="Masterpython",
        description="Masterpython — Servidor MCP y CLI para ingeniería y seguridad en Python.",
    )
    parser.add_argument("--version", action="version", version=f"Masterpython {__version__}")
    sub = parser.add_subparsers(dest="command")

    serve_p = sub.add_parser("serve", help="Inicia el servidor MCP (por defecto sobre stdio).")
    serve_p.add_argument("--transport", choices=("stdio", "streamable-http"), default="stdio")
    serve_p.add_argument("--host", default="127.0.0.1")
    serve_p.add_argument("--port", type=int, default=8000)

    doc_p = sub.add_parser("doctor", help="Inspecciona entorno Python, binarios CPython y taxonomías offline.")
    doc_p.add_argument("--json", action="store_true", dest="as_json")

    chk_p = sub.add_parser("check", help="Ejecuta el análisis determinista sobre un proyecto.")
    chk_p.add_argument("path", help="Ruta al directorio raíz del proyecto.")
    chk_p.add_argument("--json", action="store_true", dest="as_json")

    sync_p = sub.add_parser("sync-docs", help="Sincroniza la caché local SQLite FTS5 desde fuentes HTTPS oficiales.")
    sync_p.add_argument("--json", action="store_true", dest="as_json")
    return parser


def main(argv: list[str] | None = None) -> None:
    """Punto de entrada principal para `Masterpython`, `masterpython`, `fdc-pydev` y `fdc-pydev-mcp`."""
    parser = build_parser()
    args = parser.parse_args(argv)
    command = args.command or "serve"
    if command == "serve":
        raise SystemExit(_cmd_serve(transport=args.transport, host=args.host, port=args.port))
    if command == "doctor":
        raise SystemExit(_cmd_doctor(as_json=bool(args.as_json)))
    if command == "check":
        raise SystemExit(_cmd_check(target=args.path, as_json=bool(args.as_json)))
    if command == "sync-docs":
        raise SystemExit(_cmd_sync_docs(as_json=bool(args.as_json)))
    parser.print_help(sys.stderr)
    raise SystemExit(2)


if __name__ == "__main__":
    main()
