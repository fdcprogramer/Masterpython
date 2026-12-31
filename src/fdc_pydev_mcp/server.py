"""Servidor MCP `Masterpython` (`v1.0.0`) con esquemas estrictos y conformidad `MCP 2026-07-28`."""

from __future__ import annotations

import time
from typing import Annotated, Any

from mcp.server import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.server.mcpserver.utilities.func_metadata import UntitledJsonSchema
from mcp.types import ToolAnnotations
from pydantic import ConfigDict, Field

from . import __version__
from .anti_hallucination import run_disprove_pass
from .blueprints import get_scaffold_blueprint
from .clean_lexicon import analyze_clean_code_and_lexicon
from .cpython_matrix import check_cpython_compat
from .docs_engine import default_cache_db_path, introspect_venv_symbol, query_docs_local, sync_docs_cache
from .harmony_graph import scan_harmony_graph
from .ledger import init_or_update_ledger
from .models import (
    Finding,
    StatusLiteral,
    ToolResponse,
    finalize_tool_response,
    logger,
)
from .safe_exec import detect_project_profile, require_project_root
from .security_rules import analyze_security_rules
from .transactions import postflight_verify, preflight_edit

SERVER_INSTRUCTIONS = (
    f"Masterpython v{__version__} es un servidor MCP local en Python para diseñar, editar, auditar "
    "y verificar proyectos Python con seguridad de nacimiento, documentación local FTS5, compatibilidad "
    "empírica CPython 3.12-3.15 y armonía cruzada entre capas E1..E5.\n"
    "Reglas de uso:\n"
    "1. Todas las rutas se confinan dentro de `project_root`.\n"
    "2. Las herramientas de solo lectura no escriben cachés ni archivos en el proyecto auditado.\n"
    "3. Todo hallazgo se respalda en evidencia literal verificada en disco y con secretos redactados."
)

_READ_ONLY_LOCAL = ToolAnnotations(
    read_only_hint=True,
    destructive_hint=False,
    idempotent_hint=True,
    open_world_hint=False,
)
_WRITE_LOCAL_IDEMPOTENT = ToolAnnotations(
    read_only_hint=False,
    destructive_hint=False,
    idempotent_hint=True,
    open_world_hint=False,
)
_WRITE_NETWORK_IDEMPOTENT = ToolAnnotations(
    read_only_hint=False,
    destructive_hint=False,
    idempotent_hint=True,
    open_world_hint=True,
)

# `log_level=None` evita logging.basicConfig() implícito y `subscriptions=False`
# desactiva `subscriptions/listen` y las notificaciones de cambio en `server/discover`.
mcp = MCPServer(
    "Masterpython",
    title="Masterpython — Ingeniería y Seguridad Python",
    description=(
        "Servidor MCP local y CLI para proyectos Python: seguridad de nacimiento, "
        "verificación documental FTS5, compatibilidad CPython 3.12-3.15 y grafo E1..E5."
    ),
    instructions=SERVER_INSTRUCTIONS,
    version=__version__,
    log_level=None,
    subscriptions=False,
)


def enforce_strict_tool_schemas(server: MCPServer) -> int:
    """Endurece cada `arg_model` registrado con `extra='forbid'` y `additionalProperties: False`."""
    hardened = 0
    for tool in server._tool_manager.list_tools():
        base_model = tool.fn_metadata.arg_model
        if base_model.model_config.get("extra") == "forbid":
            strict_cls = base_model
        else:
            # Subclasamos para evitar el Issue #3067 de python-sdk donde arg_model ignora campos extras.
            strict_config = ConfigDict(**{**base_model.model_config, "extra": "forbid"})
            strict_cls = type(
                f"{base_model.__name__}Strict",
                (base_model,),
                {"model_config": strict_config},
            )
            strict_cls.model_rebuild(force=True)
            tool.fn_metadata.arg_model = strict_cls
        schema = strict_cls.model_json_schema(by_alias=True, schema_generator=UntitledJsonSchema)
        schema.pop("title", None)
        schema["additionalProperties"] = False
        tool.parameters = schema
        hardened += 1
    return hardened


def _require_root_or_tool_error(project_root: str):
    try:
        return require_project_root(project_root)
    except ValueError as exc:
        raise ToolError(str(exc)) from exc


@mcp.tool(
    name="pydev_detect_project",
    description=(
        "Detecta frameworks (Django, FastAPI, Flask, FastHTML, HTMX 2.x/4.x, Flet, MCP, "
        "Python puro y cliente Dart/Flutter), requires-python, .venv e idioma de negocio dominante."
    ),
    annotations=_READ_ONLY_LOCAL,
    structured_output=True,
)
def pydev_detect_project(
    project_root: Annotated[str, Field(description="Ruta absoluta al directorio raíz del proyecto Python.")],
) -> ToolResponse:
    """Inspecciona el proyecto en modo solo lectura y devuelve su perfil técnico."""
    started = time.perf_counter()
    root = _require_root_or_tool_error(project_root)
    profile = detect_project_profile(root)
    elapsed_ms = int((time.perf_counter() - started) * 1000)
    frameworks = profile["frameworks"]
    htmx = profile["htmx_version"]
    return finalize_tool_response(
        ToolResponse(
            tool="pydev_detect_project",
            status="ok",
            project_root=str(root),
            target_python=profile["target_python"],
            summary=(
                f"Perfil detectado: {', '.join(frameworks)} | "
                f"Python objetivo {profile['target_python']} | HTMX {htmx}."
            ),
            findings=[],
            metrics={
                "files_scanned": profile["file_counts"]["total"],
                "duration_ms": elapsed_ms,
                "symlinks_skipped": len(profile["symlinks_skipped"]),
            },
            data=profile,
            next_actions=[
                "Ejecuta pydev_init_ledger para crear huellas SHA-256 del código.",
                "Ejecuta pydev_verify_evidence para validar citas literales antes de informar hallazgos.",
            ],
        )
    )


@mcp.tool(
    name="pydev_init_ledger",
    description=(
        "Genera o actualiza .fdc-pydev/coverage-ledger.json con particionado determinista "
        "por unidades y huellas SHA-256."
    ),
    annotations=_WRITE_LOCAL_IDEMPOTENT,
    structured_output=True,
)
def pydev_init_ledger(
    project_root: Annotated[str, Field(description="Ruta absoluta al directorio raíz del proyecto.")],
    state_dir: Annotated[
        str,
        Field(description="Carpeta relativa confinada de estado (por defecto .fdc-pydev)."),
    ] = ".fdc-pydev",
    max_files: Annotated[int, Field(ge=1, le=500, description="Máximo de archivos por unidad del registro.")] = 12,
    max_bytes: Annotated[int, Field(ge=1024, le=10_000_000, description="Máximo de bytes por unidad.")] = 96_000,
    scope: Annotated[
        list[str] | None,
        Field(description="Subcarpetas o archivos relativos opcionales para limitar el alcance."),
    ] = None,
    exclude: Annotated[
        list[str] | None,
        Field(description="Subcarpetas o archivos relativos opcionales a excluir."),
    ] = None,
) -> ToolResponse:
    """Inicializa o sincroniza el registro determinista de cobertura en disco."""
    started = time.perf_counter()
    root = _require_root_or_tool_error(project_root)
    profile = detect_project_profile(root)
    try:
        ledger = init_or_update_ledger(
            root,
            state_dir=state_dir,
            max_files=max_files,
            max_bytes=max_bytes,
            scope=tuple(scope or ()),
            exclude=tuple(exclude or ()),
        )
    except ValueError as exc:
        raise ToolError(str(exc)) from exc
    elapsed_ms = int((time.perf_counter() - started) * 1000)
    return finalize_tool_response(
        ToolResponse(
            tool="pydev_init_ledger",
            status="ok",
            project_root=str(root),
            target_python=profile["target_python"],
            summary=(
                f"Registro actualizado en {ledger['ledger_path']}: "
                f"{ledger['total_files']} archivo(s) en {ledger['total_units']} unidad(es)."
            ),
            findings=[],
            metrics={
                "files_scanned": ledger["total_files"],
                "total_units": ledger["total_units"],
                "duration_ms": elapsed_ms,
                "symlinks_skipped": len(ledger["symlinks_skipped"]),
            },
            data={
                "ledger_path": ledger["ledger_path"],
                "git_head": ledger["git_head"],
                "status_counts": ledger["status_counts"],
                "units": [
                    {key: val for key, val in unit.items() if key != "file_hashes"}
                    for unit in ledger["units"]
                ],
            },
            next_actions=["Revisa las unidades con estado 'planificado'."],
        )
    )


@mcp.tool(
    name="pydev_verify_evidence",
    description=(
        "Verifica evidencia literal en disco, ejecuta pase de refutación adversarial, "
        "redacta secretos y emite token HMAC-SHA256 en memoria sin mutar disco."
    ),
    annotations=_READ_ONLY_LOCAL,
    structured_output=True,
)
def pydev_verify_evidence(
    project_root: Annotated[str, Field(description="Ruta absoluta al directorio raíz del proyecto.")],
    file_rel: Annotated[str, Field(description="Ruta relativa POSIX al archivo citado.")],
    start_line: Annotated[int, Field(ge=1, description="Línea inicial 1-indexada.")],
    end_line: Annotated[int, Field(ge=1, description="Línea final inclusiva 1-indexada.")],
    literal_excerpt: Annotated[str, Field(min_length=1, description="Fragmento literal exacto a comprobar en disco.")],
    category: Annotated[str, Field(description="Categoría técnica para buscar defensas neutralizantes.")] = "",
    claim_summary: Annotated[str, Field(description="Resumen de la afirmación bajo verificación.")] = "",
) -> ToolResponse:
    """Comprueba la autenticidad de una cita en disco y emite un token HMAC de sesión."""
    started = time.perf_counter()
    root = _require_root_or_tool_error(project_root)
    profile = detect_project_profile(root)
    result = run_disprove_pass(
        root,
        file_rel=file_rel,
        start_line=start_line,
        end_line=end_line,
        category=category,
        claim_summary=claim_summary,
        literal_excerpt=literal_excerpt,
    )
    elapsed_ms = int((time.perf_counter() - started) * 1000)
    raw_status = str(result.get("status", "ok"))
    status: StatusLiteral = (
        "ok"
        if raw_status == "ok"
        else "not_found"
        if raw_status == "not_found"
        else "invalid"
        if raw_status == "invalid"
        else "blocked"
        if raw_status == "blocked"
        else "error"
    )
    verified = bool(result.get("verified"))
    findings: list[Finding] = []
    if not verified:
        findings.append(
            Finding(
                id="EVID-001",
                severity="medium",
                layer="cross",
                rule_id="EVIDENCE_NOT_VERIFIED",
                cwe="",
                file=file_rel,
                line=start_line,
                message=str(result.get("reason", "La evidencia no pudo verificarse.")),
                evidence=str(result.get("actual_lines_preview", "")),
                remediation="Verifica la ruta relativa, el rango de líneas y el texto exacto antes de reportar.",
                doc_ref="SPEC_MCP_PYTHON.md#pydev_verify_evidence",
            )
        )
    summary = (
        f"Evidencia verificada en {result.get('file')}:{start_line}-{result.get('end_line')} "
        f"con {result.get('total_defenses_found', 0)} defensa(s) candidata(s)."
        if verified
        else str(result.get("reason", "Evidencia no verificada."))
    )
    return finalize_tool_response(
        ToolResponse(
            tool="pydev_verify_evidence",
            status=status,
            project_root=str(root),
            target_python=profile["target_python"],
            summary=summary,
            findings=findings,
            metrics={
                "files_scanned": 1 if verified else 0,
                "defenses_found": int(result.get("total_defenses_found", 0)),
                "duration_ms": elapsed_ms,
            },
            data=result,
            next_actions=(
                ["Conserva el verification_token para respaldar el hallazgo en esta sesión."]
                if verified
                else ["Corrige la cita literal o el rango de líneas y vuelve a ejecutar pydev_verify_evidence."]
            ),
        )
    )


def _coerce_status(raw_status: str) -> StatusLiteral:
    if raw_status == "ok":
        return "ok"
    if raw_status == "not_found":
        return "not_found"
    if raw_status == "invalid":
        return "invalid"
    if raw_status == "blocked":
        return "blocked"
    return "error"


def _findings_from_dicts(raw_items: list[dict[str, Any]], prefix: str) -> list[Finding]:
    items: list[Finding] = []
    for idx, raw in enumerate(raw_items, 1):
        items.append(
            Finding(
                id=f"{prefix}-{idx:03d}",
                severity=str(raw.get("severity", "medium")),
                layer=str(raw.get("layer", "cross")),
                rule_id=str(raw.get("rule_id", "GENERAL_RULE")),
                cwe=str(raw.get("cwe", "")),
                file=str(raw.get("file", "")),
                line=max(0, int(raw.get("line", 0))),
                message=str(raw.get("message", "")),
                evidence=str(raw.get("evidence", "")),
                remediation=str(raw.get("remediation", "")),
                doc_ref=str(raw.get("doc_ref", "")),
            )
        )
    return items


@mcp.tool(
    name="pydev_docs_resolve_and_query",
    description=(
        "Consulta documentación local en dos pasos sobre SQLite FTS5 e introspección aislada "
        "del .venv activo sin enviar código a servicios externos."
    ),
    annotations=_READ_ONLY_LOCAL,
    structured_output=True,
)
def pydev_docs_resolve_and_query(
    project_root: Annotated[str, Field(description="Ruta absoluta al directorio raíz del proyecto.")],
    library: Annotated[str, Field(description="Librería o tecnología a resolver (ej. python, django, htmx, flet).")],
    query: Annotated[str, Field(description="Consulta técnica acotada a un concepto o símbolo.")],
    version: Annotated[str, Field(description="Versión objetivo opcional (ej. 3.14, 6.1, 4.0).")] = "",
    module_name: Annotated[str, Field(description="Módulo opcional para introspección aislada del .venv.")] = "",
    symbol_name: Annotated[str, Field(description="Símbolo opcional dentro de module_name.")] = "",
    limit: Annotated[int, Field(ge=1, le=50, description="Máximo de resultados FTS5.")] = 10,
) -> ToolResponse:
    """Resuelve documentación local en SQLite FTS5 y opcionalmente introspecciona el `.venv`."""
    started = time.perf_counter()
    root = _require_root_or_tool_error(project_root)
    profile = detect_project_profile(root)
    doc_result = query_docs_local(library=library, query=query, version=version, limit=limit)
    venv_info: dict[str, Any] = {}
    if module_name:
        venv_info = introspect_venv_symbol(profile["venv_python"], module_name, symbol_name)
    elapsed_ms = int((time.perf_counter() - started) * 1000)
    status = _coerce_status(str(doc_result.get("status", "ok")))
    results_count = len(doc_result.get("results", []))
    summary = (
        f"{results_count} coincidencia(s) local(es) para '{library}' ({query})."
        if status == "ok"
        else str(doc_result.get("reason", "Sin resultados."))
    )
    return finalize_tool_response(
        ToolResponse(
            tool="pydev_docs_resolve_and_query",
            status=status,
            project_root=str(root),
            target_python=profile["target_python"],
            summary=summary,
            findings=[],
            metrics={"results_count": results_count, "duration_ms": elapsed_ms},
            data={**doc_result, "venv_introspection": venv_info},
            next_actions=(
                ["Contrasta firmas y parámetros antes de generar o editar código."]
                if status == "ok"
                else ["Ejecuta pydev_docs_sync_cache o ajusta el término de búsqueda."]
            ),
        )
    )


@mcp.tool(
    name="pydev_docs_sync_cache",
    description=(
        "Sincroniza la caché local SQLite FTS5 desde dominios oficiales HTTPS en lista blanca "
        "con httpx endurecido (trust_env=False, anti-SSRF y DNS pinning de 3 pasos)."
    ),
    annotations=_WRITE_NETWORK_IDEMPOTENT,
    structured_output=True,
)
def pydev_docs_sync_cache(
    project_root: Annotated[str, Field(description="Ruta absoluta al directorio raíz del proyecto.")],
    libraries: Annotated[
        list[str] | None,
        Field(description="Lista opcional de librerías oficiales a sincronizar."),
    ] = None,
) -> ToolResponse:
    """Actualiza el índice local FTS5 usando únicamente fuentes HTTPS oficiales verificadas."""
    from .docs_engine import DEFAULT_DOC_SOURCES

    started = time.perf_counter()
    root = _require_root_or_tool_error(project_root)
    profile = detect_project_profile(root)
    wanted = {item.strip().lower() for item in (libraries or ()) if item.strip()}
    selected = (
        [src for src in DEFAULT_DOC_SOURCES if src["library"] in wanted]
        if wanted
        else list(DEFAULT_DOC_SOURCES)
    )
    if wanted and not selected:
        return finalize_tool_response(
            ToolResponse(
                tool="pydev_docs_sync_cache",
                status="invalid",
                project_root=str(root),
                target_python=profile["target_python"],
                summary="Ninguna de las librerías solicitadas figura en el catálogo oficial.",
                findings=[],
                metrics={"duration_ms": int((time.perf_counter() - started) * 1000)},
                data={"requested": sorted(wanted), "db_path": str(default_cache_db_path())},
                next_actions=["Usa librerías oficiales: python, django, flask, fastapi, pydantic, fasthtml, flet."],
            )
        )
    sync_result = sync_docs_cache(sources=selected)
    elapsed_ms = int((time.perf_counter() - started) * 1000)
    status = _coerce_status(str(sync_result.get("status", "ok")))
    return finalize_tool_response(
        ToolResponse(
            tool="pydev_docs_sync_cache",
            status=status,
            project_root=str(root),
            target_python=profile["target_python"],
            summary=(
                f"Caché FTS5 sincronizada: {sync_result['synced_count']} fuente(s) actualizada(s), "
                f"{len(sync_result['errors'])} error(es)."
            ),
            findings=[],
            metrics={
                "synced_count": sync_result["synced_count"],
                "error_count": len(sync_result["errors"]),
                "duration_ms": elapsed_ms,
            },
            data=sync_result,
            next_actions=["Consulta las entradas actualizadas con pydev_docs_resolve_and_query."],
        )
    )


@mcp.tool(
    name="pydev_check_cpython_compat",
    description=(
        "Ejecuta compile() real en el binario CPython objetivo (3.12-3.15) y aplica reglas AST "
        "por PEP (594, 649/749, 686, 750, 758, 798, 810, pathlib, typing y datetime.UTC)."
    ),
    annotations=_READ_ONLY_LOCAL,
    structured_output=True,
)
def pydev_check_cpython_compat(
    project_root: Annotated[str, Field(description="Ruta absoluta al directorio raíz del proyecto.")],
    target_python: Annotated[
        str,
        Field(description="Versión CPython objetivo opcional (3.12, 3.13, 3.14 o 3.15)."),
    ] = "",
    include_tests: Annotated[bool, Field(description="Incluye archivos de prueba en la comprobación.")] = False,
) -> ToolResponse:
    """Comprueba sintaxis y APIs de CPython contra el intérprete real del proyecto."""
    started = time.perf_counter()
    root = _require_root_or_tool_error(project_root)
    profile = detect_project_profile(root)
    chosen_target = target_python.strip() or profile["target_python"]
    if chosen_target not in {"3.12", "3.13", "3.14", "3.15"}:
        return finalize_tool_response(
            ToolResponse(
                tool="pydev_check_cpython_compat",
                status="invalid",
                project_root=str(root),
                target_python=profile["target_python"],
                summary=f"Versión CPython no soportada: {chosen_target}. Usa 3.12, 3.13, 3.14 o 3.15.",
                findings=[],
                metrics={"duration_ms": int((time.perf_counter() - started) * 1000)},
                data={"supported_versions": ["3.12", "3.13", "3.14", "3.15"]},
                next_actions=["Indica una versión válida en target_python."],
            )
        )
    result = check_cpython_compat(root, target_python=chosen_target, include_tests=include_tests)
    findings = _findings_from_dicts(result["findings"], "CPY")
    elapsed_ms = int((time.perf_counter() - started) * 1000)
    return finalize_tool_response(
        ToolResponse(
            tool="pydev_check_cpython_compat",
            status="ok",
            project_root=str(root),
            target_python=chosen_target,
            summary=(
                f"CPython {chosen_target}: {result['files_checked']} archivo(s) compilado(s), "
                f"{result['compile_errors_count']} error(es) de sintaxis, {len(findings)} hallazgo(s)."
            ),
            findings=findings,
            metrics={
                "files_scanned": result["files_checked"],
                "compile_errors": result["compile_errors_count"],
                "non_utf8_files": len(result["non_utf8_files"]),
                "duration_ms": elapsed_ms,
            },
            data={
                "python_binary": result["python_binary"],
                "non_utf8_files": result["non_utf8_files"],
            },
            next_actions=(
                ["Corrige los errores de compilación o APIs incompatibles antes de desplegar."]
                if findings
                else ["Compatibilidad limpia con CPython objetivo."]
            ),
        )
    )


@mcp.tool(
    name="pydev_security_by_design_audit",
    description=(
        "Audita reglas de seguridad de nacimiento (Bloque 1 y Bloque 2): BOLA/IDOR/BFLA, ORM crudo, "
        "cookies/JWT, SSRF, AES-GCM+AAD, cerrojos fail-closed y perfiles de frameworks."
    ),
    annotations=_READ_ONLY_LOCAL,
    structured_output=True,
)
def pydev_security_by_design_audit(
    project_root: Annotated[str, Field(description="Ruta absoluta al directorio raíz del proyecto.")],
    scope: Annotated[
        list[str] | None,
        Field(description="Subcarpetas o archivos relativos opcionales para limitar el escaneo."),
    ] = None,
) -> ToolResponse:
    """Ejecuta la auditoría estática *Secure by Design* en modo solo lectura."""
    started = time.perf_counter()
    root = _require_root_or_tool_error(project_root)
    profile = detect_project_profile(root)
    result = analyze_security_rules(
        root,
        frameworks=set(profile["frameworks"]),
        scope=tuple(scope or ()),
    )
    findings = _findings_from_dicts(result["findings"], "SEC")
    elapsed_ms = int((time.perf_counter() - started) * 1000)
    return finalize_tool_response(
        ToolResponse(
            tool="pydev_security_by_design_audit",
            status="ok",
            project_root=str(root),
            target_python=profile["target_python"],
            summary=(
                f"Auditoría de seguridad completada: {result['files_scanned']} archivo(s), "
                f"{len(findings)} hallazgo(s) ({result['severity_counts']})."
            ),
            findings=findings,
            metrics={
                "files_scanned": result["files_scanned"],
                "symlinks_skipped": result["symlinks_skipped"],
                "severity_counts": result["severity_counts"],
                "duration_ms": elapsed_ms,
            },
            data={"frameworks": profile["frameworks"]},
            next_actions=(
                ["Corrige primero los hallazgos critical/high y verifica con pydev_postflight_verify."]
                if findings
                else ["No se detectaron infracciones de seguridad de nacimiento."]
            ),
        )
    )


@mcp.tool(
    name="pydev_clean_code_and_lexicon",
    description=(
        "Detecta código muerto, duplicados estructurales AST, artefactos de depuración, deuda PEP 8, "
        "complejidad ciclomática y rupturas de congruencia léxica (Spanglish o nombres genéricos)."
    ),
    annotations=_READ_ONLY_LOCAL,
    structured_output=True,
)
def pydev_clean_code_and_lexicon(
    project_root: Annotated[str, Field(description="Ruta absoluta al directorio raíz del proyecto.")],
    scope: Annotated[
        list[str] | None,
        Field(description="Subcarpetas o archivos relativos opcionales para limitar el análisis."),
    ] = None,
    complexity_threshold: Annotated[
        int,
        Field(ge=5, le=50, description="Umbral máximo de complejidad ciclomática permitido."),
    ] = 15,
) -> ToolResponse:
    """Evalúa limpieza estructural, duplicados AST y congruencia de idioma de dominio."""
    started = time.perf_counter()
    root = _require_root_or_tool_error(project_root)
    profile = detect_project_profile(root)
    result = analyze_clean_code_and_lexicon(
        root,
        scope=tuple(scope or ()),
        complexity_threshold=complexity_threshold,
    )
    findings = _findings_from_dicts(result["findings"], "CLN")
    elapsed_ms = int((time.perf_counter() - started) * 1000)
    return finalize_tool_response(
        ToolResponse(
            tool="pydev_clean_code_and_lexicon",
            status="ok",
            project_root=str(root),
            target_python=profile["target_python"],
            summary=(
                f"Limpieza analizada en {result['files_scanned']} archivo(s): "
                f"código muerto={result['dead_code']}, duplicados AST={result['duplicate_clusters']}."
            ),
            findings=findings,
            metrics={
                "files_scanned": result["files_scanned"],
                "dead_code": result["dead_code"],
                "duplicate_clusters": result["duplicate_clusters"],
                "high_complexity": result["high_complexity"],
                "resource_leaks": result["resource_leaks"],
                "duration_ms": elapsed_ms,
            },
            data={
                "duplicate_details": result["duplicate_details"],
                "language_signals": result["language_signals"],
            },
            next_actions=(
                ["Elimina código muerto, refactoriza duplicados AST y unifica el idioma de identificadores."]
                if findings
                else ["Código limpio, sin duplicados AST ni rupturas léxicas."]
            ),
        )
    )


@mcp.tool(
    name="pydev_harmony_graph_scan",
    description=(
        "Construye y valida el grafo de 5 enlaces E1..E5 (Django, FastAPI, Flask, FastHTML, "
        "HTMX 2.x vs 4.0, Flet 1.0+, MCP y clientes Flutter/Dart)."
    ),
    annotations=_READ_ONLY_LOCAL,
    structured_output=True,
)
def pydev_harmony_graph_scan(
    project_root: Annotated[str, Field(description="Ruta absoluta al directorio raíz del proyecto.")],
    htmx_version: Annotated[
        str,
        Field(description="Versión mayor opcional de HTMX ('2.x' o '4.x'); vacío detecta automáticamente."),
    ] = "",
    scope: Annotated[
        list[str] | None,
        Field(description="Subcarpetas o archivos relativos opcionales para limitar el escaneo."),
    ] = None,
) -> ToolResponse:
    """Valida armonía cruzada entre modelos, DTOs, rutas, políticas y consumidores."""
    started = time.perf_counter()
    root = _require_root_or_tool_error(project_root)
    profile = detect_project_profile(root)
    result = scan_harmony_graph(
        root,
        htmx_version_override=htmx_version,
        scope=tuple(scope or ()),
    )
    findings = _findings_from_dicts(result["findings"], "HARM")
    elapsed_ms = int((time.perf_counter() - started) * 1000)
    return finalize_tool_response(
        ToolResponse(
            tool="pydev_harmony_graph_scan",
            status="ok",
            project_root=str(root),
            target_python=profile["target_python"],
            summary=(
                f"Grafo E1..E5 (HTMX {result['htmx_version']}): {result['routes_count']} ruta(s), "
                f"{result['consumer_calls_count']} llamada(s) cliente, {len(findings)} desajuste(s)."
            ),
            findings=findings,
            metrics={
                "routes_count": result["routes_count"],
                "consumer_calls_count": result["consumer_calls_count"],
                "edges_count": result["edges_count"],
                "node_counts": result["node_counts"],
                "duration_ms": elapsed_ms,
            },
            data={
                "htmx_version": result["htmx_version"],
                "frameworks": result["frameworks"],
                "routes": result["routes"],
            },
            next_actions=(
                ["Alinea rutas, DTOs, atributos HTMX o nulabilidad Dart antes de continuar."]
                if findings
                else ["El grafo E1..E5 no presenta desajustes entre capas."]
            ),
        )
    )


@mcp.tool(
    name="pydev_preflight_edit",
    description=(
        "Compuerta 1: calcula el radio de impacto en E1..E5 antes de editar archivos o símbolos, "
        "listando importadores, plantillas HTMX, clientes Dart y pruebas acopladas."
    ),
    annotations=_READ_ONLY_LOCAL,
    structured_output=True,
)
def pydev_preflight_edit(
    project_root: Annotated[str, Field(description="Ruta absoluta al directorio raíz del proyecto.")],
    target_files: Annotated[list[str], Field(min_length=1, description="Rutas relativas a editar.")],
    symbols: Annotated[
        list[str] | None,
        Field(description="Símbolos opcionales (funciones, clases, campos) cuyo impacto se desea trazar."),
    ] = None,
) -> ToolResponse:
    """Evalúa dependencias estructurales antes de aplicar modificaciones."""
    started = time.perf_counter()
    root = _require_root_or_tool_error(project_root)
    profile = detect_project_profile(root)
    try:
        result = preflight_edit(root, target_files=target_files, symbols=symbols)
    except ValueError as exc:
        raise ToolError(str(exc)) from exc
    elapsed_ms = int((time.perf_counter() - started) * 1000)
    status = _coerce_status(str(result.get("status", "ok")))
    findings = _findings_from_dicts(result.get("impacted_harmony_findings", []), "PRE")
    summary = (
        f"Radio de impacto para {len(target_files)} archivo(s): "
        f"{len(result.get('importers', []))} importador(es), "
        f"{len(result.get('coupled_templates', []))} plantilla(s), "
        f"{len(result.get('coupled_dart_clients', []))} cliente(s) Dart."
        if status == "ok"
        else str(result.get("reason", "No se pudo calcular el radio de impacto."))
    )
    return finalize_tool_response(
        ToolResponse(
            tool="pydev_preflight_edit",
            status=status,
            project_root=str(root),
            target_python=profile["target_python"],
            summary=summary,
            findings=findings,
            metrics={
                "importers_count": len(result.get("importers", [])),
                "templates_count": len(result.get("coupled_templates", [])),
                "dart_count": len(result.get("coupled_dart_clients", [])),
                "tests_count": len(result.get("related_tests", [])),
                "duration_ms": elapsed_ms,
            },
            data=result,
            next_actions=(
                ["Actualiza también los consumidores listados y verifica luego con pydev_postflight_verify."]
                if status == "ok"
                else ["Corrige las rutas de target_files y repite pydev_preflight_edit."]
            ),
        )
    )


@mcp.tool(
    name="pydev_postflight_verify",
    description=(
        "Compuertas 2 y 3 (solo lectura): compila en el CPython real, ejecuta Floor Guard sobre el diff, "
        "valida E1..E5 y corre ruff --no-cache / pytest -p no:cacheprovider sin ensuciar project_root."
    ),
    annotations=_READ_ONLY_LOCAL,
    structured_output=True,
)
def pydev_postflight_verify(
    project_root: Annotated[str, Field(description="Ruta absoluta al directorio raíz del proyecto.")],
    target_python: Annotated[
        str,
        Field(description="Versión CPython objetivo opcional (3.12, 3.13, 3.14 o 3.15)."),
    ] = "",
    base_ref: Annotated[str, Field(description="Referencia Git base opcional para Floor Guard.")] = "",
    run_ruff: Annotated[bool, Field(description="Ejecuta ruff check --no-cache si está disponible.")] = True,
    run_pytest: Annotated[bool, Field(description="Ejecuta pytest -p no:cacheprovider si existen tests.")] = True,
) -> ToolResponse:
    """Verifica cambios post-edición sin crear archivos caché dentro del proyecto."""
    started = time.perf_counter()
    root = _require_root_or_tool_error(project_root)
    profile = detect_project_profile(root)
    chosen_target = target_python.strip() or profile["target_python"]
    result = postflight_verify(
        root,
        target_python=chosen_target,
        base_ref=base_ref,
        run_ruff=run_ruff,
        run_pytest=run_pytest,
    )
    findings = _findings_from_dicts(result["findings"], "POST")
    elapsed_ms = int((time.perf_counter() - started) * 1000)
    status = _coerce_status(str(result.get("status", "ok")))
    summary = (
        f"Postflight {status}: CPython {chosen_target} errores={result['cpython']['compile_errors_count']}, "
        f"Floor Guard={'PASS' if result['floor_guard']['passed'] else 'BLOCKED'}, "
        f"hallazgos={len(findings)}."
    )
    return finalize_tool_response(
        ToolResponse(
            tool="pydev_postflight_verify",
            status=status,
            project_root=str(root),
            target_python=chosen_target,
            summary=summary,
            findings=findings,
            metrics={
                "files_scanned": result["cpython"]["files_checked"],
                "compile_errors": result["cpython"]["compile_errors_count"],
                "floor_guard_passed": result["floor_guard"]["passed"],
                "duration_ms": elapsed_ms,
            },
            data={
                "floor_guard": result["floor_guard"],
                "harmony_summary": result["harmony_summary"],
                "clean_summary": result["clean_summary"],
                "checks": result["checks"],
            },
            next_actions=(
                ["Corrige las violaciones de Floor Guard o errores de compilación antes de continuar."]
                if status == "blocked"
                else ["Verificación post-edición completada sin bloqueos."]
            ),
        )
    )


@mcp.tool(
    name="pydev_scaffold_blueprint",
    description=(
        "Devuelve planos arquitectónicos verificados Secure by Design (árbol, contratos E1..E5 "
        "y cerrojos de arranque) para django, fastapi, flask, fasthtml, flet, mcp o pure_python."
    ),
    annotations=_READ_ONLY_LOCAL,
    structured_output=True,
)
def pydev_scaffold_blueprint(
    project_root: Annotated[str, Field(description="Ruta absoluta al directorio raíz del proyecto.")],
    profile_name: Annotated[
        str,
        Field(description="Perfil de plano: django, fastapi, flask, fasthtml, flet, mcp o pure_python."),
    ],
) -> ToolResponse:
    """Entrega un plano de arquitectura segura sin escribir archivos automáticamente."""
    started = time.perf_counter()
    root = _require_root_or_tool_error(project_root)
    profile = detect_project_profile(root)
    blueprint = get_scaffold_blueprint(profile_name)
    elapsed_ms = int((time.perf_counter() - started) * 1000)
    status = _coerce_status(str(blueprint.get("status", "ok")))
    summary = (
        f"Plano Secure by Design para '{blueprint['profile']}' ({blueprint['stack']})."
        if status == "ok"
        else str(blueprint.get("reason", "Perfil no reconocido."))
    )
    return finalize_tool_response(
        ToolResponse(
            tool="pydev_scaffold_blueprint",
            status=status,
            project_root=str(root),
            target_python=profile["target_python"],
            summary=summary,
            findings=[],
            metrics={"duration_ms": elapsed_ms},
            data=blueprint,
            next_actions=(
                ["Revisa los contratos E1..E5 y crea los archivos con aprobación explícita."]
                if status == "ok"
                else [f"Usa uno de los perfiles válidos: {', '.join(blueprint['supported_profiles'])}."]
            ),
        )
    )


def build_http_app(
    *,
    host: str = "127.0.0.1",
    stateless_http: bool = True,
    json_response: bool = True,
    max_request_body_size: int = 4 * 1024 * 1024,
) -> Any:
    """Construye la aplicación ASGI Streamable HTTP sin pasar `port` (límite de `mcp 2.4.1`)."""
    enforce_strict_tool_schemas(mcp)
    return mcp.streamable_http_app(
        host=host,
        stateless_http=stateless_http,
        json_response=json_response,
        max_request_body_size=max_request_body_size,
    )


def run_server(
    transport: str = "stdio",
    *,
    host: str = "127.0.0.1",
    port: int = 8000,
    stateless_http: bool = True,
    json_response: bool = True,
    max_request_body_size: int = 4 * 1024 * 1024,
) -> None:
    """Arranca `MCPServer` sobre `stdio` o `streamable-http` con esquemas estrictos."""
    hardened = enforce_strict_tool_schemas(mcp)
    logger.info(
        "Iniciando Masterpython v%s (%d herramientas endurecidas, transporte=%s)",
        __version__,
        hardened,
        transport,
    )
    if transport == "stdio":
        mcp.run(transport="stdio")
    elif transport == "streamable-http":
        mcp.run(
            transport="streamable-http",
            host=host,
            port=port,
            stateless_http=stateless_http,
            json_response=json_response,
            max_request_body_size=max_request_body_size,
        )
    else:
        raise ValueError(f"Transporte no soportado: {transport}")


enforce_strict_tool_schemas(mcp)
