"""Grafo determinista de armonía cruzada `E1 ↔ E2 ↔ E3 ↔ E4 ↔ E5`."""

from __future__ import annotations

import ast
import re
from pathlib import Path
from typing import Any

from .safe_exec import ast_dotted_name, detect_project_profile, iter_repo_files, read_text_safe

_ROUTE_DECORATORS = frozenset({"get", "post", "put", "patch", "delete", "route", "api_route", "rt"})
_MODEL_BASES = frozenset({"Model", "DeclarativeBase", "Base", "SQLModel"})
_DTO_BASES = frozenset({"BaseModel", "StrictModel", "TypedDict", "Serializer", "ModelSerializer"})
_MONEY_FIELD_RE = re.compile(r"(?:amount|price|total|balance|saldo|precio|monto|costo)", re.IGNORECASE)
_HTMX_V4_ATTR_RE = re.compile(r"\b(hx-headers:inherited|hx-action|hx-method|hx-config|hx-ignore|hx-status:\d{3})\b")
_HTMX_V2_ATTR_RE = re.compile(r"\b(hx-inherit|hx-disabled-elt|hx-history-elt|hx-prompt|hx-request)\b")
_HTMX_V2_EVENT_RE = re.compile(r"\b(htmx:configRequest|htmx:afterOnLoad|htmx:sendError|htmx:responseError)\b")
_HTMX_RAW_HEADERS_RE = re.compile(r'hx-headers\s*=\s*(["\'])(.*?)\1', re.IGNORECASE | re.DOTALL)
_HX_DELETE_RE = re.compile(r"<(?:button|a|input|div)\b[^>]*\bhx-delete\s*=", re.IGNORECASE)
_FORM_BLOCK_RE = re.compile(r"<form\b[^>]*>([\s\S]*?)</form>", re.IGNORECASE)
_HTML_CALL_RE = re.compile(
    r'\b(?:hx-(?:get|post|put|patch|delete|action)|action)\s*=\s*["\'](/[^"\'?#]*)',
    re.IGNORECASE,
)
_JS_FETCH_RE = re.compile(
    r'(?:fetch|axios\.(?:get|post|put|patch|delete)|apiFetch)\s*\(\s*[`"\']((?:https?://[^/`"\']+)?/[^`"\'?#]+)',
    re.IGNORECASE,
)
_DART_HTTP_RE = re.compile(
    r'\b(?:dio|client|http)\.(?:get|post|put|patch|delete)\s*\(\s*["\']((?:https?://[^/"\']+)?/[^"\'?#]+)',
    re.IGNORECASE,
)
_DART_FIELD_RE = re.compile(
    r"\b(?:final\s+)?(String|int|double|bool|DateTime|Decimal)(\??)\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*;"
)
_DART_FROM_JSON_KEY_RE = re.compile(r"json\[\s*['\"]([a-zA-Z_][a-zA-Z0-9_]*)['\"]\s*\]")
_DJANGO_PATH_RE = re.compile(r"\b(?:path|re_path)\s*\(\s*[\"']([^\"']*)[\"']")
_FLET_PAGE_SERVICES = frozenset({"client_storage", "set_clipboard", "get_clipboard", "launch_url"})
_E4_SECURITY_SYMBOLS = frozenset(
    {
        "Depends",
        "Security",
        "login_required",
        "permission_required",
        "CORSMiddleware",
        "CsrfViewMiddleware",
        "CSRFProtect",
        "require_auth",
        "require_admin",
    }
)
_DART_DATETIME_UNSAFE_RE = re.compile(r"\bDateTime\.(?:parse|now)\([^;\n)]*\)")


def _normalize_route(path: str) -> str:
    cleaned = re.sub(r"^https?://[^/]+", "", (path or "").strip())
    cleaned = re.sub(r"\{[^}]+\}", ":param", cleaned)
    cleaned = re.sub(r"<[^>]+>", ":param", cleaned)
    cleaned = re.sub(r"\$\{[^}]+\}", ":param", cleaned)
    cleaned = re.sub(r":[A-Za-z_][A-Za-z0-9_]*", ":param", cleaned)
    if not cleaned.startswith("/"):
        cleaned = "/" + cleaned
    return cleaned.rstrip("/") or "/"


def _snake_to_camel(value: str) -> str:
    parts = value.split("_")
    return parts[0] + "".join(part.capitalize() for part in parts[1:])


def _make_finding(
    *,
    rel: str,
    line: int,
    rule_id: str,
    severity: str,
    layer: str,
    cwe: str,
    message: str,
    evidence: str,
    remediation: str,
    doc_ref: str = "",
) -> dict[str, Any]:
    return {
        "file": rel,
        "line": max(0, int(line)),
        "rule_id": rule_id,
        "severity": severity,
        "layer": layer,
        "cwe": cwe,
        "message": message,
        "evidence": evidence.strip()[:180],
        "remediation": remediation,
        "doc_ref": doc_ref,
    }


def _extract_subscript_type_info(annotation: ast.Subscript) -> tuple[str, bool]:
    head = ast_dotted_name(annotation.value)
    if head in {"Optional", "typing.Optional"}:
        inner, _ = _extract_ann_type_info(annotation.slice)
        return (inner, True)
    if head in {"Union", "typing.Union"} and isinstance(annotation.slice, ast.Tuple):
        items = [_extract_ann_type_info(elt) for elt in annotation.slice.elts]
        is_null = any(t == "None" or n for t, n in items)
        non_null = next((t for t, _ in items if t and t != "None"), "")
        return (non_null, is_null)
    return (head, False)


def _extract_ann_type_info(annotation: ast.AST | None) -> tuple[str, bool]:
    if annotation is None:
        return ("", False)
    if isinstance(annotation, ast.BinOp) and isinstance(annotation.op, ast.BitOr):
        left_t, left_n = _extract_ann_type_info(annotation.left)
        right_t, right_n = _extract_ann_type_info(annotation.right)
        return (left_t if left_t != "None" else right_t, left_n or right_n or "None" in (left_t, right_t))
    if isinstance(annotation, ast.Subscript):
        return _extract_subscript_type_info(annotation)
    if isinstance(annotation, ast.Constant) and annotation.value is None:
        return ("None", True)
    return (ast_dotted_name(annotation), False)


def _extract_router_prefixes(tree: ast.Module) -> dict[str, str]:
    prefixes: dict[str, str] = {}
    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            if isinstance(node.value, ast.Call):
                cname = ast_dotted_name(node.value.func).split(".")[-1]
                if cname in {"APIRouter", "Blueprint"}:
                    for kw in node.value.keywords:
                        if kw.arg in {"prefix", "url_prefix"} and isinstance(kw.value, ast.Constant):
                            if isinstance(kw.value.value, str):
                                prefixes[node.targets[0].id] = kw.value.value.rstrip("/")
    return prefixes


def _route_matches_registered(consumer_norm: str, routes_map: dict[str, list[dict[str, Any]]]) -> bool:
    """Comprueba coincidencia exacta o por segmentos parametrizados (`:param`)."""
    if consumer_norm in routes_map:
        return True
    c_segs = [seg for seg in consumer_norm.split("/") if seg]
    for reg_norm in routes_map:
        r_segs = [seg for seg in reg_norm.split("/") if seg]
        if len(c_segs) != len(r_segs):
            continue
        matched = all(
            c_seg == r_seg or r_seg == ":param" or c_seg == ":param"
            for c_seg, r_seg in zip(c_segs, r_segs, strict=True)
        )
        if matched:
            return True
    return False


def _scan_class_node(
    node: ast.ClassDef,
    rel: str,
    lines: list[str],
    nodes: dict[str, list[dict[str, Any]]],
    dto_fields: dict[str, dict[str, Any]],
    findings: list[dict[str, Any]],
) -> None:
    bases = {ast_dotted_name(base).split(".")[-1] for base in node.bases}
    is_model = bool(bases & _MODEL_BASES)
    is_dto = bool(bases & _DTO_BASES) or any(
        "dataclass" in ast_dotted_name(dec.func if isinstance(dec, ast.Call) else dec)
        for dec in node.decorator_list
    )
    if is_model:
        nodes["E1"].append({"name": node.name, "file": rel, "line": node.lineno})
    if not is_dto:
        return
    nodes["E2"].append({"name": node.name, "file": rel, "line": node.lineno})
    for stmt in node.body:
        if not (isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name)):
            continue
        field_name = stmt.target.id
        base_type, nullable = _extract_ann_type_info(stmt.annotation)
        dto_fields[field_name] = {
            "type": base_type,
            "nullable": nullable,
            "file": rel,
            "line": stmt.lineno,
            "dto": node.name,
        }
        if _MONEY_FIELD_RE.search(field_name) and base_type == "float":
            findings.append(
                _make_finding(
                    rel=rel,
                    line=stmt.lineno,
                    rule_id="HARM_MONEY_FLOAT_PRECISION",
                    severity="high",
                    layer="E2",
                    cwe="CWE-682",
                    message=f"Campo monetario '{field_name}' tipado como float en '{node.name}'.",
                    evidence=lines[stmt.lineno - 1] if 1 <= stmt.lineno <= len(lines) else field_name,
                    remediation="Usa Decimal (serializado como cadena exacta) para montos monetarios.",
                )
            )


def _scan_route_decorators(
    node: ast.FunctionDef | ast.AsyncFunctionDef,
    rel: str,
    prefixes: dict[str, str],
    nodes: dict[str, list[dict[str, Any]]],
    routes_map: dict[str, list[dict[str, Any]]],
) -> None:
    for dec in node.decorator_list:
        if not isinstance(dec, ast.Call):
            continue
        if isinstance(dec.func, ast.Attribute):
            attr = dec.func.attr.lower()
            recv = ast_dotted_name(dec.func.value)
        elif isinstance(dec.func, ast.Name):
            attr = dec.func.id.lower()
            recv = ""
        else:
            continue
        if attr not in _ROUTE_DECORATORS or not dec.args:
            continue
        arg0 = dec.args[0]
        if not (isinstance(arg0, ast.Constant) and isinstance(arg0.value, str)):
            continue
        prefix = prefixes.get(recv, "")
        raw_path = arg0.value
        full_path = f"{prefix}{raw_path}" if prefix and not raw_path.startswith(prefix) else raw_path
        norm = _normalize_route(full_path)
        entry = {"path": full_path, "method": attr.upper(), "file": rel, "line": node.lineno}
        nodes["E3"].append(entry)
        routes_map.setdefault(norm, []).append(entry)


def _scan_flet_call(
    node: ast.Call,
    rel: str,
    lines: list[str],
    findings: list[dict[str, Any]],
) -> None:
    dotted = ast_dotted_name(node.func)
    excerpt = lines[node.lineno - 1] if 1 <= node.lineno <= len(lines) else ""
    if dotted in {"ft.app", "flet.app"}:
        findings.append(
            _make_finding(
                rel=rel,
                line=node.lineno,
                rule_id="FLET1_DEPRECATED_FT_APP",
                severity="high",
                layer="E3",
                cwe="CWE-477",
                message="ft.app() fue reemplazado en Flet 1.0+.",
                evidence=excerpt,
                remediation="Usa ft.run(main) o ft.run_async(main).",
                doc_ref="https://flet.dev/docs/",
            )
        )
    elif dotted.endswith(".go") and "page" in dotted:
        findings.append(
            _make_finding(
                rel=rel,
                line=node.lineno,
                rule_id="FLET1_DEPRECATED_PAGE_GO",
                severity="medium",
                layer="E3",
                cwe="CWE-477",
                message="page.go() debe reemplazarse por await page.push_route() en Flet 1.0+.",
                evidence=excerpt,
                remediation="Migra la navegación a await page.push_route('/ruta').",
                doc_ref="https://flet.dev/docs/",
            )
        )
    elif dotted in {"ft.ElevatedButton", "flet.ElevatedButton"} and any(kw.arg == "text" for kw in node.keywords):
        findings.append(
            _make_finding(
                rel=rel,
                line=node.lineno,
                rule_id="FLET1_BUTTON_TEXT_ARG",
                severity="medium",
                layer="E5",
                cwe="CWE-477",
                message="ft.ElevatedButton(text=...) está obsoleto en Flet 1.0+.",
                evidence=excerpt,
                remediation="Usa ft.Button(content=ft.Text('...')).",
                doc_ref="https://flet.dev/docs/",
            )
        )


def _scan_flet_mobile_import(
    node: ast.Import | ast.ImportFrom,
    rel: str,
    lines: list[str],
    findings: list[dict[str, Any]],
) -> None:
    mods = (
        [alias.name.split(".")[0] for alias in node.names]
        if isinstance(node, ast.Import)
        else ([node.module.split(".")[0]] if node.module else [])
    )
    for mod in mods:
        if mod in {"subprocess", "multiprocessing"}:
            findings.append(
                _make_finding(
                    rel=rel,
                    line=node.lineno,
                    rule_id="FLET_MOBILE_BLOCKED_MODULE",
                    severity="high",
                    layer="E3",
                    cwe="CWE-248",
                    message=f"El módulo '{mod}' no es seguro/soportado en compilaciones móviles Flet.",
                    evidence=lines[node.lineno - 1] if 1 <= node.lineno <= len(lines) else mod,
                    remediation="Delega tareas pesadas o procesos al backend remoto por HTTPS.",
                )
            )


def _record_e4_guard_and_flet(
    node: ast.Call,
    rel: str,
    lines: list[str],
    has_flet: bool,
    nodes: dict[str, list[dict[str, Any]]],
    findings: list[dict[str, Any]],
) -> None:
    callee_short = ast_dotted_name(node.func).split(".")[-1]
    if callee_short in _E4_SECURITY_SYMBOLS:
        nodes["E4"].append({"guard": callee_short, "file": rel, "line": node.lineno})
    if has_flet:
        _scan_flet_call(node, rel, lines, findings)


def _check_flet_page_service_attr(
    node: ast.Attribute,
    rel: str,
    lines: list[str],
    findings: list[dict[str, Any]],
) -> None:
    if node.attr not in _FLET_PAGE_SERVICES or "page" not in ast_dotted_name(node.value).lower():
        return
    findings.append(
        _make_finding(
            rel=rel,
            line=node.lineno,
            rule_id="FLET1_DEPRECATED_PAGE_SERVICE",
            severity="medium",
            layer="E3",
            cwe="CWE-477",
            message=f"Servicio '{node.attr}' acoplado a page está obsoleto en Flet 1.0+.",
            evidence=lines[node.lineno - 1] if 1 <= node.lineno <= len(lines) else node.attr,
            remediation=(
                "Usa servicios independientes async "
                "(ft.SharedPreferences, ft.Clipboard, ft.UrlLauncher)."
            ),
            doc_ref="https://flet.dev/docs/",
        )
    )


def _scan_django_urlpatterns_text(
    rel: str,
    text: str,
    nodes: dict[str, list[dict[str, Any]]],
    routes_map: dict[str, list[dict[str, Any]]],
) -> None:
    for match in _DJANGO_PATH_RE.finditer(text):
        raw_p = match.group(1)
        norm = _normalize_route(raw_p)
        lineno = text[: match.start()].count("\n") + 1
        entry = {"path": "/" + raw_p.lstrip("/"), "method": "HTTP", "file": rel, "line": lineno}
        nodes["E3"].append(entry)
        routes_map.setdefault(norm, []).append(entry)


def _scan_python_graph_node(
    rel: str,
    text: str,
    tree: ast.Module,
    frameworks: set[str],
    nodes: dict[str, list[dict[str, Any]]],
    dto_fields: dict[str, dict[str, Any]],
    routes_map: dict[str, list[dict[str, Any]]],
    findings: list[dict[str, Any]],
) -> None:
    lines = text.splitlines()
    prefixes = _extract_router_prefixes(tree)
    has_flet = "flet" in frameworks
    has_mobile_flet = has_flet and bool(re.search(r"\bft\.run|\bft\.app\b|apk|aab|ipa|mobile", text, re.IGNORECASE))

    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef):
            _scan_class_node(node, rel, lines, nodes, dto_fields, findings)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            _scan_route_decorators(node, rel, prefixes, nodes, routes_map)
        elif isinstance(node, ast.Call):
            _record_e4_guard_and_flet(node, rel, lines, has_flet, nodes, findings)
        elif has_mobile_flet and isinstance(node, (ast.Import, ast.ImportFrom)):
            _scan_flet_mobile_import(node, rel, lines, findings)
        elif has_flet and isinstance(node, ast.Attribute):
            _check_flet_page_service_attr(node, rel, lines, findings)

    if "django" in frameworks or "urlpatterns" in text:
        _scan_django_urlpatterns_text(rel, text, nodes, routes_map)


def _scan_htmx_and_html(
    rel: str,
    text: str,
    htmx_version: str,
    nodes: dict[str, list[dict[str, Any]]],
    consumer_calls: list[dict[str, Any]],
    findings: list[dict[str, Any]],
) -> None:
    nodes["E5"].append({"kind": "template", "file": rel, "line": 1})
    for match in _HTML_CALL_RE.finditer(text):
        lineno = text[: match.start()].count("\n") + 1
        consumer_calls.append(
            {"path": match.group(1), "norm": _normalize_route(match.group(1)), "file": rel, "line": lineno}
        )

    if htmx_version == "4.x":
        _check_htmx4_rules(rel, text, findings)
    elif htmx_version == "2.x":
        _check_htmx2_rules(rel, text, findings)


def _check_htmx4_rules(rel: str, text: str, findings: list[dict[str, Any]]) -> None:
    for match in _HTMX_RAW_HEADERS_RE.finditer(text):
        header_val = match.group(2).strip()
        tag_start = text.rfind("<", 0, match.start())
        tag_fragment = text[tag_start : match.end()] if tag_start >= 0 else match.group(0)
        lineno = text[: match.start()].count("\n") + 1
        if "hx-headers:inherited" not in tag_fragment.lower():
            findings.append(
                _make_finding(
                    rel=rel,
                    line=lineno,
                    rule_id="HTMX4_INHERITED_HEADERS",
                    severity="high",
                    layer="E5",
                    cwe="CWE-352",
                    message="En HTMX 4.0 la herencia es explícita: falta hx-headers:inherited.",
                    evidence=match.group(0),
                    remediation="Sustituye hx-headers por hx-headers:inherited con JSON válido.",
                    doc_ref="https://htmx.org/docs/",
                )
            )
        if header_val.lower().startswith(("javascript:", "js:")):
            findings.append(
                _make_finding(
                    rel=rel,
                    line=lineno,
                    rule_id="HTMX4_HEADERS_JS_SCHEME",
                    severity="high",
                    layer="E5",
                    cwe="CWE-79",
                    message="hx-headers usa esquema javascript:/js: no confiable en HTMX 4.0.",
                    evidence=match.group(0),
                    remediation=(
                        "Provee un objeto JSON literal estático o añade el token "
                        "vía evento htmx:config:request."
                    ),
                )
            )
    for form_match in _FORM_BLOCK_RE.finditer(text):
        form_body = form_match.group(1)
        for del_match in _HX_DELETE_RE.finditer(form_body):
            tag_end = form_body.find(">", del_match.start())
            tag_text = form_body[del_match.start() : tag_end + 1 if tag_end > 0 else len(form_body)]
            if "hx-include" not in tag_text.lower():
                lineno = text[: form_match.start() + del_match.start()].count("\n") + 1
                findings.append(
                    _make_finding(
                        rel=rel,
                        line=lineno,
                        rule_id="HTMX4_DELETE_MISSING_INCLUDE",
                        severity="medium",
                        layer="E5",
                        cwe="CWE-20",
                        message='hx-delete dentro de un <form> en HTMX 4.0 requiere hx-include="closest form".',
                        evidence=tag_text,
                        remediation=(
                            'Añade hx-include="closest form" cuando el borrado '
                            "dependa de campos del formulario."
                        ),
                    )
                )
    for match in _HTMX_V2_EVENT_RE.finditer(text):
        lineno = text[: match.start()].count("\n") + 1
        findings.append(
            _make_finding(
                rel=rel,
                line=lineno,
                rule_id="HTMX4_LEGACY_V2_EVENT",
                severity="high",
                layer="E5",
                cwe="CWE-477",
                message=f"Evento '{match.group(1)}' pertenece a HTMX 2.x y no dispara en HTMX 4.0.",
                evidence=match.group(0),
                remediation="Migra a eventos HTMX 4.0 como htmx:config:request o htmx:response:error.",
            )
        )
    for match in _HTMX_V2_ATTR_RE.finditer(text):
        lineno = text[: match.start()].count("\n") + 1
        findings.append(
            _make_finding(
                rel=rel,
                line=lineno,
                rule_id="HTMX4_LEGACY_V2_ATTR",
                severity="medium",
                layer="E5",
                cwe="CWE-477",
                message=f"Atributo '{match.group(1)}' es exclusivo de HTMX 2.x.",
                evidence=match.group(0),
                remediation="Sustituye por el atributo equivalente de HTMX 4.0 (:inherited).",
            )
        )


def _check_htmx2_rules(rel: str, text: str, findings: list[dict[str, Any]]) -> None:
    for match in _HTMX_V4_ATTR_RE.finditer(text):
        lineno = text[: match.start()].count("\n") + 1
        findings.append(
            _make_finding(
                rel=rel,
                line=lineno,
                rule_id="HTMX2_UNSUPPORTED_V4_ATTR",
                severity="high",
                layer="E5",
                cwe="CWE-477",
                message=f"Atributo '{match.group(1)}' es exclusivo de HTMX 4.0 y no opera en HTMX 2.x.",
                evidence=match.group(0),
                remediation="Usa atributos HTMX 2.x o actualiza la dependencia a HTMX 4.0.",
            )
        )


def _check_dart_fields(
    rel: str,
    text: str,
    lines: list[str],
    dto_fields: dict[str, dict[str, Any]],
    dart_camel_lookup: dict[str, str],
    findings: list[dict[str, Any]],
) -> None:
    for match in _DART_FIELD_RE.finditer(text):
        dart_type, nullable_mark, field_name = match.group(1), match.group(2), match.group(3)
        lineno = text[: match.start()].count("\n") + 1
        if _MONEY_FIELD_RE.search(field_name) and dart_type == "double":
            findings.append(
                _make_finding(
                    rel=rel,
                    line=lineno,
                    rule_id="DART_MONEY_DOUBLE_PRECISION",
                    severity="high",
                    layer="E5",
                    cwe="CWE-682",
                    message=f"Campo monetario Dart '{field_name}' usa double (pérdida de precisión decimal).",
                    evidence=lines[lineno - 1] if 1 <= lineno <= len(lines) else field_name,
                    remediation="Recibe montos como cadena exacta/Decimal desde la API y evita aritmética binaria.",
                )
            )
        py_name = field_name if field_name in dto_fields else dart_camel_lookup.get(field_name, "")
        if py_name and dto_fields[py_name]["nullable"] and nullable_mark != "?":
            dto_meta = dto_fields[py_name]
            findings.append(
                _make_finding(
                    rel=rel,
                    line=lineno,
                    rule_id="DART_NULLABILITY_MISMATCH",
                    severity="high",
                    layer="cross",
                    cwe="CWE-755",
                    message=(
                        f"El campo DTO '{py_name}' es nullable en Python ({dto_meta['file']}:{dto_meta['line']}) "
                        f"pero '{field_name}' no es nullable ({dart_type}) en Dart."
                    ),
                    evidence=lines[lineno - 1] if 1 <= lineno <= len(lines) else field_name,
                    remediation=f"Declara '{dart_type}? {field_name};' en el modelo Dart o elimina None en el DTO.",
                )
            )


def _scan_dart_consumer(
    rel: str,
    text: str,
    dto_fields: dict[str, dict[str, Any]],
    nodes: dict[str, list[dict[str, Any]]],
    consumer_calls: list[dict[str, Any]],
    findings: list[dict[str, Any]],
) -> None:
    lines = text.splitlines()
    nodes["E5"].append({"kind": "dart_client", "file": rel, "line": 1})
    for match in _DART_HTTP_RE.finditer(text):
        lineno = text[: match.start()].count("\n") + 1
        consumer_calls.append(
            {"path": match.group(1), "norm": _normalize_route(match.group(1)), "file": rel, "line": lineno}
        )
    dart_camel_lookup = {_snake_to_camel(key): key for key in dto_fields}
    _check_dart_fields(rel, text, lines, dto_fields, dart_camel_lookup, findings)
    has_py_datetime = any("datetime" in meta["type"].lower() for meta in dto_fields.values())
    if has_py_datetime:
        for dt_match in _DART_DATETIME_UNSAFE_RE.finditer(text):
            tail = text[dt_match.end() : dt_match.end() + 12]
            if ".toUtc()" not in tail:
                lineno = text[: dt_match.start()].count("\n") + 1
                findings.append(
                    _make_finding(
                        rel=rel,
                        line=lineno,
                        rule_id="DART_DATETIME_MISSING_UTC",
                        severity="medium",
                        layer="cross",
                        cwe="CWE-682",
                        message="Fecha Dart parsed/creada sin normalización explícita .toUtc().",
                        evidence=lines[lineno - 1] if 1 <= lineno <= len(lines) else dt_match.group(0),
                        remediation="Encadena .toUtc() y envía marcas temporales ISO-8601 UTC.",
                    )
                )
    for match in _DART_FROM_JSON_KEY_RE.finditer(text):
        key = match.group(1)
        if "_" not in key and key not in dto_fields and key in dart_camel_lookup:
            lineno = text[: match.start()].count("\n") + 1
            py_key = dart_camel_lookup[key]
            findings.append(
                _make_finding(
                    rel=rel,
                    line=lineno,
                    rule_id="DART_JSON_KEY_MISMATCH",
                    severity="high",
                    layer="cross",
                    cwe="CWE-684",
                    message=f"fromJson lee clave '{key}' pero el DTO Python expone '{py_key}' en snake_case.",
                    evidence=lines[lineno - 1] if 1 <= lineno <= len(lines) else key,
                    remediation=f"Lee json['{py_key}'] en Dart o añade alias explícito en Pydantic V2.",
                )
            )


def _group_graph_files(root: Path, scope: tuple[str, ...]) -> dict[str, list[tuple[str, str]]]:
    groups: dict[str, list[tuple[str, str]]] = {"py": [], "html": [], "dart": [], "js": []}
    files, _ = iter_repo_files(root, scope=scope, include_tests=False)
    for fpath in files:
        ext = fpath.suffix.lower()
        bucket = (
            "py"
            if ext == ".py"
            else "html"
            if ext in {".html", ".htm", ".jinja", ".jinja2"}
            else "dart"
            if ext == ".dart"
            else "js"
            if ext in {".js", ".ts", ".jsx", ".tsx"}
            else ""
        )
        if not bucket:
            continue
        text, _enc = read_text_safe(fpath)
        if text is not None:
            groups[bucket].append((fpath.relative_to(root).as_posix(), text))
    return groups


def scan_harmony_graph(
    repo_root: Path,
    *,
    htmx_version_override: str = "",
    scope: tuple[str, ...] = (),
) -> dict[str, Any]:
    """Construye y valida el grafo cruzado `E1..E5` con sensibilidad a versión HTMX/Flet/Dart."""
    root = repo_root.resolve()
    profile = detect_project_profile(root)
    frameworks = set(profile["frameworks"])
    htmx_version = htmx_version_override.strip() or profile["htmx_version"]
    groups = _group_graph_files(root, scope)

    nodes: dict[str, list[dict[str, Any]]] = {"E1": [], "E2": [], "E3": [], "E4": [], "E5": []}
    dto_fields: dict[str, dict[str, Any]] = {}
    routes_map: dict[str, list[dict[str, Any]]] = {}
    consumer_calls: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []

    for rel, text in groups["py"]:
        try:
            tree = ast.parse(text, filename=rel)
        except SyntaxError:
            continue
        _scan_python_graph_node(rel, text, tree, frameworks, nodes, dto_fields, routes_map, findings)

    for rel, text in groups["html"]:
        _scan_htmx_and_html(rel, text, htmx_version, nodes, consumer_calls, findings)
    for rel, text in groups["js"]:
        nodes["E5"].append({"kind": "js_client", "file": rel, "line": 1})
        for match in _JS_FETCH_RE.finditer(text):
            lineno = text[: match.start()].count("\n") + 1
            consumer_calls.append(
                {"path": match.group(1), "norm": _normalize_route(match.group(1)), "file": rel, "line": lineno}
            )
    for rel, text in groups["dart"]:
        _scan_dart_consumer(rel, text, dto_fields, nodes, consumer_calls, findings)

    if routes_map:
        for call in consumer_calls:
            if not _route_matches_registered(call["norm"], routes_map):
                findings.append(
                    _make_finding(
                        rel=call["file"],
                        line=call["line"],
                        rule_id="HARM_ORPHAN_CONSUMER_ROUTE",
                        severity="high",
                        layer="cross",
                        cwe="CWE-684",
                        message=f"El consumidor invoca la ruta '{call['path']}' sin definición coincidente en E3.",
                        evidence=call["path"],
                        remediation="Alinea la ruta del cliente/plantilla con el router o urlpatterns del backend.",
                    )
                )

    return {
        "htmx_version": htmx_version,
        "frameworks": sorted(frameworks),
        "node_counts": {layer: len(items) for layer, items in nodes.items()},
        "routes_count": sum(len(items) for items in routes_map.values()),
        "consumer_calls_count": len(consumer_calls),
        "edges_count": len(consumer_calls) + len(dto_fields),
        "nodes": nodes,
        "routes": list(routes_map.keys()),
        "findings": findings,
    }
