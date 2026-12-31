"""Reglas AST y de configuración *Secure by Design* (Bloque 1 y Bloque 2) enlazadas a CWE/WSTG/ATT&CK."""

from __future__ import annotations

import ast
import io
import math
import re
import tokenize
from collections import defaultdict
from pathlib import Path
from typing import Any

from .models import lookup_attack, lookup_cwe, lookup_wstg, redact_secrets_in_text
from .safe_exec import (
    ast_dotted_name,
    is_confined_regular_file,
    iter_ast_function_scope,
    iter_repo_files,
    read_text_safe,
)

_SQL_KW_RE = re.compile(r"\b(?:SELECT|INSERT|UPDATE|DELETE)\b", re.IGNORECASE)
_SQL_CLAUSE_RE = re.compile(r"\b(?:FROM|INTO|SET|WHERE|TABLE)\b", re.IGNORECASE)

_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b")),
    ("private_key_pem", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    (
        "generic_secret",
        re.compile(
            r"(?i)\b(?:api_key|secret_key|password|passwd|jwt_secret|auth_token)"
            r"\s*[:=]\s*[\"']([A-Za-z0-9_\-+/=]{16,})[\"']"
        ),
    ),
)

_PLACEHOLDER_MARKERS = ("example", "change-me", "placeholder", "your_", "dummy", "xxxx", "redacted", "sample")
_AUTH_GUARD_RE = re.compile(
    r"\b(?:Depends|login_required|permission_required|require_auth|require_admin|"
    r"get_current_user|verify_jwt|IsAuthenticated|authorize|auth_required)\b",
    re.IGNORECASE,
)
_OWNER_FILTER_RE = re.compile(r"\b(?:owner_id|user_id|tenant_id|org_id|account_id|request\.user|current_user)\b")
_CONCURRENCY_MUTATION_RE = re.compile(
    r"(?:\b(?:balance|saldo|stock|inventory|inventario|coupon|cupon|credit|credito)\b[^\n]{0,40}(?:-=|\+=|=))",
    re.IGNORECASE,
)
_TX_LOCK_RE = re.compile(r"\b(?:select_for_update|with_for_update|FOR\s+UPDATE|atomic\s*\(|BEGIN\s+IMMEDIATE)\b", re.I)
_ROUTE_DECORATOR_ATTRS = frozenset({"get", "post", "put", "patch", "delete", "route", "api_route"})
_HTTP_METHODS = frozenset({"get", "post", "put", "patch", "delete", "request", "head", "Client", "AsyncClient"})
_EXTERNAL_FORM_RE = re.compile(
    r"<form\b[^>]*action\s*=\s*[\"']https?://[^\"']+[\"'][^>]*>([\s\S]{0,1200}?)</form>",
    re.IGNORECASE,
)
_DJANGO_CSRF_TAG_RE = re.compile(r"\{\%\s*csrf_token\s*\%\}|\{\{\s*csrf_input\s*\}\}")
_UNSAFE_HTML_SINKS = frozenset({"NotStr", "mark_safe", "Markup"})
_INSECURE_WEAK_SECRET_VALUES = frozenset(
    {"secret", "changeme", "default", "dev-secret", "insecure", "password", "test"}
)
_DJANGO_ORM_SYNC_ATTRS = frozenset({"filter", "all", "get", "exclude", "first", "last", "count", "exists", "create"})


def _shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    freq = {char: value.count(char) / len(value) for char in set(value)}
    return -sum(prob * math.log2(prob) for prob in freq.values())


def _enrich_doc_ref(cwe_id: str, wstg_id: str = "", attack_id: str = "", fallback: str = "") -> str:
    parts: list[str] = []
    if cwe_id:
        cwe = lookup_cwe(cwe_id)
        parts.append(f"{cwe_id} ({cwe['name']})" if cwe else cwe_id)
    if wstg_id and lookup_wstg(wstg_id):
        parts.append(wstg_id)
    if attack_id and lookup_attack(attack_id):
        parts.append(attack_id)
    if fallback:
        parts.append(fallback)
    return " | ".join(parts)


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
    wstg: str = "",
    attack: str = "",
    doc_ref: str = "",
) -> dict[str, Any]:
    return {
        "file": rel,
        "line": max(1, int(line)) if rel else max(0, int(line)),
        "rule_id": rule_id,
        "severity": severity,
        "layer": layer,
        "cwe": cwe,
        "message": message,
        "evidence": redact_secrets_in_text(evidence.strip()[:200]),
        "remediation": remediation,
        "doc_ref": _enrich_doc_ref(cwe, wstg, attack, doc_ref),
    }


def _strip_py_strings_and_comments(text: str) -> dict[int, str]:
    """Devuelve líneas de código Python con literales de cadena y comentarios vaciados."""
    rows: list[list[str]] = [list(line) for line in text.splitlines()]
    try:
        for tok in tokenize.generate_tokens(io.StringIO(text).readline):
            if tok.type not in {tokenize.COMMENT, tokenize.STRING}:
                continue
            s_line, s_col = tok.start
            e_line, e_col = tok.end
            for lineno in range(s_line, e_line + 1):
                if 1 <= lineno <= len(rows):
                    row = rows[lineno - 1]
                    start = s_col if lineno == s_line else 0
                    end = e_col if lineno == e_line else len(row)
                    for col in range(max(0, start), min(len(row), end)):
                        row[col] = " "
    except (tokenize.TokenError, IndentationError):
        return {idx: line for idx, line in enumerate(text.splitlines(), 1)}
    return {idx: "".join(row) for idx, row in enumerate(rows, 1)}


def _collect_import_aliases(tree: ast.Module) -> tuple[dict[str, tuple[str, str]], set[str]]:
    imported_from: dict[str, tuple[str, str]] = {}
    imported_modules: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported_modules.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            top = node.module.split(".")[0]
            imported_modules.add(top)
            for alias in node.names:
                if alias.name != "*":
                    imported_from[alias.asname or alias.name] = (top, alias.name)
    return imported_from, imported_modules


def _extract_django_url_views(tree: ast.Module) -> dict[str, str]:
    """Extrae pares `nombre_funcion -> ruta` desde `urlpatterns = [path('...', vista)]`."""
    mapping: dict[str, str] = {}
    for node in tree.body:
        if not isinstance(node, ast.Assign):
            continue
        if not any(isinstance(t, ast.Name) and t.id == "urlpatterns" for t in node.targets):
            continue
        if not isinstance(node.value, (ast.List, ast.Tuple)):
            continue
        for elt in node.value.elts:
            if not (isinstance(elt, ast.Call) and len(elt.args) >= 2):
                continue
            if ast_dotted_name(elt.func).split(".")[-1] not in {"path", "re_path"}:
                continue
            route_arg, view_arg = elt.args[0], elt.args[1]
            if isinstance(route_arg, ast.Constant) and isinstance(route_arg.value, str):
                if isinstance(view_arg, ast.Name):
                    mapping[view_arg.id] = "/" + route_arg.value.lstrip("/")
    return mapping


def _check_django_async_orm(
    fn: ast.AsyncFunctionDef,
    rel: str,
    lines: list[str],
    findings: list[dict[str, Any]],
) -> None:
    for node in iter_ast_function_scope(fn):
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)):
            continue
        if node.func.attr not in _DJANGO_ORM_SYNC_ATTRS:
            continue
        if "objects" in ast_dotted_name(node.func.value).split("."):
            findings.append(
                _make_finding(
                    rel=rel,
                    line=node.lineno,
                    rule_id="DJANGO_SYNC_ORM_IN_ASYNC",
                    severity="high",
                    layer="E1",
                    cwe="CWE-400",
                    message="Consulta ORM síncrona dentro de una corrutina async def en Django.",
                    evidence=lines[node.lineno - 1] if 1 <= node.lineno <= len(lines) else "",
                    remediation="Usa métodos asíncronos (aget/afirst/acount) o envuelve con sync_to_async.",
                    doc_ref="https://docs.djangoproject.com/en/6.1/topics/async/",
                )
            )


def _check_fastapi_route(
    fn: ast.FunctionDef | ast.AsyncFunctionDef,
    rel: str,
    excerpt: str,
    src_slice: str,
    route_meta: dict[str, Any],
    findings: list[dict[str, Any]],
) -> None:
    path_str = str(route_meta.get("path", ""))
    method_str = str(route_meta.get("method", "GET"))
    has_rm = bool(route_meta.get("has_response_model"))
    ann_name = ast_dotted_name(fn.returns) if fn.returns is not None else ""
    if not has_rm and (fn.returns is None or ann_name in {"Any", "dict", "object"}):
        findings.append(
            _make_finding(
                rel=rel,
                line=fn.lineno,
                rule_id="FASTAPI_MISSING_RESPONSE_MODEL",
                severity="high",
                layer="E2",
                cwe="CWE-200",
                message=f"La ruta FastAPI '{method_str} {path_str}' no declara response_model ni DTO de salida.",
                evidence=excerpt,
                remediation="Declara response_model=<EsquemaPydantic> o una anotación de retorno DTO explícita.",
                doc_ref="https://fastapi.tiangolo.com/tutorial/response-model/",
            )
        )
    if "/oauth/register" in path_str.lower() or "dynamic_client_registration" in path_str.lower():
        findings.append(
            _make_finding(
                rel=rel,
                line=fn.lineno,
                rule_id="FASTAPI_FAKE_OAUTH_DCR",
                severity="high",
                layer="E4",
                cwe="CWE-287",
                message=f"Ruta de registro dinámico OAuth simulada detectada: '{path_str}'.",
                evidence=excerpt,
                remediation="Elimina endpoints DCR simulados y valida emisor, audiencia y expiración JWT.",
            )
        )
    raw_ret = re.search(r"\breturn\s+(?:db_obj|user_obj|order_obj|model_obj|\w+\.query\()", src_slice)
    if raw_ret and not has_rm:
        findings.append(
            _make_finding(
                rel=rel,
                line=fn.lineno,
                rule_id="SEC_RAW_ORM_EXPOSURE",
                severity="high",
                layer="E2",
                cwe="CWE-200",
                message="La ruta retorna un posible objeto ORM crudo sin serialización DTO.",
                evidence=excerpt,
                remediation="Convierte la respuesta mediante un esquema Pydantic V2 o Serializer explícito.",
            )
        )


def _check_route_function(
    fn: ast.FunctionDef | ast.AsyncFunctionDef,
    rel: str,
    lines: list[str],
    route_meta: dict[str, Any],
    is_fastapi: bool,
    findings: list[dict[str, Any]],
) -> None:
    src_slice = "\n".join(lines[max(0, fn.lineno - 1) : min(len(lines), fn.end_lineno or fn.lineno)])
    dec_src = "\n".join(lines[max(0, fn.lineno - 6) : max(0, fn.lineno - 1)])
    route_meta["has_auth"] = bool(_AUTH_GUARD_RE.search(dec_src + "\n" + src_slice))
    path_str = str(route_meta.get("path", ""))
    method_str = str(route_meta.get("method", "GET"))
    excerpt = lines[fn.lineno - 1] if 1 <= fn.lineno <= len(lines) else fn.name

    has_object_id = bool(re.search(r"\{[a-z_]*id\}|<[^>]*id>|/:\w*id", path_str, re.IGNORECASE))
    queries_db = bool(re.search(r"\b(?:objects\.get|objects\.filter|session\.get|db\.query|SELECT\s+)\b", src_slice))
    if has_object_id and queries_db and not _OWNER_FILTER_RE.search(src_slice):
        findings.append(
            _make_finding(
                rel=rel,
                line=fn.lineno,
                rule_id="SEC_BOLA_MISSING_OWNER_FILTER",
                severity="high",
                layer="E4",
                cwe="CWE-639",
                wstg="WSTG-ATHZ-04",
                attack="T1078",
                message=(
                    f"La ruta '{method_str} {path_str}' consulta por identificador "
                    "sin filtrar propietario o tenant."
                ),
                evidence=excerpt,
                remediation="Filtra por owner_id/user_id/tenant_id del usuario autenticado o activa RLS en BD.",
            )
        )

    if is_fastapi and route_meta.get("framework") == "fastapi":
        _check_fastapi_route(fn, rel, excerpt, src_slice, route_meta, findings)

    if route_meta.get("is_websocket") and ".accept(" in src_slice and "origin" not in src_slice.lower():
        findings.append(
            _make_finding(
                rel=rel,
                line=fn.lineno,
                rule_id="SEC_WS_MISSING_ORIGIN_CHECK",
                severity="high",
                layer="E4",
                cwe="CWE-346",
                message="WebSocket ejecuta accept() sin validar la cabecera Origin (riesgo CSWH).",
                evidence=excerpt,
                remediation="Valida headers.get('origin') contra una lista blanca antes de accept().",
            )
        )


def _has_bool_kw(node: ast.Call, arg_name: str, expected: bool) -> bool:
    return any(
        kw.arg == arg_name and isinstance(kw.value, ast.Constant) and kw.value.value is expected
        for kw in node.keywords
    )


def _check_resolved_mod_call(
    node: ast.Call,
    mod: str,
    attr: str,
    rel: str,
    excerpt: str,
    findings: list[dict[str, Any]],
) -> None:
    if mod == "subprocess" and _has_bool_kw(node, "shell", True):
        findings.append(
            _make_finding(
                rel=rel,
                line=node.lineno,
                rule_id="SEC_SUBPROCESS_SHELL_TRUE",
                severity="critical",
                layer="E3",
                cwe="CWE-78",
                attack="T1059",
                message=f"Ejecución de subproceso con shell=True en {mod}.{attr}().",
                evidence=excerpt,
                remediation="Usa una lista de argumentos con shell=False.",
            )
        )
    elif mod in {"pickle", "marshal"} and attr in {"load", "loads"}:
        findings.append(
            _make_finding(
                rel=rel,
                line=node.lineno,
                rule_id="SEC_UNSAFE_DESERIALIZATION",
                severity="critical",
                layer="E1",
                cwe="CWE-502",
                message=f"Deserialización insegura con {mod}.{attr}().",
                evidence=excerpt,
                remediation="Usa JSON u otro formato sin ejecución de código.",
            )
        )
    elif mod == "yaml" and attr == "load":
        if not any(kw.arg == "Loader" and "Safe" in ast_dotted_name(kw.value) for kw in node.keywords):
            findings.append(
                _make_finding(
                    rel=rel,
                    line=node.lineno,
                    rule_id="SEC_UNSAFE_YAML_LOAD",
                    severity="high",
                    layer="E1",
                    cwe="CWE-502",
                    message="yaml.load() sin SafeLoader permite ejecución de objetos arbitrarios.",
                    evidence=excerpt,
                    remediation="Utiliza yaml.safe_load() o Loader=yaml.SafeLoader.",
                )
            )
    elif mod == "jwt" and attr == "decode":
        _check_jwt_decode(node, rel, excerpt, findings)


def _check_jwt_decode(node: ast.Call, rel: str, excerpt: str, findings: list[dict[str, Any]]) -> None:
    for kw in node.keywords:
        if kw.arg == "options" and isinstance(kw.value, ast.Dict):
            for key, val in zip(kw.value.keys, kw.value.values, strict=False):
                is_off = (
                    isinstance(key, ast.Constant)
                    and key.value == "verify_signature"
                    and isinstance(val, ast.Constant)
                    and val.value is False
                )
                if is_off:
                    findings.append(
                        _make_finding(
                            rel=rel,
                            line=node.lineno,
                            rule_id="SEC_JWT_VERIFY_DISABLED",
                            severity="critical",
                            layer="E4",
                            cwe="CWE-347",
                            message="JWT decodificado con verify_signature=False.",
                            evidence=excerpt,
                            remediation="Habilita verificación de firma y restringe algorithms permitidos.",
                        )
                    )
        if kw.arg == "algorithms" and isinstance(kw.value, (ast.List, ast.Tuple, ast.Set)):
            if any(isinstance(elt, ast.Constant) and str(elt.value).lower() == "none" for elt in kw.value.elts):
                findings.append(
                    _make_finding(
                        rel=rel,
                        line=node.lineno,
                        rule_id="SEC_JWT_ALG_NONE",
                        severity="critical",
                        layer="E4",
                        cwe="CWE-347",
                        message="Lista de algoritmos JWT permite 'none'.",
                        evidence=excerpt,
                        remediation="Elimina 'none' y fija algoritmos asimétricos o HS256 fuerte.",
                    )
                )


def _check_http_client_call(node: ast.Call, rel: str, excerpt: str, findings: list[dict[str, Any]]) -> None:
    if not (isinstance(node.func, ast.Attribute) and node.func.attr in _HTTP_METHODS):
        return
    recv = ast_dotted_name(node.func.value).lower()
    if _has_bool_kw(node, "verify", False):
        findings.append(
            _make_finding(
                rel=rel,
                line=node.lineno,
                rule_id="SEC_TLS_VERIFY_DISABLED",
                severity="high",
                layer="E4",
                cwe="CWE-295",
                message="Verificación TLS desactivada (verify=False) en cliente HTTP.",
                evidence=excerpt,
                remediation="Elimina verify=False y usa el almacén de certificados del sistema.",
            )
        )
    if "httpx" in recv and node.func.attr in {"Client", "AsyncClient"}:
        if not _has_bool_kw(node, "trust_env", False) or _has_bool_kw(node, "follow_redirects", True):
            findings.append(
                _make_finding(
                    rel=rel,
                    line=node.lineno,
                    rule_id="SEC_HTTPX_SSRF_HARDENING",
                    severity="medium",
                    layer="E4",
                    cwe="CWE-918",
                    message="Cliente httpx sin trust_env=False o con follow_redirects=True.",
                    evidence=excerpt,
                    remediation="Configura trust_env=False, follow_redirects=False y DNS pinning de 3 pasos.",
                )
            )


def _has_wildcard_origin(node: ast.Call) -> bool:
    for kw in node.keywords:
        if kw.arg == "allow_origins" and isinstance(kw.value, (ast.List, ast.Tuple, ast.Set)):
            if any(isinstance(elt, ast.Constant) and elt.value == "*" for elt in kw.value.elts):
                return True
    return False


def _check_cookie_and_cors_call(
    node: ast.Call,
    func_short: str,
    dotted: str,
    rel: str,
    excerpt: str,
    has_flask: bool,
    findings: list[dict[str, Any]],
) -> None:
    if func_short == "fast_app" and _has_bool_kw(node, "sess_https_only", False):
        findings.append(
            _make_finding(
                rel=rel,
                line=node.lineno,
                rule_id="FASTHTML_INSECURE_SESSION_COOKIE",
                severity="high",
                layer="E4",
                cwe="CWE-614",
                message="fast_app() configura sess_https_only=False en cookies de sesión.",
                evidence=excerpt,
                remediation="Establece sess_https_only=True y same_site='lax' o 'strict' en producción.",
            )
        )
    if has_flask and dotted.endswith("set_cookie"):
        if not (_has_bool_kw(node, "httponly", True) and _has_bool_kw(node, "secure", True)):
            findings.append(
                _make_finding(
                    rel=rel,
                    line=node.lineno,
                    rule_id="FLASK_INSECURE_COOKIE",
                    severity="high",
                    layer="E4",
                    cwe="CWE-614",
                    message="set_cookie() en Flask sin httponly=True y secure=True.",
                    evidence=excerpt,
                    remediation="Añade httponly=True, secure=True y samesite='Lax' o 'Strict'.",
                )
            )
    if func_short == "add_middleware" and any("CORSMiddleware" in ast_dotted_name(a) for a in node.args):
        if _has_bool_kw(node, "allow_credentials", True) and _has_wildcard_origin(node):
            findings.append(
                _make_finding(
                    rel=rel,
                    line=node.lineno,
                    rule_id="SEC_CORS_WILDCARD_WITH_CREDENTIALS",
                    severity="critical",
                    layer="E4",
                    cwe="CWE-942",
                    message="CORS habilita allow_origins=['*'] junto con allow_credentials=True.",
                    evidence=excerpt,
                    remediation="Sustituye '*' por orígenes explícitos de confianza.",
                )
            )


def _check_builtin_and_stdout_call(
    node: ast.Call,
    rel: str,
    excerpt: str,
    has_mcp: bool,
    findings: list[dict[str, Any]],
) -> None:
    if isinstance(node.func, ast.Name) and node.func.id in {"eval", "exec"}:
        findings.append(
            _make_finding(
                rel=rel,
                line=node.lineno,
                rule_id="SEC_UNSAFE_EVAL_EXEC",
                severity="critical",
                layer="E3",
                cwe="CWE-94",
                message=f"Uso de builtin peligroso {node.func.id}().",
                evidence=excerpt,
                remediation="Reemplaza eval/exec por análisis seguro (ast.literal_eval o despachador explícito).",
            )
        )
    elif has_mcp and isinstance(node.func, ast.Name) and node.func.id == "print":
        if not any(kw.arg == "file" and ast_dotted_name(kw.value) == "sys.stderr" for kw in node.keywords):
            findings.append(
                _make_finding(
                    rel=rel,
                    line=node.lineno,
                    rule_id="MCP_STDOUT_PRINT",
                    severity="high",
                    layer="E3",
                    cwe="CWE-20",
                    message="Llamada print() hacia stdout dentro de un servidor MCP (corrompe framing JSON-RPC).",
                    evidence=excerpt,
                    remediation="Usa logging hacia sys.stderr o sys.stderr.write().",
                    doc_ref="https://modelcontextprotocol.io/specification/2026-07-28",
                )
            )


def _check_aead_call(
    node: ast.Call,
    func_short: str,
    rel: str,
    excerpt: str,
    findings: list[dict[str, Any]],
) -> None:
    if func_short == "AESGCM" and node.args:
        key_arg = node.args[0]
        if isinstance(key_arg, ast.Constant) and isinstance(key_arg.value, (bytes, bytearray)):
            if len(key_arg.value) != 32:
                findings.append(
                    _make_finding(
                        rel=rel,
                        line=node.lineno,
                        rule_id="SEC_AES256GCM_INVALID_KEY_SIZE",
                        severity="high",
                        layer="E1",
                        cwe="CWE-326",
                        message=f"AESGCM recibe clave literal de {len(key_arg.value)} bytes (se requieren 32).",
                        evidence="AESGCM(<clave redactada>)",
                        remediation="Carga una clave de 32 bytes (256 bits) desde entorno seguro.",
                    )
                )
    if isinstance(node.func, ast.Attribute) and node.func.attr in {"encrypt", "decrypt"}:
        pos_none = len(node.args) >= 3 and isinstance(node.args[2], ast.Constant) and node.args[2].value is None
        kw_none = any(
            kw.arg == "associated_data" and isinstance(kw.value, ast.Constant) and kw.value.value is None
            for kw in node.keywords
        )
        if pos_none or kw_none:
            findings.append(
                _make_finding(
                    rel=rel,
                    line=node.lineno,
                    rule_id="SEC_AESGCM_MISSING_AAD",
                    severity="high",
                    layer="E1",
                    cwe="CWE-327",
                    message="Cifrado AEAD (AESGCM) invocado con AAD=None; permite intercambio de celdas.",
                    evidence=excerpt,
                    remediation="Vincula AAD contextual como f'{tabla}.{columna}'.encode('utf-8').",
                )
            )


def _check_sink_call(
    node: ast.Call,
    func_short: str,
    rel: str,
    excerpt: str,
    has_fasthtml: bool,
    findings: list[dict[str, Any]],
) -> None:
    if func_short in _UNSAFE_HTML_SINKS and node.args:
        is_const = isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str)
        if not is_const:
            rule = "FASTHTML_NOTSTR_XSS" if has_fasthtml and func_short == "NotStr" else "SEC_UNSAFE_HTML_SINK"
            findings.append(
                _make_finding(
                    rel=rel,
                    line=node.lineno,
                    rule_id=rule,
                    severity="high",
                    layer="E5",
                    cwe="CWE-79",
                    message=f"Uso de {func_short}() con datos dinámicos (riesgo de XSS).",
                    evidence=excerpt,
                    remediation="Renderiza el texto escapado por defecto o sanea con lista blanca estricta.",
                )
            )
    if func_short == "model_to_dict" and not any(kw.arg == "fields" for kw in node.keywords):
        findings.append(
            _make_finding(
                rel=rel,
                line=node.lineno,
                rule_id="SEC_RAW_ORM_MODEL_TO_DICT",
                severity="high",
                layer="E2",
                cwe="CWE-200",
                message="model_to_dict() sin lista blanca 'fields=' expone columnas internas.",
                evidence=excerpt,
                remediation="Declara fields=[...] explícito o usa un DTO/Serializer dedicado.",
            )
        )
    _check_aead_call(node, func_short, rel, excerpt, findings)


def _check_call_node(
    node: ast.Call,
    rel: str,
    lines: list[str],
    imported_from: dict[str, tuple[str, str]],
    flags: dict[str, bool],
    findings: list[dict[str, Any]],
) -> None:
    excerpt = lines[node.lineno - 1] if 1 <= node.lineno <= len(lines) else ""
    dotted = ast_dotted_name(node.func)
    func_short = dotted.split(".")[-1]
    _check_builtin_and_stdout_call(node, rel, excerpt, flags["mcp"], findings)
    resolved: tuple[str, str] | None = None
    if isinstance(node.func, ast.Name):
        resolved = imported_from.get(node.func.id)
    elif isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
        resolved = (node.func.value.id, node.func.attr)
    if resolved is not None:
        _check_resolved_mod_call(node, resolved[0], resolved[1], rel, excerpt, findings)
    _check_sink_call(node, func_short, rel, excerpt, flags["fasthtml"], findings)
    _check_http_client_call(node, rel, excerpt, findings)
    _check_cookie_and_cors_call(node, func_short, dotted, rel, excerpt, flags["flask"], findings)


def _check_secret_key_assign(node: ast.Assign, rel: str, findings: list[dict[str, Any]]) -> None:
    if not (isinstance(node.value, ast.Constant) and isinstance(node.value.value, str)):
        return
    if node.value.value.lower() in _INSECURE_WEAK_SECRET_VALUES or len(node.value.value) < 16:
        findings.append(
            _make_finding(
                rel=rel,
                line=node.lineno,
                rule_id="SEC_WEAK_SECRET_KEY",
                severity="critical",
                layer="E4",
                cwe="CWE-798",
                message="SECRET_KEY débil o por defecto en código fuente.",
                evidence="SECRET_KEY = '[REDACTADO]'",
                remediation="Exige SECRET_KEY desde gestor de secretos o entorno y detén el arranque si falta.",
            )
        )


_DJANGO_SECURE_COOKIE_FLAGS = frozenset(
    {"SESSION_COOKIE_HTTPONLY", "SESSION_COOKIE_SECURE", "CSRF_COOKIE_SECURE"}
)
_SECRET_ENV_KEY_RE = re.compile(r"(?:SECRET|TOKEN|PASSWORD|PASSWD|API_KEY|PRIVATE_KEY)", re.IGNORECASE)
_TAINT_SINKS = frozenset(
    {"execute", "executemany", "render_template_string", "Template", "run", "Popen", "call", "get", "post"}
)


def _check_environ_and_csp_assign(
    tgt: ast.expr,
    node: ast.Assign,
    rel: str,
    excerpt: str,
    findings: list[dict[str, Any]],
) -> None:
    if isinstance(tgt, ast.Subscript) and ast_dotted_name(tgt.value) == "os.environ":
        if isinstance(tgt.slice, ast.Constant) and isinstance(tgt.slice.value, str):
            env_name = tgt.slice.value
            if _SECRET_ENV_KEY_RE.search(env_name) and isinstance(node.value, ast.Constant):
                if isinstance(node.value.value, str) and len(node.value.value) >= 8:
                    findings.append(
                        _make_finding(
                            rel=rel,
                            line=node.lineno,
                            rule_id="SEC_ENVIRON_SECRET_EXPOSURE",
                            severity="high",
                            layer="E4",
                            cwe="CWE-798",
                            message=f"Asignación de secreto literal a os.environ['{env_name}'].",
                            evidence=f"os.environ['{env_name}'] = '[REDACTADO]'",
                            remediation="Inyecta secretos desde el entorno o gestor externo sin fijarlos en código.",
                        )
                    )
    if isinstance(tgt, ast.Name) and "CSP" in tgt.id.upper() and "'unsafe-eval'" in excerpt:
        findings.append(
            _make_finding(
                rel=rel,
                line=node.lineno,
                rule_id="SEC_CSP_UNSAFE_DIRECTIVE",
                severity="high",
                layer="E4",
                cwe="CWE-79",
                message="Política Content-Security-Policy incluye directiva peligrosa 'unsafe-eval'.",
                evidence=excerpt,
                remediation="Elimina 'unsafe-eval' y utiliza nonces criptográficos.",
            )
        )


def _check_flask_global_state(
    tgt_id: str,
    node: ast.Assign,
    tree: ast.Module,
    rel: str,
    excerpt: str,
    findings: list[dict[str, Any]],
) -> None:
    is_mutable = isinstance(node.value, (ast.Dict, ast.List, ast.Set))
    if node in tree.body and is_mutable and re.search(r"session|cache|queue|store|saldo|cart", tgt_id, re.I):
        findings.append(
            _make_finding(
                rel=rel,
                line=node.lineno,
                rule_id="FLASK_GLOBAL_MUTABLE_STATE",
                severity="high",
                layer="E1",
                cwe="CWE-362",
                message=f"Estado mutable global '{tgt_id}' incompatible con Gunicorn multi-worker.",
                evidence=excerpt,
                remediation="Persiste estado compartido en Redis o base de datos transaccional.",
            )
        )


def _check_single_assign_target(
    tgt_id: str,
    node: ast.Assign,
    tree: ast.Module,
    rel: str,
    lines: list[str],
    has_flask: bool,
    findings: list[dict[str, Any]],
) -> None:
    excerpt = lines[node.lineno - 1] if 1 <= node.lineno <= len(lines) else ""
    if tgt_id == "DEBUG" and isinstance(node.value, ast.Constant) and node.value.value is True:
        findings.append(
            _make_finding(
                rel=rel,
                line=node.lineno,
                rule_id="SEC_FAILOPEN_DEBUG_TRUE",
                severity="high",
                layer="E4",
                cwe="CWE-489",
                message="DEBUG = True fijo en configuración; riesgo de fuga en producción.",
                evidence=excerpt,
                remediation="Carga DEBUG desde entorno con valor por defecto False.",
            )
        )
    elif tgt_id in _DJANGO_SECURE_COOKIE_FLAGS and isinstance(node.value, ast.Constant) and node.value.value is False:
        findings.append(
            _make_finding(
                rel=rel,
                line=node.lineno,
                rule_id="DJANGO_INSECURE_COOKIE_SETTING",
                severity="high",
                layer="E4",
                cwe="CWE-614",
                message=f"{tgt_id} = False debilita la protección de cookies en Django.",
                evidence=excerpt,
                remediation=f"Configura {tgt_id} = True en producción.",
            )
        )
    elif tgt_id == "SECRET_KEY":
        _check_secret_key_assign(node, rel, findings)
    elif tgt_id == "CSRF_TRUSTED_ORIGINS" and isinstance(node.value, (ast.List, ast.Tuple, ast.Set)):
        _check_csrf_origins(node.value.elts, rel, lines, findings)
    elif tgt_id == "fields" and isinstance(node.value, ast.Constant) and node.value.value == "__all__":
        findings.append(
            _make_finding(
                rel=rel,
                line=node.lineno,
                rule_id="SEC_SERIALIZER_FIELDS_ALL",
                severity="high",
                layer="E2",
                cwe="CWE-200",
                message="Serializer con fields = '__all__' puede exponer campos sensibles.",
                evidence=excerpt,
                remediation="Declara explícitamente la tupla o lista de campos permitidos.",
            )
        )
    elif has_flask:
        _check_flask_global_state(tgt_id, node, tree, rel, excerpt, findings)


def _check_csrf_origins(elts: list[ast.expr], rel: str, lines: list[str], findings: list[dict[str, Any]]) -> None:
    for elt in elts:
        if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
            if not elt.value.startswith(("https://", "http://")):
                findings.append(
                    _make_finding(
                        rel=rel,
                        line=elt.lineno,
                        rule_id="DJANGO_CSRF_ORIGIN_SCHEME",
                        severity="high",
                        layer="E4",
                        cwe="CWE-352",
                        message=f"CSRF_TRUSTED_ORIGINS incluye origen sin esquema explícito: {elt.value}.",
                        evidence=lines[elt.lineno - 1] if 1 <= elt.lineno <= len(lines) else "",
                        remediation="Incluye esquema explícito https:// en cada entrada de CSRF_TRUSTED_ORIGINS.",
                        doc_ref="https://docs.djangoproject.com/en/6.1/ref/settings/#csrf-trusted-origins",
                    )
                )


def _extract_route_meta(dec: ast.expr, has_fastapi: bool) -> dict[str, Any] | None:
    if not (isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute)):
        return None
    attr = dec.func.attr.lower()
    if attr not in _ROUTE_DECORATOR_ATTRS and attr != "websocket":
        return None
    path_arg = (
        str(dec.args[0].value)
        if dec.args and isinstance(dec.args[0], ast.Constant) and isinstance(dec.args[0].value, str)
        else "/"
    )
    return {
        "framework": "fastapi" if has_fastapi and attr != "route" else "web",
        "method": attr.upper(),
        "path": path_arg,
        "is_websocket": attr == "websocket",
        "has_response_model": any(kw.arg == "response_model" for kw in dec.keywords),
    }


def _check_function_security(
    node: ast.FunctionDef | ast.AsyncFunctionDef,
    rel: str,
    lines: list[str],
    flags: dict[str, bool],
    django_views: dict[str, str],
    routes_by_prefix: dict[str, list[dict[str, Any]]],
    findings: list[dict[str, Any]],
) -> None:
    if flags["django"] and isinstance(node, ast.AsyncFunctionDef):
        _check_django_async_orm(node, rel, lines, findings)
    if node.name in django_views:
        meta = {"framework": "django", "method": "HTTP", "path": django_views[node.name], "is_websocket": False}
        _check_route_function(node, rel, lines, meta, is_fastapi=False, findings=findings)
    for dec in node.decorator_list:
        meta = _extract_route_meta(dec, flags["fastapi"])
        if meta is None:
            continue
        _check_route_function(node, rel, lines, meta, flags["fastapi"], findings)
        parts = [seg for seg in str(meta["path"]).split("/") if seg]
        prefix = "/" + "/".join(parts[:1]) if parts else "/"
        routes_by_prefix[prefix].append({**meta, "line": node.lineno})
    _check_function_body_risks(node, rel, lines, flags["flask"], findings)


def _check_function_body_risks(
    node: ast.FunctionDef | ast.AsyncFunctionDef,
    rel: str,
    lines: list[str],
    has_flask: bool,
    findings: list[dict[str, Any]],
) -> None:
    fn_src = "\n".join(lines[max(0, node.lineno - 1) : min(len(lines), node.end_lineno or node.lineno)])
    excerpt = lines[node.lineno - 1] if 1 <= node.lineno <= len(lines) else ""
    if has_flask and "session.commit()" in fn_src and "rollback" not in fn_src:
        findings.append(
            _make_finding(
                rel=rel,
                line=node.lineno,
                rule_id="FLASK_COMMIT_WITHOUT_ROLLBACK",
                severity="high",
                layer="E1",
                cwe="CWE-755",
                message="Mutación SQLAlchemy con session.commit() sin rollback() explícito ante fallo.",
                evidence=excerpt,
                remediation="Envuelve commit() en try/except llamando session.rollback() antes de propagar.",
            )
        )
    if _CONCURRENCY_MUTATION_RE.search(fn_src) and not _TX_LOCK_RE.search(fn_src):
        findings.append(
            _make_finding(
                rel=rel,
                line=node.lineno,
                rule_id="SEC_MISSING_TX_LOCK",
                severity="high",
                layer="E1",
                cwe="CWE-362",
                message="Mutación de saldo/inventario sin transacción ni bloqueo select_for_update/with_for_update.",
                evidence=excerpt,
                remediation=(
                    "Envuelve en transacción atómica y bloquea la fila con "
                    "select_for_update()/with_for_update()."
                ),
            )
        )
    if "InvalidTag" in fn_src and re.search(r"except\s+InvalidTag[^\n]*:\s*\n\s*return\s+", fn_src):
        findings.append(
            _make_finding(
                rel=rel,
                line=node.lineno,
                rule_id="SEC_AEAD_FAILOPEN_FALLBACK",
                severity="critical",
                layer="E1",
                cwe="CWE-327",
                message="El bloque except InvalidTag devuelve un respaldo en vez de fallar cerrado.",
                evidence=excerpt,
                remediation="Propaga una excepción controlada; prohibido devolver el texto cifrado o crudo.",
            )
        )


def _check_text_lines_security(rel: str, text: str, lines: list[str], findings: list[dict[str, Any]]) -> None:
    code_lines = _strip_py_strings_and_comments(text)
    for idx, line in enumerate(lines, 1):
        code_only = code_lines.get(idx, "")
        if re.search(r"introspection\s*[:=]\s*True", code_only):
            findings.append(
                _make_finding(
                    rel=rel,
                    line=idx,
                    rule_id="SEC_GRAPHQL_INTROSPECTION_ENABLED",
                    severity="medium",
                    layer="E4",
                    cwe="CWE-200",
                    message="Introspección GraphQL habilitada explícitamente.",
                    evidence=line,
                    remediation="Desactiva la introspección pública en producción e impón límite de profundidad.",
                )
            )
        _check_secret_patterns(rel, idx, line, findings)


def _check_secret_patterns(rel: str, idx: int, line: str, findings: list[dict[str, Any]]) -> None:
    for kind, pattern in _SECRET_PATTERNS:
        match = pattern.search(line)
        if not match:
            continue
        secret_val = match.group(1) if match.lastindex else match.group(0)
        if any(marker in secret_val.lower() for marker in _PLACEHOLDER_MARKERS):
            continue
        if kind == "generic_secret" and _shannon_entropy(secret_val) < 3.2:
            continue
        findings.append(
            _make_finding(
                rel=rel,
                line=idx,
                rule_id="SEC_HARDCODED_SECRET",
                severity="critical",
                layer="E4",
                cwe="CWE-798",
                message=f"Posible credencial hardcodeada ({kind}) detectada en código fuente.",
                evidence=line,
                remediation="Mueve la credencial a variables de entorno o almacén cifrado y rota la clave.",
            )
        )


def _check_bfla_outliers(
    rel: str,
    lines: list[str],
    routes_by_prefix: dict[str, list[dict[str, Any]]],
    findings: list[dict[str, Any]],
) -> None:
    for prefix, entries in routes_by_prefix.items():
        if len(entries) < 2:
            continue
        authed = [item for item in entries if item.get("has_auth")]
        unauthed = [item for item in entries if not item.get("has_auth")]
        if not (authed and unauthed and len(authed) >= len(entries) / 2):
            continue
        for outlier in unauthed:
            ln = int(outlier["line"])
            findings.append(
                _make_finding(
                    rel=rel,
                    line=ln,
                    rule_id="SEC_BFLA_AUTH_OUTLIER",
                    severity="high",
                    layer="E4",
                    cwe="CWE-862",
                    message=(
                        f"La ruta '{outlier['method']} {outlier['path']}' carece de autenticación "
                        f"mientras sus rutas hermanas bajo '{prefix}' sí la exigen."
                    ),
                    evidence=lines[ln - 1] if 1 <= ln <= len(lines) else "",
                    remediation="Aplica política explícita de autenticación y autorización (deny by default).",
                )
            )


def _check_sql_fstring(node: ast.JoinedStr, rel: str, lines: list[str], findings: list[dict[str, Any]]) -> None:
    if not any(isinstance(part, ast.FormattedValue) for part in node.values):
        return
    const_text = " ".join(
        str(part.value) for part in node.values if isinstance(part, ast.Constant) and isinstance(part.value, str)
    )
    if _SQL_KW_RE.search(const_text) and _SQL_CLAUSE_RE.search(const_text):
        findings.append(
            _make_finding(
                rel=rel,
                line=node.lineno,
                rule_id="SEC_SQL_FSTRING_INJECTION",
                severity="critical",
                layer="E1",
                cwe="CWE-89",
                wstg="WSTG-INPV-05",
                message="Consulta SQL construida con f-string interpolada (riesgo de inyección SQL).",
                evidence=lines[node.lineno - 1] if 1 <= node.lineno <= len(lines) else "",
                remediation="Usa consultas parametrizadas con placeholders (?, %s o :param).",
            )
        )


def _fn_uses_param_in_sink(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> dict[int, tuple[int, str]]:
    """Detecta parámetros de una función auxiliar que alcanzan un sumidero peligroso."""
    params = {arg.arg: idx for idx, arg in enumerate(fn.args.args)}
    tainted_params: dict[int, tuple[int, str]] = {}
    for node in iter_ast_function_scope(fn):
        if not isinstance(node, ast.Call):
            continue
        sink_name = ast_dotted_name(node.func).split(".")[-1]
        if sink_name not in _TAINT_SINKS or not node.args:
            continue
        first_arg = node.args[0]
        names_in_arg = {n.id for n in ast.walk(first_arg) if isinstance(n, ast.Name)}
        is_dynamic = isinstance(first_arg, (ast.JoinedStr, ast.BinOp, ast.Name))
        if not is_dynamic:
            continue
        for param_name, idx in params.items():
            if param_name in names_in_arg:
                tainted_params[idx] = (node.lineno, sink_name)
    return tainted_params


def _trace_route_calls_to_sinks(
    name: str,
    fn: ast.FunctionDef | ast.AsyncFunctionDef,
    helper_sinks: dict[str, dict[int, tuple[int, str]]],
    rel: str,
    lines: list[str],
    findings: list[dict[str, Any]],
) -> None:
    route_params = {arg.arg for arg in fn.args.args}
    for node in iter_ast_function_scope(fn):
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)):
            continue
        callee = node.func.id
        if callee not in helper_sinks or callee == name:
            continue
        for idx, (sink_line, sink_name) in helper_sinks[callee].items():
            if idx >= len(node.args):
                continue
            passed_names = {n.id for n in ast.walk(node.args[idx]) if isinstance(n, ast.Name)}
            if passed_names & route_params:
                findings.append(
                    _make_finding(
                        rel=rel,
                        line=node.lineno,
                        rule_id="SEC_INTERPROCEDURAL_TAINT_SINK",
                        severity="high",
                        layer="E3",
                        cwe="CWE-20",
                        message=(
                            f"Flujo interprocedural desde la ruta '{name}' hacia el sumidero "
                            f"'{sink_name}' en '{callee}' (línea {sink_line})."
                        ),
                        evidence=lines[node.lineno - 1] if 1 <= node.lineno <= len(lines) else callee,
                        remediation="Valida y parametriza la entrada antes de pasarla a funciones auxiliares.",
                    )
                )


def _check_interprocedural_taint(
    tree: ast.Module,
    rel: str,
    lines: list[str],
    findings: list[dict[str, Any]],
) -> None:
    """Traza parámetros de rutas hacia sumideros en funciones auxiliares del mismo módulo."""
    funcs = {
        node.name: node
        for node in tree.body
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    }
    helper_sinks = {
        name: sinks
        for name, fn in funcs.items()
        if (sinks := _fn_uses_param_in_sink(fn))
    }
    if not helper_sinks:
        return
    for name, fn in funcs.items():
        if fn.decorator_list:
            _trace_route_calls_to_sinks(name, fn, helper_sinks, rel, lines, findings)


def _check_python_assign_node(
    node: ast.Assign,
    tree: ast.Module,
    rel: str,
    lines: list[str],
    has_flask: bool,
    findings: list[dict[str, Any]],
) -> None:
    excerpt = lines[node.lineno - 1] if 1 <= node.lineno <= len(lines) else ""
    for tgt in node.targets:
        _check_environ_and_csp_assign(tgt, node, rel, excerpt, findings)
        if isinstance(tgt, ast.Name):
            _check_single_assign_target(tgt.id, node, tree, rel, lines, has_flask, findings)


def _build_file_flags(tree: ast.Module, frameworks: set[str]) -> tuple[dict[str, tuple[str, str]], dict[str, bool]]:
    imported_from, imported_modules = _collect_import_aliases(tree)
    flags = {
        "mcp": "mcp" in frameworks or "mcp" in imported_modules or "fastmcp" in imported_modules,
        "django": "django" in frameworks or "django" in imported_modules,
        "fastapi": "fastapi" in frameworks or "fastapi" in imported_modules,
        "flask": "flask" in frameworks or "flask" in imported_modules,
        "fasthtml": "fasthtml" in frameworks or "fasthtml" in imported_modules,
    }
    return imported_from, flags


def _check_python_file(
    rel: str,
    text: str,
    tree: ast.Module,
    frameworks: set[str],
    findings: list[dict[str, Any]],
) -> None:
    lines = text.splitlines()
    imported_from, flags = _build_file_flags(tree, frameworks)
    django_views = _extract_django_url_views(tree) if flags["django"] else {}
    routes_by_prefix: dict[str, list[dict[str, Any]]] = defaultdict(list)

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            _check_call_node(node, rel, lines, imported_from, flags, findings)
        elif isinstance(node, ast.JoinedStr):
            _check_sql_fstring(node, rel, lines, findings)
        elif isinstance(node, ast.Assign):
            _check_python_assign_node(node, tree, rel, lines, flags["flask"], findings)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            _check_function_security(node, rel, lines, flags, django_views, routes_by_prefix, findings)

    _check_interprocedural_taint(tree, rel, lines, findings)
    _check_bfla_outliers(rel, lines, routes_by_prefix, findings)
    _check_text_lines_security(rel, text, lines, findings)


def _check_template_file(rel: str, text: str, findings: list[dict[str, Any]]) -> None:
    for match in _EXTERNAL_FORM_RE.finditer(text):
        if _DJANGO_CSRF_TAG_RE.search(match.group(1)):
            lineno = text[: match.start()].count("\n") + 1
            findings.append(
                _make_finding(
                    rel=rel,
                    line=lineno,
                    rule_id="DJANGO_CSRF_TOKEN_EXTERNAL_FORM",
                    severity="high",
                    layer="E4",
                    cwe="CWE-352",
                    message="Formulario HTML hacia URL externa incluye {% csrf_token %} o {{ csrf_input }}.",
                    evidence=match.group(0).splitlines()[0],
                    remediation="Elimina el token CSRF en formularios que envíen datos a orígenes externos.",
                    doc_ref="https://docs.djangoproject.com/en/6.1/ref/csrf/",
                )
            )


def _check_key_file_permissions(root: Path, findings: list[dict[str, Any]]) -> None:
    for candidate in root.rglob("*.key"):
        if not is_confined_regular_file(root, candidate):
            continue
        try:
            mode = candidate.stat().st_mode & 0o777
        except OSError:
            continue
        if mode & 0o077:
            findings.append(
                _make_finding(
                    rel=candidate.relative_to(root).as_posix(),
                    line=1,
                    rule_id="SEC_KEY_FILE_OPEN_PERMS",
                    severity="high",
                    layer="E4",
                    cwe="CWE-732",
                    message=f"Archivo de llave con permisos demasiado abiertos (0o{mode:o}).",
                    evidence=f"permisos=0o{mode:o}",
                    remediation="Restringe permisos a 0o600 para impedir lectura por otros usuarios.",
                )
            )


def analyze_security_rules(
    repo_root: Path,
    *,
    frameworks: set[str] | None = None,
    scope: tuple[str, ...] = (),
) -> dict[str, Any]:
    """Ejecuta las reglas *Secure by Design* (Bloques 1 y 2) sobre el proyecto confinado."""
    root = repo_root.resolve()
    fw_set = set(frameworks or ())
    files, symlinks = iter_repo_files(root, scope=scope, include_tests=False)
    findings: list[dict[str, Any]] = []

    for fpath in files:
        rel = fpath.relative_to(root).as_posix()
        ext = fpath.suffix.lower()
        if ext not in {".py", ".html", ".htm", ".jinja", ".jinja2"}:
            continue
        text, _enc = read_text_safe(fpath)
        if text is None:
            continue
        if ext == ".py":
            try:
                tree = ast.parse(text, filename=rel)
            except SyntaxError:
                continue
            _check_python_file(rel, text, tree, fw_set, findings)
        else:
            _check_template_file(rel, text, findings)

    _check_key_file_permissions(root, findings)
    severity_counts: dict[str, int] = defaultdict(int)
    for item in findings:
        severity_counts[item["severity"]] += 1

    return {
        "files_scanned": len(files),
        "symlinks_skipped": len(symlinks),
        "severity_counts": dict(severity_counts),
        "findings": findings,
    }
