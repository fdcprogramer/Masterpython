"""Modelos estrictos Pydantic V2, taxonomías offline y acotamiento de respuestas JSON-RPC."""

from __future__ import annotations

import json
import logging
import math
import re
import sys
from datetime import UTC, datetime
from functools import lru_cache
from importlib.resources import files
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from . import __schema_version__

# Registro exclusivo hacia stderr para mantener stdout reservado a tramas JSON-RPC.
logger = logging.getLogger("fdc_pydev_mcp")
if not logger.handlers:
    _handler = logging.StreamHandler(sys.stderr)
    _handler.setFormatter(logging.Formatter("[Masterpython] %(levelname)s %(message)s"))
    logger.addHandler(_handler)
    logger.setLevel(logging.INFO)
    logger.propagate = False

StatusLiteral = Literal["ok", "not_found", "invalid", "blocked", "error"]
SeverityLiteral = Literal["critical", "high", "medium", "low", "info"]
LayerLiteral = Literal["E1", "E2", "E3", "E4", "E5", "cross"]

SEVERITY_ORDER: dict[str, int] = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "info": 4,
}

# Tope estructural por respuesta JSON para que la trama stdio (que duplica
# structuredContent y content[0].text) permanezca holgadamente bajo 10 MiB.
MAX_RESPONSE_JSON_BYTES = 4 * 1024 * 1024

_SECRET_REDACT_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b"),
    re.compile(r"\bsk-(?:live|test|proj|ant)?[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    re.compile(
        r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----"
        r"(?:[\s\S]*?-----END [^\r\n-]+-----|(?:[\r\n]+[ \t]*[A-Za-z0-9+/=:,.-]+)+)?"
    ),
    re.compile(r"((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^:\s/@]+:)([^@\s/]+)(@)"),
    re.compile(
        r"(?i)(\b(?:api_key|secret_key|password|passwd|jwt_secret|auth_token)\s*[:=]\s*[\"'])"
        r"([A-Za-z0-9_\-+/=]{16,})([\"'])"
    ),
)


class StrictModel(BaseModel):
    """Modelo base estricto que rechaza claves extras y valores numéricos no finitos."""

    model_config = ConfigDict(
        extra="forbid",
        str_strip_whitespace=True,
        allow_inf_nan=False,
    )


class Finding(StrictModel):
    """Hallazgo verificable respaldado por evidencia en disco o regla oficial."""

    id: str = Field(description="Identificador único del hallazgo dentro de la respuesta.")
    severity: SeverityLiteral = Field(description="Nivel de severidad del hallazgo.")
    layer: LayerLiteral = Field(description="Capa arquitectónica afectada (E1..E5 o cross).")
    rule_id: str = Field(description="Código determinista de la regla infringida.")
    cwe: str = Field(default="", description="Identificador CWE relacionado si aplica.")
    file: str = Field(default="", description="Ruta relativa POSIX al proyecto.")
    line: int = Field(default=0, ge=0, description="Número de línea 1-indexado (0 si es global).")
    message: str = Field(description="Descripción técnica concisa del hallazgo.")
    evidence: str = Field(default="", description="Fragmento literal verificado con secretos redactados.")
    remediation: str = Field(default="", description="Corrección concreta compatible con la versión del proyecto.")
    doc_ref: str = Field(default="", description="Referencia documental local o URL canónica oficial.")


class ToolResponse(StrictModel):
    """Contrato común de salida estructurada para las 12 herramientas MCP."""

    schema_version: str = Field(default=__schema_version__, description="Versión del contrato de salida.")
    tool: str = Field(description="Nombre exacto de la herramienta MCP.")
    status: StatusLiteral = Field(description="Estado de negocio del resultado.")
    project_root: str = Field(description="Ruta absoluta confinada del proyecto.")
    target_python: str = Field(description="Versión objetivo de CPython (por ejemplo 3.12).")
    summary: str = Field(description="Resumen técnico conciso y verificable.")
    findings: list[Finding] = Field(default_factory=list, description="Lista de hallazgos detectados.")
    metrics: dict[str, Any] = Field(default_factory=dict, description="Métricas cuantitativas de la ejecución.")
    data: dict[str, Any] = Field(default_factory=dict, description="Carga estructurada adicional de la herramienta.")
    next_actions: list[str] = Field(default_factory=list, description="Acciones recomendadas concretas.")


def utc_now_iso() -> str:
    """Devuelve la marca temporal actual en formato ISO-8601 UTC."""
    return datetime.now(UTC).isoformat()


def redact_secrets_in_text(text: str) -> str:
    """Enmascara credenciales y llaves para impedir fugas en respuestas y evidencias."""
    if not text:
        return ""
    output = text
    for pattern in _SECRET_REDACT_PATTERNS:
        if pattern.groups == 3:
            output = pattern.sub(r"\1[REDACTADO]\3", output)
        else:
            output = pattern.sub(lambda match: f"{match.group(0)[:4]}...[REDACTADO]", output)
    return output


def _sanitize_value(value: Any) -> Any:
    """Normaliza recursivamente valores para garantizar JSON válido y secretos redactados."""
    if isinstance(value, str):
        return redact_secrets_in_text(value)
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, dict):
        return {str(key): _sanitize_value(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_sanitize_value(item) for item in value]
    if isinstance(value, tuple):
        return [_sanitize_value(item) for item in value]
    if isinstance(value, (str, int, bool)) or value is None:
        return value
    return redact_secrets_in_text(str(value))


def _serialized_size_bytes(payload: dict[str, Any]) -> int:
    return len(json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))


def _truncate_findings_payload(
    findings: list[dict[str, Any]],
    max_bytes: int,
    base_payload: dict[str, Any],
) -> tuple[list[dict[str, Any]], int]:
    """Recorta hallazgos conservando primero mayor severidad hasta entrar en el presupuesto."""
    ordered = sorted(
        findings,
        key=lambda item: (
            SEVERITY_ORDER.get(str(item.get("severity", "info")), 9),
            str(item.get("file", "")),
            int(item.get("line", 0)),
        ),
    )
    compact = [
        {
            **item,
            "evidence": str(item.get("evidence", ""))[:240],
            "message": str(item.get("message", ""))[:320],
            "remediation": str(item.get("remediation", ""))[:240],
        }
        for item in ordered
    ]
    lo = 0
    hi = len(compact)
    best = 0
    while lo <= hi:
        mid = (lo + hi) // 2
        candidate = {**base_payload, "findings": compact[:mid]}
        if _serialized_size_bytes(candidate) <= max_bytes:
            best = mid
            lo = mid + 1
        else:
            hi = mid - 1
    omitted = max(0, len(compact) - best)
    return compact[:best], omitted


def _truncate_data_dict(data: dict[str, Any], target_item_chars: int = 4000) -> dict[str, Any]:
    """Reduce tamaños de cadenas y listas extensas en el diccionario `data`."""
    shrunk: dict[str, Any] = {}
    for key, val in data.items():
        if isinstance(val, str) and len(val) > target_item_chars:
            shrunk[key] = f"{val[:target_item_chars]}...[truncado]"
        elif isinstance(val, list) and len(val) > 50:
            shrunk[key] = val[:50]
        elif isinstance(val, dict):
            shrunk[key] = _truncate_data_dict(val, target_item_chars=max(200, target_item_chars // 2))
        else:
            shrunk[key] = val
    return shrunk


def finalize_tool_response(
    response: ToolResponse,
    max_json_bytes: int = MAX_RESPONSE_JSON_BYTES,
) -> ToolResponse:
    """Redacta secretos, elimina flotantes no finitos y acota la carga bajo 4 MiB."""
    raw = response.model_dump(mode="python")
    sanitized: dict[str, Any] = _sanitize_value(raw)
    metrics: dict[str, Any] = dict(sanitized.get("metrics") or {})
    metrics.setdefault("truncated", False)
    sanitized["metrics"] = metrics

    if _serialized_size_bytes(sanitized) <= max_json_bytes:
        return ToolResponse.model_validate(sanitized)

    original_bytes = _serialized_size_bytes(sanitized)
    metrics["truncated"] = True
    metrics["original_json_bytes"] = original_bytes
    metrics["max_json_bytes"] = max_json_bytes

    sanitized["data"] = _truncate_data_dict(sanitized.get("data") or {}, target_item_chars=1000)
    if _serialized_size_bytes(sanitized) > max_json_bytes:
        kept_keys = sorted((sanitized.get("data") or {}).keys())
        sanitized["data"] = {"_truncated_keys": kept_keys}

    findings = list(sanitized.get("findings") or [])
    if findings and _serialized_size_bytes(sanitized) > max_json_bytes:
        kept_findings, omitted = _truncate_findings_payload(findings, max_json_bytes, sanitized)
        sanitized["findings"] = kept_findings
        metrics["findings_omitted"] = omitted

    if _serialized_size_bytes(sanitized) > max_json_bytes:
        sanitized["findings"] = []
        sanitized["summary"] = str(sanitized.get("summary", ""))[:500]
        sanitized["next_actions"] = list(sanitized.get("next_actions") or [])[:5]
        metrics["findings_omitted"] = len(findings)

    return ToolResponse.model_validate(sanitized)


@lru_cache(maxsize=4)
def _load_taxonomy(filename: str) -> dict[str, dict[str, Any]]:
    """Carga un catálogo JSON offline mediante `importlib.resources.files`."""
    try:
        resource = files("fdc_pydev_mcp").joinpath("data", filename)
        if not resource.is_file():
            return {}
        raw = json.loads(resource.read_text(encoding="utf-8"))
        entries = raw.get("entries", [])
        return {str(entry.get("id", "")).upper(): entry for entry in entries if entry.get("id")}
    except (OSError, ValueError, TypeError) as exc:
        logger.warning("No se pudo cargar la taxonomía %s: %s", filename, exc)
        return {}


def taxonomy_counts() -> dict[str, int]:
    """Devuelve el conteo de entradas cargadas desde CWE, WSTG y ATT&CK."""
    return {
        "cwe_entries": len(_load_taxonomy("cwe.json")),
        "wstg_entries": len(_load_taxonomy("wstg.json")),
        "attack_entries": len(_load_taxonomy("attack.json")),
    }


def lookup_cwe(cwe_id: str) -> dict[str, Any] | None:
    """Busca una entrada CWE normalizando variantes numéricas o con prefijo."""
    if not cwe_id:
        return None
    normalized = cwe_id.strip().upper()
    if normalized.isdigit():
        normalized = f"CWE-{int(normalized)}"
    elif normalized.startswith("CWE-") and normalized[4:].isdigit():
        normalized = f"CWE-{int(normalized[4:])}"
    return _load_taxonomy("cwe.json").get(normalized)


def lookup_wstg(wstg_id: str) -> dict[str, Any] | None:
    """Busca una entrada OWASP WSTG por identificador exacto."""
    if not wstg_id:
        return None
    return _load_taxonomy("wstg.json").get(wstg_id.strip().upper())


def lookup_attack(attack_id: str) -> dict[str, Any] | None:
    """Busca una técnica MITRE ATT&CK por identificador exacto."""
    if not attack_id:
        return None
    return _load_taxonomy("attack.json").get(attack_id.strip().upper())
