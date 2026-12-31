"""Núcleo forense anti-alucinación: verificación en disco, refutación adversarial y HMAC-SHA256."""

from __future__ import annotations

import ast
import hashlib
import hmac
import json
import re
import secrets
import tomllib
from pathlib import Path
from typing import Any

from .models import redact_secrets_in_text
from .safe_exec import (
    clean_rel_posix,
    is_confined_regular_file,
    iter_repo_files,
    read_text_safe,
    resolve_confined_path,
    sha256_file,
    strip_ansi_and_truncate,
)

# Secreto efímero de sesión de 256 bits para sellar tokens HMAC en memoria.
_SESSION_HMAC_SECRET: bytes = secrets.token_bytes(32)

_CODE_EXTS = frozenset({".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".dart", ".html", ".htm"})

_DEFENSE_PATTERNS: tuple[tuple[str, re.Pattern[str], tuple[str, ...]], ...] = (
    (
        "global_middleware",
        re.compile(r"\b(?:add_middleware|before_request|MIDDLEWARE\s*=|Depends\()"),
        ("auth", "idor", "bola", "csrf", "cors", "rate", "xss", "sqli", "injection", "access", "security"),
    ),
    (
        "auth_guard",
        re.compile(
            r"\b(?:require_admin|require_auth|login_required|get_current_user|verify_jwt|permission_required|authorize|isAuthenticated)\b",
            re.IGNORECASE,
        ),
        ("auth", "idor", "bola", "bfla", "priv", "access", "jwt", "oauth", "session", "scope"),
    ),
    (
        "schema_validator",
        re.compile(r"\b(?:BaseModel|StrictModel|Field\(|TypeAdapter|Serializer|marshmallow)\b"),
        ("validation", "schema", "injection", "sqli", "xss", "input", "payload", "dto", "orm"),
    ),
    (
        "csrf_or_cors",
        re.compile(
            r"\b(?:CORSMiddleware|CSRFProtect|CsrfViewMiddleware|csrf_token|SameSite|HttpOnly)\b",
            re.IGNORECASE,
        ),
        ("csrf", "cors", "cookie", "session", "auth", "xss"),
    ),
    (
        "sql_parameterized",
        re.compile(r"\b(?:execute|executemany|query)\s*\([^)]*(?:\?|%s|:\w+|\$\d+)[^)]*,\s*[\(\[\{]"),
        ("sql", "sqli", "injection", "db", "query"),
    ),
    (
        "network_guard",
        re.compile(r"\b(?:trust_env\s*=\s*False|NEVER_CIDRS|sni_hostname|validate_public_ip|ip_address)\b"),
        ("ssrf", "http", "tls", "network", "url", "redirect"),
    ),
    (
        "crypto_aead",
        re.compile(r"\b(?:AESGCM|aad\s*=|InvalidTag)\b"),
        ("crypto", "aead", "aes", "secret", "encryption"),
    ),
)


def _normalize_ws(text: str) -> str:
    return "\n".join(line.strip() for line in text.strip().splitlines() if line.strip())


def compute_verification_token(
    root_str: str,
    norm_rel: str,
    start_line: int,
    end_line: int,
    file_sha256: str,
) -> str:
    """Emite un token HMAC-SHA256 en memoria ligado al archivo, rango y huella SHA-256."""
    payload = f"{root_str}|{norm_rel}|{start_line}|{end_line}|{file_sha256}"
    digest = hmac.new(_SESSION_HMAC_SECRET, payload.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"vtok1.{digest}"


def verify_hmac_token(
    token: str,
    root_str: str,
    norm_rel: str,
    start_line: int,
    end_line: int,
    file_sha256: str,
) -> bool:
    """Comprueba en tiempo constante un token HMAC-SHA256 emitido durante esta sesión."""
    if not token or not token.startswith("vtok1."):
        return False
    expected = compute_verification_token(root_str, norm_rel, start_line, end_line, file_sha256)
    return hmac.compare_digest(token, expected)


def _check_file_syntax(path: Path, content: str) -> dict[str, Any]:
    ext = path.suffix.lower()
    if ext == ".py":
        try:
            ast.parse(content, filename=str(path))
            return {"ok": True, "checker": "python_ast"}
        except SyntaxError as exc:
            return {"ok": False, "checker": "python_ast", "error": f"Línea {exc.lineno}: {exc.msg}"}
    if ext == ".json":
        try:
            json.loads(content)
            return {"ok": True, "checker": "json"}
        except json.JSONDecodeError as exc:
            return {"ok": False, "checker": "json", "error": str(exc)}
    if ext == ".toml":
        try:
            tomllib.loads(content)
            return {"ok": True, "checker": "tomllib"}
        except tomllib.TOMLDecodeError as exc:
            return {"ok": False, "checker": "tomllib", "error": str(exc)}
    return {"ok": True, "checker": "no_aplica"}


def _slice_has_executable_code(path: Path, slice_text: str) -> bool:
    """Detecta si un fragmento Python citado contiene al menos una línea ejecutable."""
    if path.suffix.lower() != ".py":
        return True
    for raw_line in slice_text.splitlines():
        stripped = raw_line.strip()
        if stripped and not stripped.startswith("#"):
            return True
    return False


def verify_evidence_on_disk(
    repo_root: Path,
    file_rel: str,
    start_line: int,
    end_line: int,
    literal_excerpt: str,
) -> dict[str, Any]:
    """Verifica existencia, confinamiento, rango de líneas, fragmento literal, SHA-256 y sintaxis."""
    if start_line < 1 or end_line < start_line:
        return {"verified": False, "status": "invalid", "reason": f"Rango de líneas inválido: {start_line}-{end_line}."}
    if not literal_excerpt.strip():
        return {"verified": False, "status": "invalid", "reason": "El fragmento literal no puede estar vacío."}
    try:
        path = resolve_confined_path(repo_root, file_rel)
    except ValueError as exc:
        return {"verified": False, "status": "blocked", "reason": str(exc)}

    if not is_confined_regular_file(repo_root, path):
        return {
            "verified": False,
            "status": "not_found",
            "reason": f"El archivo no existe o es un enlace simbólico: {file_rel}",
        }

    content, encoding = read_text_safe(path)
    if content is None:
        return {
            "verified": False,
            "status": "invalid",
            "reason": f"No se pudo leer el archivo como texto ({encoding}): {file_rel}",
        }

    lines = content.splitlines()
    if start_line > len(lines):
        return {
            "verified": False,
            "status": "invalid",
            "reason": f"start_line {start_line} supera el total de líneas ({len(lines)}).",
            "total_lines": len(lines),
        }

    clamped_end = min(end_line, len(lines))
    actual_slice = "\n".join(lines[start_line - 1 : clamped_end])
    file_hash = sha256_file(path)
    excerpt_clean = literal_excerpt.strip()
    matched = excerpt_clean in actual_slice or _normalize_ws(excerpt_clean) in _normalize_ws(actual_slice)
    syntax = _check_file_syntax(path, content)
    norm_rel = path.relative_to(repo_root.resolve()).as_posix()

    if not matched:
        return {
            "verified": False,
            "status": "not_found",
            "reason": "ALUCINACION_RECHAZADA: el fragmento literal no coincide con las líneas en disco.",
            "file": clean_rel_posix(norm_rel),
            "start_line": start_line,
            "end_line": clamped_end,
            "file_sha256": file_hash,
            "encoding": encoding,
            "actual_lines_preview": redact_secrets_in_text(strip_ansi_and_truncate(actual_slice, max_chars=600)),
            "syntax": syntax,
        }

    executable = _slice_has_executable_code(path, actual_slice)
    return {
        "verified": True,
        "status": "ok",
        "file": norm_rel,
        "start_line": start_line,
        "end_line": clamped_end,
        "file_sha256": file_hash,
        "encoding": encoding,
        "total_lines": len(lines),
        "executable_lines_present": executable,
        "actual_excerpt": redact_secrets_in_text(strip_ansi_and_truncate(actual_slice, max_chars=2000)),
        "syntax": syntax,
    }


def _collect_defenses_in_file(
    rel: str,
    norm_rel: str,
    text: str,
    cat_low: str,
    defenses: list[dict[str, Any]],
    limit: int = 60,
) -> None:
    for idx, line in enumerate(text.splitlines(), 1):
        for kind, pattern, keywords in _DEFENSE_PATTERNS:
            is_global = kind in {"global_middleware", "auth_guard"}
            cat_match = not cat_low or any(kw in cat_low for kw in keywords)
            if not (is_global or cat_match) or not pattern.search(line):
                continue
            defenses.append(
                {
                    "defense_type": kind,
                    "location": f"{rel}:{idx}",
                    "excerpt": redact_secrets_in_text(strip_ansi_and_truncate(line.strip(), max_chars=160)),
                    "same_file": rel == norm_rel,
                    "category_match": cat_match,
                }
            )
            if len(defenses) >= limit:
                return


def run_disprove_pass(
    repo_root: Path,
    file_rel: str,
    start_line: int,
    end_line: int,
    category: str,
    claim_summary: str,
    literal_excerpt: str,
) -> dict[str, Any]:
    """Ejecuta verificación en disco, búsqueda adversarial de defensas y emisión de token HMAC."""
    root = repo_root.resolve()
    evidence = verify_evidence_on_disk(root, file_rel, start_line, end_line, literal_excerpt)
    if not evidence.get("verified"):
        return {
            **evidence,
            "disprove_completed": False,
            "candidate_neutralizing_defenses": [],
            "total_defenses_found": 0,
            "verification_token": "",
        }

    norm_rel = str(evidence["file"])
    actual_end = int(evidence["end_line"])
    file_sha = str(evidence["file_sha256"])
    cat_low = (category or "").lower()
    target_parent = Path(norm_rel).parent.as_posix()

    files, _ = iter_repo_files(root, include_tests=False)
    files.sort(
        key=lambda path: (
            0
            if path.relative_to(root).as_posix() == norm_rel
            else (1 if path.relative_to(root).parent.as_posix() == target_parent else 2),
            path.relative_to(root).as_posix(),
        )
    )

    defenses: list[dict[str, Any]] = []
    for fpath in files:
        if len(defenses) >= 60:
            break
        if fpath.suffix.lower() not in _CODE_EXTS:
            continue
        text, _enc = read_text_safe(fpath, max_bytes=512_000)
        if text is None:
            continue
        _collect_defenses_in_file(fpath.relative_to(root).as_posix(), norm_rel, text, cat_low, defenses)

    defenses.sort(
        key=lambda item: (
            0 if item["same_file"] else 1,
            0 if item["category_match"] else 1,
            item["defense_type"],
            item["location"],
        )
    )

    token = compute_verification_token(str(root), norm_rel, start_line, actual_end, file_sha)
    return {
        **evidence,
        "target": f"{norm_rel}:{start_line}-{actual_end}",
        "category": category,
        "claim_under_scrutiny": claim_summary,
        "disprove_completed": True,
        "candidate_neutralizing_defenses": defenses[:30],
        "total_defenses_found": len(defenses),
        "verification_token": token,
    }
