"""Ejecución segura, confinamiento de rutas, lectura tolerante y detección de perfil Python."""

from __future__ import annotations

import ast
import hashlib
import os
import platform
import re
import shutil
import subprocess
import sys
import tomllib
from collections.abc import Iterator, Sequence
from pathlib import Path
from typing import Any

from . import __version__
from .models import taxonomy_counts

ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07]*\x07")

SAFE_GIT_PREFIX: tuple[str, ...] = (
    "git",
    "-c",
    "core.quotepath=false",
    "-c",
    "core.fsmonitor=false",
    "-c",
    "log.showSignature=false",
)

SKIP_DIRS = frozenset(
    {
        ".git",
        "node_modules",
        ".venv",
        "venv",
        "__pycache__",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".next",
        ".nuxt",
        "dist",
        "build",
        "target",
        "vendor",
        "third_party",
        ".fdc-pydev",
        ".fdc-audit",
        ".audit-runs",
        "coverage",
        ".idea",
        ".vscode",
    }
)

BINARY_EXTS = frozenset(
    {
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".webp",
        ".ico",
        ".bmp",
        ".pdf",
        ".zip",
        ".tar",
        ".gz",
        ".xz",
        ".bz2",
        ".7z",
        ".rar",
        ".woff",
        ".woff2",
        ".ttf",
        ".eot",
        ".otf",
        ".mp3",
        ".mp4",
        ".mov",
        ".avi",
        ".wav",
        ".so",
        ".dll",
        ".dylib",
        ".exe",
        ".bin",
        ".o",
        ".a",
        ".pyc",
        ".class",
        ".jar",
        ".wasm",
        ".sqlite",
        ".sqlite3",
        ".db",
    }
)

CODE_AND_CONFIG_EXTS = frozenset(
    {
        ".py",
        ".pyi",
        ".js",
        ".jsx",
        ".ts",
        ".tsx",
        ".mjs",
        ".cjs",
        ".dart",
        ".sql",
        ".html",
        ".htm",
        ".jinja",
        ".jinja2",
        ".css",
        ".json",
        ".yaml",
        ".yml",
        ".toml",
        ".ini",
        ".cfg",
        ".conf",
        ".env",
        ".md",
        ".graphql",
        ".gql",
        ".c",
        ".h",
        ".rs",
        ".sh",
    }
)

SPECIAL_FILENAMES = frozenset(
    {
        "Dockerfile",
        "Makefile",
        "CONSTRAINTS.md",
        "requirements.txt",
        "pyproject.toml",
        "package.json",
        "pubspec.yaml",
        ".env.example",
        ".env.sample",
    }
)

_SENSITIVE_ENV_RE = re.compile(
    r"(?:SECRET|TOKEN|PASSWORD|PASSWD|API_KEY|PRIVATE_KEY|AWS_SECRET|DATABASE_URL|DSN)",
    re.IGNORECASE,
)

_SPANISH_DOMAIN_WORDS = frozenset(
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
        "sesion",
        "clave",
        "permiso",
        "permisos",
        "orden",
        "ordenes",
        "registro",
        "reporte",
        "archivo",
        "configuracion",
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
    }
)

_ENGLISH_DOMAIN_WORDS = frozenset(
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
        "session",
        "password",
        "permission",
        "permissions",
        "record",
        "report",
        "settings",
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
    }
)

_TEST_DIR_MARKERS = ("/tests/", "/test/", "/pruebas/", "/__tests__/", "/spec/")
_TEST_FILE_SUFFIXES = (
    "_test.py",
    "_prueba.py",
    ".test.js",
    ".test.ts",
    ".spec.js",
    ".spec.ts",
    "_test.dart",
)

_HTMX_V4_ATTR_RE = re.compile(
    r"\bhx-(?:headers:inherited|action|method|config|ignore|status:\d{3})\b|htmx:config:request|htmx:response:error"
)
_HTMX_V2_SCRIPT_RE = re.compile(r"htmx(?:\.min)?\.js[^\s\"'>]*[@/-]2\.|htmx\.org@2\.", re.IGNORECASE)
_HTMX_V4_SCRIPT_RE = re.compile(r"htmx(?:\.min)?\.js[^\s\"'>]*[@/-]4\.|htmx\.org@4\.", re.IGNORECASE)
_HTMX_V2_ONLY_RE = re.compile(r"\bhx-(?:inherit|disabled-elt|ext|history-elt)\b|htmx:configRequest\b")


def strip_ansi_and_truncate(text: str, max_chars: int = 4000) -> str:
    """Elimina secuencias ANSI y recorta la salida para proteger la ventana de contexto."""
    cleaned = ANSI_ESCAPE_RE.sub("", text or "")
    if max_chars > 0 and len(cleaned) > max_chars:
        omitted = len(cleaned) - max_chars
        return f"{cleaned[:max_chars]}\n...[truncados {omitted} caracteres]"
    return cleaned


def clean_rel_posix(rel_path: str) -> str:
    """Normaliza una ruta relativa a separadores POSIX conservando nombres ocultos."""
    normalized = rel_path.replace("\\", "/").strip()
    while normalized.startswith("./"):
        normalized = normalized[2:]
    return normalized.lstrip("/")


def require_project_root(project_root: str) -> Path:
    """Valida que `project_root` exista, sea un directorio y no contenga bytes nulos."""
    raw = (project_root or "").strip()
    if not raw:
        raise ValueError("project_root no puede estar vacío.")
    if "\x00" in raw:
        raise ValueError("project_root contiene un byte nulo no permitido.")
    root = Path(raw).resolve()
    if not root.is_dir():
        raise ValueError(f"project_root no existe o no es un directorio: {project_root}")
    return root


def resolve_confined_path(repo_root: Path, rel_path: str) -> Path:
    """Resuelve una ruta estrictamente dentro de `repo_root` bloqueando traversal y symlinks."""
    if "\x00" in rel_path:
        raise ValueError("La ruta contiene un byte nulo no permitido.")
    root = repo_root.resolve()
    normalized = rel_path.replace("\\", "/").strip()
    if not normalized:
        return root
    # Rechazamos symlinks en cada segmento relativo para impedir escapes por enlaces intermedios.
    rel_obj = Path(normalized)
    if rel_obj.is_absolute():
        candidate = rel_obj.resolve()
    else:
        cursor = root
        for part in rel_obj.parts:
            if part in ("", "."):
                continue
            cursor = cursor / part
            if cursor.is_symlink():
                raise ValueError(f"La ruta atraviesa un enlace simbólico no permitido: {rel_path}")
        candidate = (root / normalized).resolve()
    if candidate != root and root not in candidate.parents:
        raise ValueError(f"La ruta escapa del directorio raíz del proyecto: {rel_path}")
    return candidate


def resolve_confined_state_dir(repo_root: Path, state_dir: str = ".fdc-pydev") -> Path:
    """Resuelve el directorio de estado `.fdc-pydev` confinado y sin enlaces simbólicos."""
    raw = (state_dir or ".fdc-pydev").strip() or ".fdc-pydev"
    if "\x00" in raw:
        raise ValueError("state_dir contiene un byte nulo no permitido.")
    target = Path(raw)
    if target.is_absolute():
        raise ValueError("state_dir debe ser una ruta relativa confinada dentro de project_root.")
    return resolve_confined_path(repo_root, raw)


def is_confined_regular_file(repo_root: Path, candidate: Path) -> bool:
    """Devuelve True solo si `candidate` es archivo regular, no symlink y dentro de `repo_root`."""
    try:
        if "\x00" in str(candidate) or candidate.is_symlink():
            return False
        root = repo_root.resolve()
        resolved = candidate.resolve()
        return resolved.is_file() and resolved.is_relative_to(root)
    except (OSError, ValueError):
        return False


def is_binary_file(path: Path) -> bool:
    """Detecta archivos binarios por extensión conocida o presencia de bytes nulos."""
    if path.suffix.lower() in BINARY_EXTS:
        return True
    try:
        with path.open("rb") as handle:
            sample = handle.read(4096)
        return b"\x00" in sample
    except OSError:
        return True


def read_text_safe(path: Path, max_bytes: int = 1_500_000) -> tuple[str | None, str]:
    """Lee texto de forma segura devolviendo `(contenido, codificación)` o `(None, motivo)`."""
    try:
        if path.is_symlink() or not path.is_file():
            return None, "symlink_o_inexistente"
        if path.stat().st_size > max_bytes:
            return None, "demasiado_grande"
        with path.open("rb") as handle:
            raw = handle.read(max_bytes + 1)
    except OSError:
        return None, "error_lectura"
    if len(raw) > max_bytes:
        return None, "demasiado_grande"
    if b"\x00" in raw[:8192] or b"\x00" in raw:
        return None, "binario"
    try:
        return raw.decode("utf-8"), "utf-8"
    except UnicodeDecodeError:
        return raw.decode("latin-1", errors="replace"), "latin-1"


def sha256_file(path: Path) -> str:
    """Calcula el resumen SHA-256 en lectura por bloques."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def is_test_file(rel_posix: str, filename: str | None = None) -> bool:
    """Identifica archivos de prueba por carpeta o convención de nombre."""
    normalized = "/" + rel_posix.replace("\\", "/").lstrip("/")
    low_norm = normalized.lower()
    name = filename or Path(rel_posix).name
    low_name = name.lower()
    if any(marker in low_norm for marker in _TEST_DIR_MARKERS):
        return True
    if low_name.startswith(("test_", "prueba_")):
        return True
    return low_name.endswith(_TEST_FILE_SUFFIXES)


def is_minified_name(name: str) -> bool:
    """Evita explorar artefactos minificados que distorsionan el análisis estático."""
    low = name.lower()
    return low.endswith((".min.js", ".min.css", ".bundle.js"))


def ast_dotted_name(node: ast.AST) -> str:
    """Convierte un nodo `Name` o `Attribute` anidado en su nombre separado por puntos."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = ast_dotted_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return ""


def iter_ast_function_scope(fn_node: ast.AST) -> Iterator[ast.AST]:
    """Recorre nodos del ámbito propio de una función sin bajar a funciones o clases anidadas."""
    yield fn_node
    stack = list(ast.iter_child_nodes(fn_node))
    while stack:
        current = stack.pop()
        if isinstance(current, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            continue
        yield current
        stack.extend(ast.iter_child_nodes(current))


def python_module_candidates(rel_posix: str) -> set[str]:
    """Calcula nombres de módulo Python candidatos (soportando layout `src/`)."""
    path = Path(rel_posix)
    if path.suffix.lower() != ".py":
        return set()
    parts = list(path.with_suffix("").parts)
    if parts and parts[-1] == "__init__":
        parts = parts[:-1]
    if not parts:
        return set()
    candidates = {".".join(parts)}
    if parts[0] == "src" and len(parts) > 1:
        candidates.add(".".join(parts[1:]))
    return candidates


def resolve_relative_py_module(importer_rel: str, module: str | None, level: int) -> set[str]:
    """Resuelve una importación relativa Python (`level >= 1`) a módulos candidatos."""
    path = Path(importer_rel)
    pkg_parts = list(path.parent.parts)
    up = max(0, level - 1)
    if up > len(pkg_parts):
        return set()
    base = pkg_parts[: len(pkg_parts) - up]
    mod_parts = module.split(".") if module else []
    full = base + mod_parts
    if not full:
        return set()
    candidates = {".".join(full)}
    if full[0] == "src" and len(full) > 1:
        candidates.add(".".join(full[1:]))
    return candidates


def _read_gitignored_top_dirs(root: Path) -> set[str]:
    gitignore = root / ".gitignore"
    if not is_confined_regular_file(root, gitignore):
        return set()
    text, _enc = read_text_safe(gitignore, max_bytes=128_000)
    if text is None:
        return set()
    ignored: set[str] = set()
    for line in text.splitlines():
        entry = line.strip()
        if not entry or entry.startswith(("#", "!")):
            continue
        has_slash = entry.endswith("/")
        name = entry.strip("/")
        if not name or "/" in name or any(ch in name for ch in "*?[]"):
            continue
        if has_slash or (root / name).is_dir():
            ignored.add(name)
    return ignored


def _symlink_entry(path: Path, root: Path) -> dict[str, str]:
    rel = path.relative_to(root).as_posix()
    try:
        target = os.readlink(path)
    except OSError:
        target = "<ilegible>"
    return {"path": rel, "target": target}


def _filter_walk_dirs(
    dp: Path,
    root: Path,
    dirnames: list[str],
    gitignored_dirs: set[str],
    symlinks: list[dict[str, str]],
) -> list[str]:
    at_root = dp == root
    kept: list[str] = []
    for dirname in sorted(dirnames):
        candidate_dir = dp / dirname
        if candidate_dir.is_symlink():
            symlinks.append(_symlink_entry(candidate_dir, root))
            continue
        if dirname in SKIP_DIRS or (at_root and dirname in gitignored_dirs):
            continue
        kept.append(dirname)
    return kept


def _matches_path_filters(rel: str, scope_norm: list[str], excl_norm: list[str]) -> bool:
    if scope_norm and not any(rel == s or rel.startswith(s + "/") for s in scope_norm):
        return False
    if excl_norm and any(rel == e or rel.startswith(e + "/") for e in excl_norm):
        return False
    return True


def _is_candidate_repo_file(
    candidate: Path,
    rel: str,
    scope_norm: list[str],
    excl_norm: list[str],
    include_tests: bool,
    max_file_bytes: int,
) -> bool:
    filename = candidate.name
    if not _matches_path_filters(rel, scope_norm, excl_norm):
        return False
    if (not include_tests and is_test_file(rel, filename)) or is_minified_name(filename):
        return False
    try:
        if candidate.stat().st_size > max_file_bytes:
            return False
    except OSError:
        return False
    return (
        candidate.suffix.lower() in CODE_AND_CONFIG_EXTS
        or filename in SPECIAL_FILENAMES
        or filename.startswith(("Dockerfile", "docker-compose", ".env"))
    )


def iter_repo_files(
    repo_root: Path,
    scope: Sequence[str] | None = None,
    exclude: Sequence[str] | None = None,
    include_tests: bool = True,
    max_file_bytes: int = 1_500_000,
) -> tuple[list[Path], list[dict[str, str]]]:
    """Recorre `repo_root` de forma determinista omitiendo symlinks y carpetas ignoradas."""
    root = repo_root.resolve()
    scope_norm = [
        cleaned
        for s in (scope or ())
        if (cleaned := clean_rel_posix(s).rstrip("/")) not in ("", ".")
    ]
    excl_norm = [clean_rel_posix(e).rstrip("/") for e in (exclude or ()) if clean_rel_posix(e).rstrip("/")]
    gitignored_dirs = _read_gitignored_top_dirs(root)

    files: list[Path] = []
    symlinks: list[dict[str, str]] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dp = Path(dirpath)
        dirnames[:] = _filter_walk_dirs(dp, root, dirnames, gitignored_dirs, symlinks)
        for filename in sorted(filenames):
            candidate = dp / filename
            if candidate.is_symlink():
                symlinks.append(_symlink_entry(candidate, root))
                continue
            rel = candidate.relative_to(root).as_posix()
            if _is_candidate_repo_file(candidate, rel, scope_norm, excl_norm, include_tests, max_file_bytes):
                files.append(candidate)
    return files, symlinks


def offline_env(extra: dict[str, str] | None = None, *, strip_secrets: bool = True) -> dict[str, str]:
    """Construye un entorno de subproceso offline, UTF-8 y sin generación de bytecode."""
    env: dict[str, str] = {}
    for key, value in os.environ.items():
        if strip_secrets and _SENSITIVE_ENV_RE.search(key):
            continue
        env[key] = value
    env.update(
        {
            "UV_OFFLINE": "1",
            "PIP_NO_INDEX": "1",
            "GOPROXY": "off",
            "npm_config_offline": "true",
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONUTF8": "1",
            "NO_COLOR": "1",
            "GIT_TERMINAL_PROMPT": "0",
        }
    )
    if extra:
        env.update(extra)
    return env


def run_cmd_safe(
    argv: Sequence[str],
    cwd: Path,
    timeout: int = 60,
    extra_env: dict[str, str] | None = None,
    max_output_chars: int = 16_000,
) -> dict[str, Any]:
    """Ejecuta un subproceso con `shell=False`, UTF-8 forzado y tiempo límite explícito."""
    if not argv:
        return {"ok": False, "returncode": -1, "stdout": "", "stderr": "comando vacío", "available": False}
    executable = argv[0]
    resolved_exe = executable if Path(executable).is_file() else shutil.which(executable)
    if not resolved_exe:
        return {
            "ok": False,
            "returncode": None,
            "stdout": "",
            "stderr": f"Herramienta no disponible en PATH: {executable}",
            "available": False,
        }
    try:
        completed = subprocess.run(
            [resolved_exe, *argv[1:]],
            cwd=str(cwd),
            shell=False,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            env=offline_env(extra_env),
        )
        return {
            "ok": completed.returncode == 0,
            "returncode": completed.returncode,
            "stdout": strip_ansi_and_truncate(completed.stdout or "", max_chars=max_output_chars),
            "stderr": strip_ansi_and_truncate(completed.stderr or "", max_chars=4000),
            "available": True,
        }
    except subprocess.TimeoutExpired:
        return {
            "ok": False,
            "returncode": -1,
            "stdout": "",
            "stderr": f"Tiempo agotado tras {timeout}s al ejecutar {executable}.",
            "available": True,
        }
    except OSError as exc:
        return {
            "ok": False,
            "returncode": -1,
            "stdout": "",
            "stderr": str(exc),
            "available": False,
        }


def git_head_sha(repo_root: Path) -> str:
    """Obtiene el SHA de HEAD o devuelve `'sin-git'` si no hay repositorio."""
    result = run_cmd_safe([*SAFE_GIT_PREFIX, "rev-parse", "--verify", "HEAD"], cwd=repo_root, timeout=10)
    return result["stdout"].strip() if result["ok"] else "sin-git"


def extract_min_python_version(requires_python: str) -> str:
    """Extrae la versión menor mínima `3.x` desde un especificador PEP 440."""
    if not requires_python:
        return "3.12"
    matches = re.findall(r"(?:>=|==|~=|>)[\s]*3\.(\d+)", requires_python)
    if matches:
        minor = min(int(item) for item in matches)
        clamped = max(12, min(15, minor))
        return f"3.{clamped}"
    return "3.12"


def _detect_venv_python(root: Path) -> str:
    """Localiza el ejecutable Python dentro de `.venv` o `venv` si existe."""
    for folder in (".venv", "venv"):
        for candidate in (root / folder / "bin" / "python", root / folder / "Scripts" / "python.exe"):
            if candidate.is_file():
                return str(candidate)
    return ""


def _parse_pyproject_manifest(root: Path, combined_deps: list[str], declared: dict[str, str]) -> str:
    pyproject = root / "pyproject.toml"
    if not is_confined_regular_file(root, pyproject):
        return ""
    text, _enc = read_text_safe(pyproject, max_bytes=256_000)
    if not text:
        return ""
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        combined_deps.append(text.lower())
        return ""
    project = data.get("project") or {}
    deps = list(project.get("dependencies") or [])
    for group_deps in (project.get("optional-dependencies") or {}).values():
        if isinstance(group_deps, list):
            deps.extend(group_deps)
    for dep in deps:
        dep_str = str(dep)
        combined_deps.append(dep_str.lower())
        match = re.match(r"^\s*([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*([<>=!~][^;]+)?", dep_str)
        if match:
            declared[match.group(1).lower()] = (match.group(2) or "*").strip()
    return str(project.get("requires-python") or "")


def _parse_requirements_manifests(root: Path, combined_deps: list[str], declared: dict[str, str]) -> None:
    for req_path in sorted(root.glob("requirements*.txt")):
        if not is_confined_regular_file(root, req_path):
            continue
        text, _enc = read_text_safe(req_path, max_bytes=256_000)
        if not text:
            continue
        for raw_line in text.splitlines():
            clean = raw_line.split("#", 1)[0].split(";", 1)[0].strip()
            if not clean or clean.startswith("-"):
                continue
            combined_deps.append(clean.lower())
            match = re.match(r"^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*([<>=!~].+)?", clean)
            if match:
                declared.setdefault(match.group(1).lower(), (match.group(2) or "*").strip())


def _read_manifest_signals(root: Path) -> tuple[str, str, dict[str, str]]:
    """Lee `pyproject.toml`, `requirements*.txt` y `package.json` en busca de versiones."""
    combined_deps: list[str] = []
    declared_versions: dict[str, str] = {}
    requires_python = _parse_pyproject_manifest(root, combined_deps, declared_versions)
    _parse_requirements_manifests(root, combined_deps, declared_versions)

    pkg_json = root / "package.json"
    if is_confined_regular_file(root, pkg_json):
        text, _enc = read_text_safe(pkg_json, max_bytes=256_000)
        if text:
            combined_deps.append(text.lower())
            ver_match = re.search(r'"htmx\.org"\s*:\s*"[^0-9]*([0-9]+\.[0-9][^"]*)"', text, re.IGNORECASE)
            if ver_match:
                declared_versions["htmx.org"] = ver_match.group(1)

    return requires_python, "\n".join(combined_deps), declared_versions


def _infer_htmx_version(
    deps_blob: str,
    declared_versions: dict[str, str],
    htmx_signals: dict[str, bool],
) -> str:
    """Determina la versión mayor de HTMX (`4.x`, `2.x` o `none`) con evidencia real."""
    htmx_dep = declared_versions.get("htmx.org", "")
    if htmx_dep.startswith("4"):
        return "4.x"
    if htmx_dep.startswith("2"):
        return "2.x"
    if htmx_signals["script_v4"] or htmx_signals["fast_app_v4"]:
        return "4.x"
    if htmx_signals["script_v2"] or htmx_signals["fast_app_v2"]:
        return "2.x"
    if htmx_signals["attr_v4"]:
        return "4.x"
    if htmx_signals["attr_v2"] or "htmx" in deps_blob:
        return "2.x"
    return "none"


def _classify_language(es_hits: int, en_hits: int) -> str:
    total = es_hits + en_hits
    if total < 3:
        return "neutral"
    if es_hits > 0 and en_hits > 0:
        ratio = min(es_hits, en_hits) / max(es_hits, en_hits)
        if ratio >= 0.35:
            return "mixed"
    return "es" if es_hits >= en_hits else "en"


_MODULE_FRAMEWORKS: dict[str, str] = {
    "django": "django",
    "fastapi": "fastapi",
    "flask": "flask",
    "fasthtml": "fasthtml",
    "flet": "flet",
    "mcp": "mcp",
    "fastmcp": "mcp",
    "ctypes": "native_extension",
    "cffi": "native_extension",
}
_CALL_FRAMEWORKS: dict[str, str] = {
    "FastAPI": "fastapi",
    "APIRouter": "fastapi",
    "Flask": "flask",
    "Blueprint": "flask",
    "fast_app": "fasthtml",
    "MCPServer": "mcp",
    "FastMCP": "mcp",
}
_HTMX_V4_KWARGS = frozenset({"hx_action", "hx_method", "hx_config", "hx_ignore"})
_HTMX_V2_KWARGS = frozenset({"hx_inherit", "hx_disabled_elt", "hx_history_elt", "hx_prompt", "hx_request"})


def _inspect_ast_signals(
    tree: ast.Module,
    frameworks: set[str],
    htmx_signals: dict[str, bool],
) -> tuple[int, int]:
    """Detecta frameworks, HTMX e idioma de dominio usando exclusivamente nodos AST."""
    es_hits = 0
    en_hits = 0
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                fw = _MODULE_FRAMEWORKS.get(alias.name.split(".")[0])
                if fw:
                    frameworks.add(fw)
        elif isinstance(node, ast.ImportFrom) and node.module:
            fw = _MODULE_FRAMEWORKS.get(node.module.split(".")[0])
            if fw:
                frameworks.add(fw)
        elif isinstance(node, ast.Call):
            _inspect_call_signals(node, frameworks, htmx_signals)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            for token in re.findall(r"[a-z]+", node.name.lower()):
                if token in _SPANISH_DOMAIN_WORDS:
                    es_hits += 1
                elif token in _ENGLISH_DOMAIN_WORDS:
                    en_hits += 1
    return es_hits, en_hits


def _inspect_call_signals(
    node: ast.Call,
    frameworks: set[str],
    htmx_signals: dict[str, bool],
) -> None:
    callee = ast_dotted_name(node.func).split(".")[-1]
    fw = _CALL_FRAMEWORKS.get(callee)
    if fw:
        frameworks.add(fw)
    for kw in node.keywords:
        if not kw.arg:
            continue
        if callee == "fast_app" and kw.arg == "htmx4" and isinstance(kw.value, ast.Constant):
            if kw.value.value is True:
                htmx_signals["fast_app_v4"] = True
            elif kw.value.value is False:
                htmx_signals["fast_app_v2"] = True
        elif kw.arg in _HTMX_V4_KWARGS:
            htmx_signals["attr_v4"] = True
        elif kw.arg in _HTMX_V2_KWARGS:
            htmx_signals["attr_v2"] = True


def _update_content_signals(
    rel: str,
    ext: str,
    text: str,
    frameworks: set[str],
    htmx_signals: dict[str, bool],
) -> tuple[int, int]:
    """Recoge señales de frameworks, HTMX e idioma de dominio sin falsos por literales."""
    if ext in {".html", ".htm", ".jinja", ".jinja2"}:
        if _HTMX_V4_SCRIPT_RE.search(text):
            htmx_signals["script_v4"] = True
        if _HTMX_V2_SCRIPT_RE.search(text):
            htmx_signals["script_v2"] = True
        if _HTMX_V4_ATTR_RE.search(text):
            htmx_signals["attr_v4"] = True
        if _HTMX_V2_ONLY_RE.search(text):
            htmx_signals["attr_v2"] = True
        return 0, 0
    if ext == ".dart":
        frameworks.add("dart_flutter")
        return 0, 0
    if ext == ".py":
        try:
            tree = ast.parse(text, filename=rel)
        except SyntaxError:
            return 0, 0
        return _inspect_ast_signals(tree, frameworks, htmx_signals)
    return 0, 0


def detect_project_profile(repo_root: Path) -> dict[str, Any]:
    """Detecta frameworks, `requires-python`, `.venv`, versión de HTMX e idioma dominante."""
    root = repo_root.resolve()
    requires_python, deps_blob, declared_versions = _read_manifest_signals(root)
    files, symlinks_skipped = iter_repo_files(root, include_tests=False)

    frameworks: set[str] = set()
    for token, fw_name in (
        ("django", "django"),
        ("fastapi", "fastapi"),
        ("flask", "flask"),
        ("python-fasthtml", "fasthtml"),
        ("fasthtml", "fasthtml"),
        ("flet", "flet"),
        ("mcp", "mcp"),
    ):
        if token in declared_versions or re.search(rf"\b{re.escape(token)}\b", deps_blob):
            frameworks.add(fw_name)

    if is_confined_regular_file(root, root / "pubspec.yaml"):
        frameworks.add("dart_flutter")
    if is_confined_regular_file(root, root / "manage.py"):
        frameworks.add("django")

    htmx_signals = {
        "script_v4": False,
        "script_v2": False,
        "attr_v4": False,
        "attr_v2": False,
        "fast_app_v4": False,
        "fast_app_v2": False,
    }
    es_hits = 0
    en_hits = 0
    py_count = 0
    dart_count = 0
    html_count = 0

    for fpath in files:
        ext = fpath.suffix.lower()
        if ext == ".py":
            py_count += 1
        elif ext == ".dart":
            dart_count += 1
        elif ext in {".html", ".htm", ".jinja", ".jinja2"}:
            html_count += 1
        if ext not in {".py", ".dart", ".html", ".htm", ".jinja", ".jinja2"}:
            continue
        text, _enc = read_text_safe(fpath)
        if text is None:
            continue
        f_es, f_en = _update_content_signals(
            fpath.relative_to(root).as_posix(),
            ext,
            text,
            frameworks,
            htmx_signals,
        )
        es_hits += f_es
        en_hits += f_en

    if not (frameworks - {"dart_flutter", "native_extension"}):
        frameworks.add("pure_python")

    htmx_version = _infer_htmx_version(deps_blob, declared_versions, htmx_signals)
    target_python = extract_min_python_version(requires_python)
    venv_python = _detect_venv_python(root)

    return {
        "project_root": str(root),
        "frameworks": sorted(frameworks),
        "htmx_version": htmx_version,
        "requires_python": requires_python or ">=3.12",
        "target_python": target_python,
        "declared_versions": declared_versions,
        "venv_python": venv_python,
        "dominant_language": _classify_language(es_hits, en_hits),
        "language_signals": {"es": es_hits, "en": en_hits},
        "file_counts": {
            "total": len(files),
            "python": py_count,
            "html": html_count,
            "dart": dart_count,
        },
        "symlinks_skipped": symlinks_skipped,
    }


def collect_environment_doctor(cwd: Path | None = None) -> dict[str, Any]:
    """Inspecciona el entorno local, binarios CPython, taxonomías y utilidades opcionales."""
    from .cpython_matrix import resolve_cpython_binary

    work_dir = (cwd or Path.cwd()).resolve()
    python_bins: dict[str, str] = {
        minor: resolve_cpython_binary(minor)
        for minor in ("3.12", "3.13", "3.14", "3.15")
    }

    optional_tools: dict[str, str] = {}
    for name in ("git", "ruff", "pytest", "uv"):
        optional_tools[name] = shutil.which(name) or ""

    tax = taxonomy_counts()
    return {
        "version": __version__,
        "platform": {
            "system": platform.system(),
            "release": platform.release(),
            "machine": platform.machine(),
            "python_version": platform.python_version(),
            "utf8_mode": bool(getattr(sys.flags, "utf8_mode", 0)),
        },
        "offline_taxonomies": {
            **tax,
            "healthy": tax["cwe_entries"] > 0 and tax["wstg_entries"] > 0 and tax["attack_entries"] > 0,
        },
        "cpython_binaries": python_bins,
        "tools": optional_tools,
        "work_dir": str(work_dir),
    }
