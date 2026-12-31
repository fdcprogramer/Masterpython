"""Motor documental local SQLite FTS5, parser lineal de Sphinx `objects.inv` v2 e introspección `.venv`."""

from __future__ import annotations

import contextlib
import json
import os
import re
import sqlite3
import zlib
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from .models import utc_now_iso
from .net_guard import OFFICIAL_DOCS_HOSTS, NetGuardError, fetch_pinned_https
from .safe_exec import run_cmd_safe

MAX_QUERY_CHARS = 512
MAX_INV_LINE_CHARS = 4096
MAX_DECOMPRESSED_BYTES = 16 * 1024 * 1024

_DOMAIN_RE = re.compile(r"^[A-Za-z0-9_]+$")
_ROLE_RE = re.compile(r"^[A-Za-z0-9_.:-]+$")
_INT_RE = re.compile(r"^-?\d+$")
_TOKEN_RE = re.compile(r"\S+")
_ALNUM_RE = re.compile(r"[A-Za-z0-9]")

DEFAULT_DOC_SOURCES: tuple[dict[str, str], ...] = (
    {
        "library": "python",
        "version": "3.15",
        "kind": "objects_inv",
        "url": "https://docs.python.org/3.15/objects.inv",
    },
    {
        "library": "django",
        "version": "6.1",
        "kind": "objects_inv",
        "url": "https://docs.djangoproject.com/en/6.1/objects.inv",
    },
    {
        "library": "flask",
        "version": "3.1",
        "kind": "objects_inv",
        "url": "https://flask.palletsprojects.com/en/stable/objects.inv",
    },
    {
        "library": "fastapi",
        "version": "0.115+",
        "kind": "llms_txt",
        "url": "https://fastapi.tiangolo.com/llms.txt",
    },
    {
        "library": "pydantic",
        "version": "2.x",
        "kind": "llms_txt",
        "url": "https://docs.pydantic.dev/latest/llms.txt",
    },
    {
        "library": "fasthtml",
        "version": "0.15+",
        "kind": "llms_txt",
        "url": "https://www.fastht.ml/docs/llms.txt",
    },
    {
        "library": "flet",
        "version": "1.0+",
        "kind": "llms_txt",
        "url": "https://flet.dev/docs/llms.txt",
    },
)

# Catálogo offline verificado contra las extracciones locales de CPython 3.12-3.15 y frameworks.
EMBEDDED_DOC_ENTRIES: tuple[dict[str, str], ...] = (
    {
        "library": "python",
        "version": "3.12",
        "symbol": "datetime.UTC",
        "summary": "Usa datetime.now(datetime.UTC) en lugar de datetime.utcnow() deprecado en Python 3.12-3.15.",
        "uri": "https://docs.python.org/3.12/library/datetime.html#datetime.UTC",
    },
    {
        "library": "python",
        "version": "3.13",
        "symbol": "PEP 594 cgi crypt telnetlib uu pipes",
        "summary": "Python 3.13 elimina 22 módulos legados de biblioteca estándar según PEP 594.",
        "uri": "https://docs.python.org/3.13/whatsnew/3.13.html#pep-594-remove-dead-batteries-from-the-standard-library",
    },
    {
        "library": "python",
        "version": "3.14",
        "symbol": "PEP 649 PEP 749 annotationlib",
        "summary": "Python 3.14 activa anotaciones diferidas por defecto y agrega annotationlib.",
        "uri": "https://docs.python.org/3.14/whatsnew/3.14.html",
    },
    {
        "library": "python",
        "version": "3.14",
        "symbol": "PEP 750 TemplateStr t-strings",
        "summary": (
            "Cadenas plantilla t'...' disponibles solo desde Python 3.14 "
            "(nodos ast.TemplateStr y ast.Interpolation)."
        ),
        "uri": "https://peps.python.org/pep-0750/",
    },
    {
        "library": "python",
        "version": "3.14",
        "symbol": "PEP 758 except sin parentesis",
        "summary": "En Python 3.14+, 'except E1, E2:' es válido únicamente sin cláusula 'as'.",
        "uri": "https://peps.python.org/pep-0758/",
    },
    {
        "library": "python",
        "version": "3.14",
        "symbol": "compression.zstd",
        "summary": "Módulo estándar de compresión Zstandard introducido en Python 3.14.",
        "uri": "https://docs.python.org/3.14/library/compression.zstd.html",
    },
    {
        "library": "python",
        "version": "3.15",
        "symbol": "PEP 686 UTF-8 por defecto",
        "summary": "Python 3.15 activa UTF-8 por defecto; para compatibilidad <3.15 exige encoding='utf-8' explícito.",
        "uri": "https://peps.python.org/pep-0686/",
    },
    {
        "library": "python",
        "version": "3.15",
        "symbol": "PEP 798 desempaquetado en comprensiones",
        "summary": "Desempaquetado en comprensiones ([*x for x in ...]) disponible únicamente en Python 3.15+.",
        "uri": "https://peps.python.org/pep-0798/",
    },
    {
        "library": "python",
        "version": "3.15",
        "symbol": "PEP 810 lazy import",
        "summary": "Importaciones perezosas marcadas con is_lazy=1 en ast.Import y ast.ImportFrom desde Python 3.15.",
        "uri": "https://peps.python.org/pep-0810/",
    },
    {
        "library": "python",
        "version": "3.15",
        "symbol": "PEP 814 frozendict",
        "summary": "Builtin inmutable frozendict añadido en Python 3.15.",
        "uri": "https://peps.python.org/pep-0814/",
    },
    {
        "library": "python",
        "version": "3.15",
        "symbol": "typing.ByteString typing.no_type_check_decorator",
        "summary": (
            "En Python 3.15, typing.no_type_check_decorator fue eliminado; "
            "typing.ByteString salió de __all__ y mantiene acceso deprecado hasta Python 3.17."
        ),
        "uri": "https://docs.python.org/3.15/whatsnew/3.15.html",
    },
    {
        "library": "django",
        "version": "6.1",
        "symbol": "CSRF_TRUSTED_ORIGINS csrf_token",
        "summary": (
            "Exige esquema explícito https:// en CSRF_TRUSTED_ORIGINS y prohíbe "
            "{% csrf_token %} hacia URLs externas."
        ),
        "uri": "https://docs.djangoproject.com/en/6.1/ref/settings/#csrf-trusted-origins",
    },
    {
        "library": "fastapi",
        "version": "0.115+",
        "symbol": "response_model Depends lifespan",
        "summary": (
            "Declara response_model explícito distinto del modelo ORM, "
            "reutiliza Depends() y usa lifespan async."
        ),
        "uri": "https://fastapi.tiangolo.com/tutorial/response-model/",
    },
    {
        "library": "pydantic",
        "version": "2.x",
        "symbol": "model_dump model_validate field_validator ConfigDict",
        "summary": (
            "En Pydantic V2 reemplaza .dict()/.parse_obj()/@validator por "
            "model_dump/model_validate/@field_validator."
        ),
        "uri": "https://docs.pydantic.dev/latest/migration/",
    },
    {
        "library": "flask",
        "version": "3.1",
        "symbol": "app_context request_context rollback",
        "summary": (
            "Envuelve mutaciones SQLAlchemy con rollback() explícito y evita "
            "estado mutable global multi-worker."
        ),
        "uri": "https://flask.palletsprojects.com/en/stable/appcontext/",
    },
    {
        "library": "fasthtml",
        "version": "0.15+",
        "symbol": "NotStr sess_https_only fast_app htmx4",
        "summary": "NotStr es sumidero XSS crítico; usa sess_https_only=True y distingue htmx4=True/False.",
        "uri": "https://www.fastht.ml/docs/",
    },
    {
        "library": "htmx",
        "version": "4.0",
        "symbol": "hx-headers:inherited hx-status hx-action hx-method htmx:config:request",
        "summary": (
            "En HTMX 4.0 la herencia es explícita con :inherited; las respuestas 4xx/5xx hacen swap por defecto "
            "(ajustable con hx-status:CODE); usa htmx:config:request en lugar de htmx:configRequest."
        ),
        "uri": "https://htmx.org/docs/",
    },
    {
        "library": "flet",
        "version": "1.0+",
        "symbol": (
            "ft.run ft.run_async page.push_route ft.Button ft.SharedPreferences "
            "ft.Clipboard ft.StoragePaths ft.UrlLauncher"
        ),
        "summary": (
            "Flet 1.0+ reemplaza ft.app() por ft.run(main)/ft.run_async(main), usa await page.push_route(), "
            "ft.Button(content=...) y servicios asíncronos desacoplados (StoragePaths, UrlLauncher, Clipboard)."
        ),
        "uri": "https://flet.dev/docs/",
    },
    {
        "library": "mcp",
        "version": "2026-07-28",
        "symbol": "MCPServer server/discover subscriptions=False stateless_http outputSchema",
        "summary": (
            "MCP 2026-07-28 omite resources/subscribe, exige _meta por petición, resultType='complete', "
            "ToolAnnotations y carga stdio bajo 10 MiB."
        ),
        "uri": "https://modelcontextprotocol.io/specification/2026-07-28",
    },
)


def default_cache_db_path() -> Path:
    """Devuelve la ruta de caché SQLite FTS5 fuera de cualquier repositorio auditado."""
    override = os.environ.get("FDC_PYDEV_DOCS_DB", "").strip()
    if override:
        return Path(override).expanduser().resolve()
    return Path.home() / ".cache" / "fdc-pydev-mcp" / "docs_fts5.sqlite3"


def sanitize_fts5_query(raw_query: str) -> str | None:
    """Sanea una consulta FTS5 evitando bytes nulos, operadores inyectados o consultas vacías."""
    if raw_query is None or "\x00" in raw_query:
        return None
    cleaned = "".join(ch for ch in raw_query if ord(ch) >= 32 and ch != "\x7f").strip()
    if not cleaned or len(cleaned) > MAX_QUERY_CHARS:
        return None
    tokens: list[str] = []
    for piece in cleaned.split():
        # Eliminamos puntuación puramente sintáctica sin valor léxico para evitar MATCH vacío.
        if not _ALNUM_RE.search(piece):
            continue
        escaped = piece.replace('"', '""')
        tokens.append(f'"{escaped}"')
    if not tokens:
        return None
    return " AND ".join(tokens[:16])


def _is_valid_sphinx_domain_role(token: str) -> bool:
    if ":" not in token:
        return False
    domain, role = token.split(":", 1)
    return bool(_DOMAIN_RE.fullmatch(domain) and _ROLE_RE.fullmatch(role))


def _decompress_sphinx_payload(data: bytes, max_decompressed_bytes: int) -> str:
    lines_bin = data.split(b"\n", 4)
    if len(lines_bin) < 5:
        raise ValueError("Cabecera incompleta en inventario Sphinx objects.inv v2.")
    if not lines_bin[0].startswith(b"# Sphinx inventory version 2"):
        raise ValueError("El inventario no declara '# Sphinx inventory version 2'.")
    if b"zlib" not in lines_bin[3].lower():
        raise ValueError("La línea 4 del inventario v2 no indica compresión zlib.")
    decomp = zlib.decompressobj()
    try:
        raw = decomp.decompress(lines_bin[4], max_length=max_decompressed_bytes + 1)
    except zlib.error as exc:
        raise ValueError(f"Error al descomprimir inventario zlib: {exc}") from exc
    if len(raw) > max_decompressed_bytes:
        raise ValueError(f"Inventario descomprimido excede el límite seguro ({max_decompressed_bytes} bytes).")
    if decomp.unconsumed_tail:
        raise ValueError("El flujo zlib dejó bytes sin consumir (posible bomba de descompresión).")
    if not decomp.eof:
        raise ValueError("Flujo zlib truncado o incompleto.")
    return raw.decode("utf-8", errors="replace")


def _find_role_token_index(tokens: list[re.Match[str]]) -> int:
    for idx in range(1, len(tokens) - 3):
        if _is_valid_sphinx_domain_role(tokens[idx].group()) and _INT_RE.fullmatch(tokens[idx + 1].group()):
            return idx
    return -1


def _parse_sphinx_line(line: str, prefix: str) -> dict[str, str] | None:
    if not line or line.startswith("#") or len(line) > MAX_INV_LINE_CHARS:
        return None
    tokens = list(_TOKEN_RE.finditer(line))
    if len(tokens) < 5:
        return None
    match_idx = _find_role_token_index(tokens)
    if match_idx < 1:
        return None
    name = line[: tokens[match_idx].start()].strip()
    if not name:
        return None
    raw_uri = tokens[match_idx + 2].group()
    dispname = line[tokens[match_idx + 2].end() :].strip() or name
    uri = raw_uri[:-1] + name if raw_uri.endswith("$") else raw_uri
    dispname = name if dispname == "-" else dispname
    is_abs = uri.startswith(("http://", "https://"))
    full_uri = f"{prefix}{uri.lstrip('/')}" if prefix and not is_abs else uri
    return {"symbol": name, "role": tokens[match_idx].group(), "summary": dispname, "uri": full_uri}


def parse_sphinx_inventory_v2(
    data: bytes,
    *,
    base_url: str = "",
    max_decompressed_bytes: int = MAX_DECOMPRESSED_BYTES,
) -> list[dict[str, str]]:
    """Parsea Sphinx `objects.inv` v2 con descompresión acotada y escaneo lineal sin ReDoS."""
    decoded = _decompress_sphinx_payload(data, max_decompressed_bytes)
    prefix = base_url.rstrip("/") + "/" if base_url else ""
    entries: list[dict[str, str]] = []
    for line in decoded.splitlines():
        parsed = _parse_sphinx_line(line, prefix)
        if parsed is not None:
            entries.append(parsed)
    return entries


def parse_llms_txt(markdown_text: str, *, base_url: str = "", limit: int = 500) -> list[dict[str, str]]:
    """Extrae entradas de enlaces y títulos desde un índice Markdown `/llms.txt`."""
    link_re = re.compile(r"\[([^\]]{1,200})\]\((https?://[^)\s]+)\)(?:\s*[:\-–]\s*(.{0,240}))?")
    entries: list[dict[str, str]] = []
    for line in markdown_text.splitlines():
        match = link_re.search(line)
        if not match:
            continue
        title = match.group(1).strip()
        url = match.group(2).strip()
        desc = (match.group(3) or title).strip()
        entries.append({"symbol": title, "role": "llms:link", "summary": desc, "uri": url or base_url})
        if len(entries) >= limit:
            break
    return entries


def _init_schema(conn: sqlite3.Connection) -> None:
    conn.execute(
        "CREATE VIRTUAL TABLE IF NOT EXISTS docs_fts USING fts5("
        "library, version, symbol, summary, uri)"
    )
    conn.execute(
        "CREATE TABLE IF NOT EXISTS docs_meta ("
        "library TEXT, version TEXT, source_url TEXT, synced_at TEXT, entry_count INTEGER, "
        "PRIMARY KEY (library, version))"
    )


def _seed_embedded(conn: sqlite3.Connection) -> None:
    count = conn.execute("SELECT COUNT(*) FROM docs_fts").fetchone()[0]
    if count > 0:
        return
    rows = [
        (entry["library"], entry["version"], entry["symbol"], entry["summary"], entry["uri"])
        for entry in EMBEDDED_DOC_ENTRIES
    ]
    conn.executemany(
        "INSERT INTO docs_fts (library, version, symbol, summary, uri) VALUES (?, ?, ?, ?, ?)",
        rows,
    )


def index_entries_in_db(
    db_path: Path,
    library: str,
    version: str,
    entries: Sequence[dict[str, str]],
    source_url: str = "embedded",
) -> int:
    """Reemplaza atómicamente las entradas de `(library, version)` en SQLite FTS5."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with contextlib.closing(sqlite3.connect(db_path, timeout=10.0)) as conn:
        _init_schema(conn)
        conn.execute("DELETE FROM docs_fts WHERE library = ? AND version = ?", (library, version))
        rows = [
            (library, version, item["symbol"], item["summary"], item["uri"])
            for item in entries
        ]
        conn.executemany(
            "INSERT INTO docs_fts (library, version, symbol, summary, uri) VALUES (?, ?, ?, ?, ?)",
            rows,
        )
        conn.execute(
            "INSERT INTO docs_meta (library, version, source_url, synced_at, entry_count) "
            "VALUES (?, ?, ?, ?, ?) "
            "ON CONFLICT(library, version) DO UPDATE SET "
            "source_url=excluded.source_url, synced_at=excluded.synced_at, entry_count=excluded.entry_count",
            (library, version, source_url, utc_now_iso(), len(rows)),
        )
        conn.commit()
    return len(rows)


def _open_readonly_or_memory(db_path: Path) -> sqlite3.Connection:
    if db_path.is_file():
        uri = f"{db_path.resolve().as_uri()}?mode=ro"
        return sqlite3.connect(uri, uri=True, timeout=10.0)
    conn = sqlite3.connect(":memory:")
    _init_schema(conn)
    _seed_embedded(conn)
    return conn


def query_docs_local(
    library: str,
    query: str,
    *,
    version: str = "",
    db_path: Path | None = None,
    limit: int = 10,
) -> dict[str, Any]:
    """Consulta local en 2 pasos sobre SQLite FTS5 abriendo y cerrando conexión por llamada."""
    safe_fts = sanitize_fts5_query(query)
    if safe_fts is None:
        return {
            "status": "invalid",
            "library": library,
            "version": version,
            "results": [],
            "reason": "Consulta FTS5 inválida, vacía, demasiado larga o con caracteres de control.",
        }

    target_db = db_path or default_cache_db_path()
    lib_norm = (library or "").strip().lower()
    ver_norm = (version or "").strip()
    clamped_limit = max(1, min(50, int(limit)))

    with contextlib.closing(_open_readonly_or_memory(target_db)) as conn:
        available_libs = sorted(
            row[0] for row in conn.execute("SELECT DISTINCT library FROM docs_fts").fetchall()
        )
        if lib_norm and lib_norm not in available_libs:
            return {
                "status": "not_found",
                "library": lib_norm,
                "version": ver_norm,
                "available_libraries": available_libs,
                "results": [],
                "reason": f"La librería '{lib_norm}' no está indexada en la caché documental local.",
            }

        sql = (
            "SELECT library, version, symbol, summary, uri, bm25(docs_fts) AS score "
            "FROM docs_fts WHERE docs_fts MATCH ?"
        )
        params: list[Any] = [safe_fts]
        if lib_norm:
            sql += " AND library = ?"
            params.append(lib_norm)
        if ver_norm:
            sql += " AND version LIKE ?"
            params.append(f"{ver_norm}%")
        sql += " ORDER BY score LIMIT ?"
        params.append(clamped_limit)

        rows = conn.execute(sql, params).fetchall()

    results = [
        {
            "library": row[0],
            "version": row[1],
            "symbol": row[2],
            "summary": row[3],
            "uri": row[4],
        }
        for row in rows
    ]
    if not results:
        return {
            "status": "not_found",
            "library": lib_norm,
            "version": ver_norm,
            "sanitized_query": safe_fts,
            "available_libraries": available_libs,
            "results": [],
            "reason": "Sin coincidencias en el índice local FTS5 para la consulta indicada.",
        }
    return {
        "status": "ok",
        "library": lib_norm,
        "version": ver_norm,
        "sanitized_query": safe_fts,
        "available_libraries": available_libs,
        "results": results,
    }


def introspect_venv_symbol(venv_python: str, module_name: str, symbol_name: str = "") -> dict[str, Any]:
    """Inspecciona en subproceso aislado (`-I -B`, `shell=False`) un módulo o símbolo del `.venv`."""
    if not venv_python or not Path(venv_python).is_file():
        return {"available": False, "reason": "No se detectó un ejecutable .venv en el proyecto."}
    if not module_name or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.]*", module_name):
        return {"available": False, "reason": f"Nombre de módulo inválido: {module_name}"}
    if symbol_name and not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.]*", symbol_name):
        return {"available": False, "reason": f"Nombre de símbolo inválido: {symbol_name}"}

    probe_code = (
        "import importlib, importlib.metadata, importlib.util, inspect, json, sys\n"
        "mod_name, sym_name = sys.argv[1], sys.argv[2]\n"
        "out = {'module': mod_name, 'symbol': sym_name, 'found': False}\n"
        "try:\n"
        "    spec = importlib.util.find_spec(mod_name)\n"
        "except (ModuleNotFoundError, ValueError) as exc:\n"
        "    out['error'] = str(exc)\n"
        "    sys.stdout.write(json.dumps(out))\n"
        "    raise SystemExit(0)\n"
        "if spec is None:\n"
        "    out['error'] = 'módulo no encontrado'\n"
        "    sys.stdout.write(json.dumps(out))\n"
        "    raise SystemExit(0)\n"
        "mod = importlib.import_module(mod_name)\n"
        "out['found'] = True\n"
        "pkg_ver = str(getattr(mod, '__version__', '') or '')\n"
        "top_pkg = mod_name.split('.')[0]\n"
        "if not pkg_ver:\n"
        "    try:\n"
        "        dists = importlib.metadata.packages_distributions().get(top_pkg, [top_pkg])\n"
        "        pkg_ver = importlib.metadata.version(dists[0])\n"
        "    except importlib.metadata.PackageNotFoundError:\n"
        "        pkg_ver = ''\n"
        "out['version'] = pkg_ver\n"
        "if sym_name:\n"
        "    obj = mod\n"
        "    for part in sym_name.split('.'):\n"
        "        obj = getattr(obj, part, None)\n"
        "        if obj is None:\n"
        "            out['found'] = False\n"
        "            break\n"
        "    if obj is not None:\n"
        "        out['deprecated'] = bool(getattr(obj, '__deprecated__', None))\n"
        "        try:\n"
        "            out['signature'] = str(inspect.signature(obj))\n"
        "        except (TypeError, ValueError):\n"
        "            out['signature'] = ''\n"
        "sys.stdout.write(json.dumps(out))\n"
    )
    res = run_cmd_safe(
        [venv_python, "-I", "-B", "-c", probe_code, module_name, symbol_name],
        cwd=Path.cwd(),
        timeout=10,
    )
    if not res["ok"]:
        return {"available": False, "reason": res["stderr"] or "Fallo al introspeccionar .venv."}
    try:
        parsed = json.loads(res["stdout"])
        parsed["available"] = True
        return parsed
    except json.JSONDecodeError:
        return {"available": False, "reason": "Salida JSON inválida desde el subproceso .venv."}


def sync_docs_cache(
    *,
    db_path: Path | None = None,
    sources: Sequence[dict[str, str]] | None = None,
    allowed_hosts: frozenset[str] = OFFICIAL_DOCS_HOSTS,
    addrinfo_fn: Any = None,
    transport: Any = None,
) -> dict[str, Any]:
    """Sincroniza fuentes oficiales HTTPS en SQLite FTS5 con fijación DNS y parser lineal."""
    target_db = db_path or default_cache_db_path()
    target_db.parent.mkdir(parents=True, exist_ok=True)
    with contextlib.closing(sqlite3.connect(target_db, timeout=10.0)) as conn:
        _init_schema(conn)
        _seed_embedded(conn)
        conn.commit()

    synced: list[dict[str, Any]] = []
    errors: list[dict[str, str]] = []
    selected = list(sources) if sources is not None else list(DEFAULT_DOC_SOURCES)

    for source in selected:
        lib = source["library"]
        ver = source["version"]
        kind = source["kind"]
        url = source["url"]
        try:
            kwargs: dict[str, Any] = {"allowed_hosts": allowed_hosts}
            if addrinfo_fn is not None:
                kwargs["addrinfo_fn"] = addrinfo_fn
            if transport is not None:
                kwargs["transport"] = transport
            fetched = fetch_pinned_https(url, **kwargs)
            if kind == "objects_inv":
                base = url.rsplit("/", 1)[0]
                entries = parse_sphinx_inventory_v2(fetched["content"], base_url=base)
            else:
                entries = parse_llms_txt(fetched["content"].decode("utf-8", errors="replace"), base_url=url)
            indexed = index_entries_in_db(target_db, lib, ver, entries, source_url=fetched["url"])
            synced.append({"library": lib, "version": ver, "url": fetched["url"], "entries": indexed})
        except (NetGuardError, ValueError, OSError) as exc:
            errors.append({"library": lib, "version": ver, "url": url, "error": str(exc)})

    return {
        "db_path": str(target_db),
        "synced_count": len(synced),
        "synced": synced,
        "errors": errors,
        "status": "ok" if (synced or not errors) else "blocked",
    }
