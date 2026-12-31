# Masterpython (`v1.0.0`)

**Servidor MCP multiplataforma (`MCP 2026-07-28` / `2025-06-18`) y CLI local para ingeniería Python segura, verificación documental sobre SQLite `FTS5`, compatibilidad empírica con CPython `3.12`–`3.15` y validación de armonía cruzada `E1 ↔ E2 ↔ E3 ↔ E4 ↔ E5`.**

`Masterpython` opera de forma local y *offline* sin enviar código propietario a terceros. Combina validación estricta de esquemas Pydantic V2 (`extra="forbid"`, JSON Schema `2020-12`), blindaje forense anti-alucinación con sellado `HMAC-SHA256`, reglas *Secure by Design* enlazadas a catálogos locales **CWE / OWASP WSTG / MITRE ATT&CK**, y transacciones seguras de edición (*Preflight*, *Floor Guard* y *Postflight*).

---

## Características Principales

### 1. Protocolo MCP Estricto y Transporte Limpio
- **Conformidad `MCP 2026-07-28` (y compatibilidad `2025-06-18`):** implementado sobre `MCPServer(..., log_level=None, subscriptions=False)` (`mcp >= 2.4.1`).
- **`stdio` limpio:** `stdout` reservado exclusivamente a tramas JSON-RPC; diagnósticos aislados en `stderr`.
- **Esquemas estrictos:** `StrictModel` con `ConfigDict(extra="forbid", str_strip_whitespace=True, allow_inf_nan=False)`, `enforce_strict_tool_schemas(mcp)` (`additionalProperties: false`) y `outputSchema` compatible con **JSON Schema Draft 2020-12**.
- **Control de tamaño en `stdio`:** `finalize_tool_response` aplica truncamiento estructural bajo `4 MiB` para mantener toda la línea JSON-RPC bajo el límite de `10 MiB`.
- **Separación clara de errores:** `ToolError` (recuperables), `MCPError` (protocolo `-32601`/`-32602`) y estados de negocio (`ok`, `not_found`, `invalid`, `blocked`, `error`).

### 2. Blindaje Forense Anti-Alucinación y Confinamiento Local
- **Confinamiento estricto:** toda ruta se valida dentro de `project_root` bloqueando *path traversal*, bytes nulos (`\x00`) y enlaces simbólicos externos.
- **Ejecución segura:** subprocesos siempre con `shell=False`, `encoding="utf-8"`, *timeout* explícito y entorno *offline* limpio.
- **Modo solo lectura sin cachés residuales:** `Masterpython check` y `pydev_postflight_verify` ejecutan `ruff check --no-cache`, `pytest -p no:cacheprovider` y `PYTHONDONTWRITEBYTECODE=1`.
- **Registro determinista `SHA-256`:** `coverage-ledger.json` particionado por unidades con detección de cambios.
- **Verificación + *Disprove Pass* + `HMAC-SHA256`:** comprueba archivo, líneas y fragmento literal en disco, detecta si un recorte Python contiene solo comentarios (`executable_lines_present`), busca defensas neutralizantes, redacta secretos automáticamente y sella la evidencia en memoria.

### 3. Documentación Local `SQLite FTS5` + Introspección `.venv`
- Consulta local en dos pasos sobre **SQLite `FTS5`** con sanitización de consultas y conexiones cortas aisladas por hilo.
- Lector lineal anti-ReDoS (`O(n)`) y anti-*zip-bomb* para inventarios Sphinx `objects.inv` v2, índices `/llms.txt` y catálogo Flet `1.0+`.
- Sincronización opcional `sync-docs` con guardia **anti-SSRF** (`NEVER_CIDRS`, IPv4/IPv6/NAT64/6to4/IMDS/CGNAT), `trust_env=False`, `follow_redirects=False` y **fijación DNS de 3 pasos** (`sni_hostname` + `Host`).
- Introspección aislada (`-I -B`) del `.venv` activo con respaldo `importlib.metadata` para firmas, versiones y deprecaciones.

### 4. Matriz Empírica CPython `3.12`–`3.15`
- Ejecuta `compile()` real sobre los intérpretes CPython `3.12`, `3.13`, `3.14` y `3.15` disponibles en Linux, macOS y Windows (resolución multiplataforma en `PATH` y directorios de `uv`).
- Auditoría AST según `requires-python` cubriendo los **PEPs `594`, `649`, `686`, `750`, `758`, `779/803`, `798`, `810` y `814`**, además de `pathlib`, `typing` y `datetime.UTC`.

### 5. Seguridad *Secure by Design*, Armonía `E1..E5` y Calidad
- **Seguridad AST y trazado interprocedural:** anti-BOLA/IDOR/BFLA, bloqueo de ORM crudo sin DTO, cookies (`HttpOnly`, `Secure`, `SameSite`), JWT, OAuth, WebSockets (`Origin`), GraphQL, mutaciones concurrentes sin `select_for_update`/`with_for_update`, flujo interprocedural desde rutas hacia sumideros (SQL, subprocesos, HTTP y plantillas), `AES-256-GCM` con `AAD` y verificación de clave de 32 bytes, higiene `os.environ`, CSP (`'unsafe-eval'`), permisos `.key`, `DEBUG=True` y ejecución en solo lectura de `manage.py check --deploy`.
- **Grafo de 5 enlaces `E1 ↔ E2 ↔ E3 ↔ E4 ↔ E5`:** reglas específicas para **Django (`5.2`–`6.1+`)**, **FastAPI**, **Flask `3+` / SQLAlchemy `2.1+`**, **FastHTML**, **Flet `1.0+`**, **MCP** y **Python puro**.
- **Sensibilidad de versión web y móvil:** diferencia entre **HTMX `2.x`** y **HTMX `4.0`** (`:inherited`, `hx-status:CODE`, `htmx:config:request`), y cruza contratos Python ↔ **Flutter/Dart** (nulabilidad `T?`, precisión `Decimal` y fechas `.toUtc()`).
- **Edición asistida y limpieza:** *Preflight* de radio de impacto, *Floor Guard* sobre `git diff`/`CONSTRAINTS.md`, código muerto, duplicados estructurales AST, PEP 8, congruencia léxica (sin *Spanglish*) y planos *Secure by Design* sin escritura silenciosa.

---

## Catálogo de las 12 Herramientas MCP

| Herramienta | Permisos (`ToolAnnotations`) | Propósito |
| :--- | :--- | :--- |
| `pydev_detect_project` | Solo lectura, idempotente, local | Detecta stack, HTMX `2.x`/`4.x`, Python mínimo, `.venv` e idioma dominante |
| `pydev_init_ledger` | Escritura local confinada, idempotente | Crea/actualiza `.fdc-pydev/coverage-ledger.json` con huellas `SHA-256` |
| `pydev_verify_evidence` | Solo lectura, idempotente, local | Verifica citas en disco, *disprove pass*, redacción y token `HMAC-SHA256` |
| `pydev_docs_resolve_and_query` | Solo lectura, idempotente, local | Consulta SQLite `FTS5` e introspecciona el `.venv` en modo aislado |
| `pydev_docs_sync_cache` | Escritura local + red HTTPS en lista blanca | Sincroniza fuentes oficiales con anti-SSRF y *DNS pinning* |
| `pydev_check_cpython_compat` | Solo lectura, idempotente, local | Ejecuta `compile()` real en CPython `3.12`–`3.15` + reglas AST por PEP |
| `pydev_security_by_design_audit` | Solo lectura, idempotente, local | Audita reglas *Secure by Design* enlazadas a CWE/WSTG/ATT&CK |
| `pydev_clean_code_and_lexicon` | Solo lectura, idempotente, local | Detecta código muerto, duplicados AST, deuda PEP 8 y *Spanglish* |
| `pydev_harmony_graph_scan` | Solo lectura, idempotente, local | Valida el grafo cruzado `E1..E5` (HTMX, Flet, Dart, rutas y DTOs) |
| `pydev_preflight_edit` | Solo lectura, idempotente, local | Calcula el radio de impacto entre capas antes de editar |
| `pydev_postflight_verify` | Solo lectura, idempotente, local | Compila, corre *Floor Guard*, `ruff --no-cache`, `pytest` y `check --deploy` |
| `pydev_scaffold_blueprint` | Solo lectura, idempotente, local | Devuelve planos *Secure by Design* para 7 perfiles sin escribir en disco |

---

## Instalación y Uso Rápido

### Ejecución directa con `uvx` (sin instalación previa)
```bash
uvx --from git+https://github.com/fdcprogramer/Masterpython.git Masterpython serve
uvx --from git+https://github.com/fdcprogramer/Masterpython.git Masterpython doctor
uvx --from git+https://github.com/fdcprogramer/Masterpython.git Masterpython check . --json
```

### Instalación global como herramienta CLI / MCP
```bash
uv tool install git+https://github.com/fdcprogramer/Masterpython.git
Masterpython --version
```
Ejecutables incluidos: `Masterpython`, `masterpython`, `fdc-pydev` y `fdc-pydev-mcp`.

### Comandos CLI
- `Masterpython --version`: muestra la versión instalada.
- `Masterpython serve`: inicia el servidor MCP sobre `stdio` limpio (por defecto).
- `Masterpython serve --transport streamable-http --host 127.0.0.1 --port 8000`: transporte HTTP sin estado (`stateless_http=True`, `json_response=True`).
- `Masterpython doctor [--json]`: inspecciona SO, intérpretes CPython `3.12`–`3.15`, taxonomías offline y herramientas locales.
- `Masterpython check <ruta> [--json]`: ejecuta el análisis completo determinista sobre un repositorio.
- `Masterpython sync-docs [--json]`: sincroniza el índice local SQLite `FTS5` desde dominios oficiales HTTPS.

---

## Configuración en Clientes MCP

### Claude Desktop, Cursor, Windsurf, VS Code, Antigravity, JetBrains AI Assistant y Junie
```json
{
  "mcpServers": {
    "Masterpython": {
      "command": "uvx",
      "args": [
        "--from",
        "git+https://github.com/fdcprogramer/Masterpython.git",
        "Masterpython",
        "serve"
      ]
    }
  }
}
```
*(En Junie, guarda este bloque en `~/.junie/mcp/mcp.json` para alcance global o en `.junie/mcp/mcp.json` por proyecto.)*

### OpenCode (`~/.config/opencode/opencode.jsonc`)
```jsonc
{
  "mcp": {
    "servers": {
      "Masterpython": {
        "type": "local",
        "command": [
          "uvx",
          "--from",
          "git+https://github.com/fdcprogramer/Masterpython.git",
          "Masterpython",
          "serve"
        ],
        "disabled": false
      }
    }
  }
}
```

### Kilo Code (`~/.config/kilo/kilo.jsonc`)
```jsonc
{
  "mcp": {
    "Masterpython": {
      "type": "local",
      "command": [
        "uvx",
        "--from",
        "git+https://github.com/fdcprogramer/Masterpython.git",
        "Masterpython",
        "serve"
      ],
      "enabled": true,
      "timeout": 120000
    }
  }
}
```

---

## Desarrollo Local y Pruebas

```bash
git clone https://github.com/fdcprogramer/Masterpython.git
cd Masterpython
uv sync --extra dev
uv run ruff check .
uv run pytest -v
uv run Masterpython check . --json
uv build
```

---

## Seguridad, Privacidad y Licencia

- **Privacidad total:** no envía código fuente ni resultados a servicios externos. Las únicas conexiones salientes opcionales ocurren al invocar `sync-docs` / `pydev_docs_sync_cache`, restringidas a dominios oficiales HTTPS en lista blanca con anti-SSRF y *DNS pinning*.
- **Sin sondeo ofensivo activo:** orientado exclusivamente a ingeniería defensiva y verificación estática/local.
- **Licencia:** distribuido bajo licencia **[MIT](LICENSE)** (`Copyright (c) 2026 FDC (fdcprogramer)`). Los catálogos públicos MITRE CWE, OWASP WSTG y MITRE ATT&CK empaquetados en `src/fdc_pydev_mcp/data/` conservan sus términos originales en [NOTICE](src/fdc_pydev_mcp/data/NOTICE).
