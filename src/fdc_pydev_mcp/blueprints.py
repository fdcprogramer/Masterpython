"""Planos arquitectónicos *Secure by Design* (sin escritura silenciosa en disco)."""

from __future__ import annotations

from typing import Any

BLUEPRINTS: dict[str, dict[str, Any]] = {
    "django": {
        "stack": "Django 6.1 + HTMX 4.0",
        "tree": [
            "pyproject.toml",
            "manage.py",
            "config/settings/base.py",
            "config/settings/production.py",
            "config/urls.py",
            "apps/dominio/models.py",
            "apps/dominio/serializers.py",
            "apps/dominio/views.py",
            "templates/base.html",
            "tests/test_seguridad.py",
        ],
        "contracts": {
            "E1": "Modelos con restricciones explícitas, índices y select_for_update() en mutaciones.",
            "E2": "Serializers con tupla fields explícita (prohibido '__all__').",
            "E3": "Vistas async con métodos aget/afirst o sync_to_async.",
            "E4": "DEBUG=False por defecto, CSRF_TRUSTED_ORIGINS con https:// y cero {% csrf_token %} externo.",
            "E5": "HTMX 4.0 con hx-headers:inherited y escape estricto en respuestas 4xx/5xx.",
        },
        "startup_guards": [
            "Abortar arranque si DEBUG=True en entorno de producción.",
            "Abortar arranque si SECRET_KEY falta o tiene menos de 32 bytes de entropía.",
            "Ejecutar manage.py check --deploy antes de publicar.",
        ],
    },
    "fastapi": {
        "stack": "FastAPI 0.115+ + Pydantic V2 + Flutter/Dart",
        "tree": [
            "pyproject.toml",
            "src/api/main.py",
            "src/api/config.py",
            "src/api/modelos.py",
            "src/api/esquemas.py",
            "src/api/dependencias.py",
            "src/api/rutas/pedidos.py",
            "tests/test_rutas.py",
        ],
        "contracts": {
            "E1": "Modelos SQLAlchemy 2.1 con transacciones atómicas y bloqueo pesimista.",
            "E2": "DTOs Pydantic V2 con ConfigDict(extra='forbid') y Decimal para dinero.",
            "E3": "Toda ruta declara response_model explícito y lifespan async.",
            "E4": "Cadena Depends() de autenticación, filtro owner_id/tenant_id y CORS sin comodín.",
            "E5": "Modelos Dart alineados en nulabilidad (T?), snake_case y fechas ISO-8601 UTC.",
        },
        "startup_guards": [
            "Bloquear allow_origins=['*'] con allow_credentials=True.",
            "Exigir verificación de emisor, audiencia y expiración en tokens JWT.",
        ],
    },
    "flask": {
        "stack": "Flask 3.x + SQLAlchemy 2.1",
        "tree": [
            "pyproject.toml",
            "src/app/__init__.py",
            "src/app/modelos.py",
            "src/app/esquemas.py",
            "src/app/rutas.py",
            "tests/test_rutas.py",
        ],
        "contracts": {
            "E1": "Sin estado mutable global multi-worker; commit() siempre acompañado de rollback().",
            "E2": "Validación de entrada y salida con Pydantic V2.",
            "E3": "Blueprints con app_context/request_context explícitos.",
            "E4": "Cookies con httponly=True, secure=True y samesite='Lax'.",
            "E5": "Plantillas Jinja2 con autoescape activo.",
        },
        "startup_guards": [
            "Verificar que SECRET_KEY provenga de entorno seguro.",
            "Comprobar flags HttpOnly/Secure/SameSite en cookies de sesión.",
        ],
    },
    "fasthtml": {
        "stack": "FastHTML 0.15+ + HTMX 4.0",
        "tree": [
            "pyproject.toml",
            "src/web/app.py",
            "src/web/componentes.py",
            "src/web/rutas.py",
            "tests/test_web.py",
        ],
        "contracts": {
            "E1": "Persistencia parametrizada sin SQL interpolado.",
            "E2": "Validación tipada de formularios.",
            "E3": "fast_app(htmx4=True, sess_https_only=True, same_site='lax').",
            "E4": "Protección CSRF y verificación Origin/Sec-Fetch-Site en mutaciones.",
            "E5": "Prohibir NotStr con entradas dinámicas; usar hx-headers:inherited.",
        },
        "startup_guards": [
            "Rechazar sess_https_only=False fuera de desarrollo local.",
        ],
    },
    "flet": {
        "stack": "Flet 1.0+ multiplataforma",
        "tree": [
            "pyproject.toml",
            "src/interfaz/main.py",
            "src/interfaz/vistas.py",
            "src/interfaz/cliente_api.py",
            "tests/test_interfaz.py",
        ],
        "contracts": {
            "E1": "Sin subprocess ni multiprocessing en destinos móviles (APK/AAB/IPA).",
            "E2": "Esquemas Pydantic V2 para respuestas HTTP.",
            "E3": "Arranque con ft.run(main) / ft.run_async(main) y await page.push_route().",
            "E4": "Tokens almacenados con ft.SharedPreferences seguro y HTTPS estricto.",
            "E5": "Controles Flet 1.0+ (ft.Button(content=...), ft.Colors, ft.Icons).",
        },
        "startup_guards": [
            "Bloquear uso de ft.app() eliminado en Flet 1.0+.",
        ],
    },
    "mcp": {
        "stack": "Servidor MCP 2026-07-28 (mcp >= 2.4.1)",
        "tree": [
            "pyproject.toml",
            "src/servidor_mcp/__init__.py",
            "src/servidor_mcp/models.py",
            "src/servidor_mcp/server.py",
            "src/servidor_mcp/cli.py",
            "tests/test_protocolo.py",
        ],
        "contracts": {
            "E1": "Rutas confinadas sin symlinks y subprocesos con shell=False.",
            "E2": "StrictModel (extra='forbid', allow_inf_nan=False) + inputSchema estricto.",
            "E3": "MCPServer(log_level=None, subscriptions=False) y salida bajo 4 MiB.",
            "E4": "Redacción de secretos antes de serializar y cero print() a stdout.",
            "E5": "ToolAnnotations exactas, structured_output=True y resultType='complete'.",
        },
        "startup_guards": [
            "Aplicar enforce_strict_tool_schemas(mcp) tras registrar todas las herramientas.",
            "Validar esquemas con Draft202012Validator.",
        ],
    },
    "pure_python": {
        "stack": "Python puro 3.12-3.15 (CLI / librería)",
        "tree": [
            "pyproject.toml",
            "CONSTRAINTS.md",
            "src/paquete/__init__.py",
            "src/paquete/nucleo.py",
            "src/paquete/cli.py",
            "tests/test_nucleo.py",
        ],
        "contracts": {
            "E1": "Cifrado AEAD AES-256-GCM con AAD obligatorio cuando se protejan datos.",
            "E2": "Contratos tipados con dataclasses o Pydantic V2.",
            "E3": "Lectura/escritura con encoding='utf-8' explícito para compatibilidad <3.15.",
            "E4": "Sin eval/exec/pickle ni credenciales en código.",
            "E5": "Un único idioma de negocio en módulos, funciones y pruebas.",
        },
        "startup_guards": [
            "Compilar en el binario CPython mínimo de requires-python.",
            "Ejecutar ruff check --no-cache y pytest -p no:cacheprovider.",
        ],
    },
}


def get_scaffold_blueprint(profile_name: str) -> dict[str, Any]:
    """Devuelve el plano arquitectónico verificado sin crear archivos en disco."""
    key = (profile_name or "").strip().lower()
    blueprint = BLUEPRINTS.get(key)
    if blueprint is None:
        return {
            "status": "invalid",
            "profile": key,
            "supported_profiles": sorted(BLUEPRINTS),
            "reason": f"Perfil '{profile_name}' no reconocido.",
        }
    return {
        "status": "ok",
        "profile": key,
        "supported_profiles": sorted(BLUEPRINTS),
        **blueprint,
    }
