"""Semilla FastHTML + HTMX 4.0 defectuosa."""

from fasthtml.common import NotStr, fast_app

app, rt = fast_app(htmx4=True, sess_https_only=False)


@rt("/perfil")
def perfil(nombre: str):
    return NotStr(f"<p>{nombre}</p>")
