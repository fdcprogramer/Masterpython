"""Semilla FastHTML + HTMX 4.0 sana."""

from fasthtml.common import P, fast_app

app, rt = fast_app(htmx4=True, sess_https_only=True, same_site="lax")


@rt("/perfil")
def perfil(nombre: str):
    return P(nombre)


@rt("/borrar")
def borrar():
    return P("eliminado")
