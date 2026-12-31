"""Control sano FastHTML + HTMX 2.x (sin falsos positivos de :inherited)."""

from fasthtml.common import P, fast_app

app, rt = fast_app(htmx4=False, sess_https_only=True, same_site="lax")


@rt("/perfil")
def perfil(nombre: str):
    return P(nombre)
