"""Vistas y rutas sanas de semilla Django 6.1."""

from django.forms.models import model_to_dict
from django.urls import path


async def obtener_pedido(request, pedido_id, modelo_pedido):
    """Consulta asíncrona y lista blanca de campos."""
    pedido = await modelo_pedido.objects.aget(id=pedido_id, owner_id=request.user.id)
    return model_to_dict(pedido, fields=["id", "estado"])


urlpatterns = [
    path("pedidos/<int:pedido_id>", obtener_pedido),
]
