"""Vistas y rutas defectuosas de semilla Django 6.1."""

from django.forms.models import model_to_dict
from django.urls import path


async def obtener_pedido(request, pedido_id, modelo_pedido):
    """Consulta síncrona dentro de async def y model_to_dict sin fields."""
    pedido = modelo_pedido.objects.get(id=pedido_id)
    return model_to_dict(pedido)


urlpatterns = [
    path("pedidos/<int:pedido_id>", obtener_pedido),
]
