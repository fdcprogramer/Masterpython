"""API FastAPI sana con DTO explícito, Depends y fecha UTC."""

from datetime import UTC, datetime
from decimal import Decimal

from fastapi import Depends, FastAPI
from pydantic import BaseModel


class FacturaOut(BaseModel):
    id: int
    total_price: Decimal
    customer_note: str | None = None
    emitida_en: datetime


def usuario_actual() -> int:
    return 1


app = FastAPI()


@app.get("/facturas/{factura_id}", response_model=FacturaOut)
def ver_factura(factura_id: int, user_id: int = Depends(usuario_actual)) -> FacturaOut:
    return FacturaOut(
        id=factura_id,
        total_price=Decimal("10.00"),
        customer_note=None,
        emitida_en=datetime.now(UTC),
    )
