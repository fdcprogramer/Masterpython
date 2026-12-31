"""DTO defectuoso con precisión float monetaria."""

from pydantic import BaseModel


class FacturaOut(BaseModel):
    total_price: float
    customer_note: str | None = None
