"""API FastAPI defectuosa con exposición ORM, BOLA y DCR falso."""

from datetime import datetime

from fastapi import FastAPI

app = FastAPI()


@app.get("/facturas/{factura_id}")
def ver_factura(factura_id: int, db=None):
    marca = datetime.utcnow()
    del marca
    return db.query(factura_id)


@app.post("/oauth/register")
def registrar_oauth():
    return {"ok": True}
