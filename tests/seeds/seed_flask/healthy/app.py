"""Semilla Flask 3.x sana: transacción con rollback, bloqueo y cookie segura."""

from flask import Flask, make_response

app = Flask(__name__)


@app.route("/cobrar")
def cobrar(session, consulta_cuenta):
    try:
        cuenta = consulta_cuenta.with_for_update().one()
        cuenta.saldo -= 10
        session.commit()
    except Exception:
        session.rollback()
        raise
    resp = make_response("ok")
    resp.set_cookie("sesion", "valor", httponly=True, secure=True, samesite="Lax")
    return resp
