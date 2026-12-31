"""Semilla Flask 3.x defectuosa: estado global, commit sin rollback, cookie y saldo."""

from flask import Flask, make_response

app = Flask(__name__)
cache_saldos = {}


@app.route("/cobrar")
def cobrar(session, cuenta):
    cuenta.saldo -= 10
    session.commit()
    resp = make_response("ok")
    resp.set_cookie("sesion", "valor")
    return resp
