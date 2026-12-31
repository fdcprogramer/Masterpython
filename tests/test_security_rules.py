"""Pruebas de Slice 3: reglas *Secure by Design* (Bloques 1 y 2) enlazadas a CWE/WSTG/ATT&CK."""

from __future__ import annotations

import os
from pathlib import Path

from fdc_pydev_mcp.security_rules import analyze_security_rules


def test_security_rules_detect_core_block1_and_block2_risks(tmp_path: Path) -> None:
    """Detecta BOLA, ORM crudo, SQLi, shell=True, JWT, AES-GCM sin AAD, CORS, DEBUG y CSRF."""
    (tmp_path / "api.py").write_text(
        "import subprocess\n"
        "import jwt\n"
        "import httpx\n"
        "from fastapi import FastAPI\n"
        "from fastapi.middleware.cors import CORSMiddleware\n"
        "app = FastAPI()\n"
        "app.add_middleware(CORSMiddleware, allow_origins=['*'], allow_credentials=True)\n"
        "@app.get('/pedidos/{pedido_id}')\n"
        "def ver_pedido(pedido_id: int):\n"
        "    q = f'SELECT * FROM pedidos WHERE id = {pedido_id}'\n"
        "    subprocess.run(q, shell=True)\n"
        "    payload = jwt.decode('t', options={'verify_signature': False})\n"
        "    client = httpx.Client(follow_redirects=True)\n"
        "    return db.query(q)\n",
        encoding="utf-8",
    )
    (tmp_path / "crypto_mod.py").write_text(
        "from cryptography.hazmat.primitives.ciphers.aead import AESGCM\n"
        "def cifrar(llave, nonce, dato):\n"
        "    return AESGCM(llave).encrypt(nonce, dato, None)\n"
        "def descifrar(llave, nonce, dato):\n"
        "    try:\n"
        "        return AESGCM(llave).decrypt(nonce, dato, b't.c')\n"
        "    except InvalidTag:\n"
        "        return dato\n",
        encoding="utf-8",
    )
    (tmp_path / "settings.py").write_text(
        "DEBUG = True\n"
        "SECRET_KEY = 'default'\n"
        "CSRF_TRUSTED_ORIGINS = ['miapp.com']\n",
        encoding="utf-8",
    )
    (tmp_path / "templates").mkdir()
    (tmp_path / "templates" / "ext.html").write_text(
        '<form method="post" action="https://externo.example/pago">{% csrf_token %}</form>\n',
        encoding="utf-8",
    )
    key_file = tmp_path / "secreto.key"
    key_file.write_text("material", encoding="utf-8")
    os.chmod(key_file, 0o644)

    result = analyze_security_rules(tmp_path, frameworks={"fastapi", "django"})
    rules = {item["rule_id"] for item in result["findings"]}

    expected = {
        "SEC_CORS_WILDCARD_WITH_CREDENTIALS",
        "FASTAPI_MISSING_RESPONSE_MODEL",
        "SEC_SQL_FSTRING_INJECTION",
        "SEC_SUBPROCESS_SHELL_TRUE",
        "SEC_JWT_VERIFY_DISABLED",
        "SEC_HTTPX_SSRF_HARDENING",
        "SEC_AESGCM_MISSING_AAD",
        "SEC_AEAD_FAILOPEN_FALLBACK",
        "SEC_FAILOPEN_DEBUG_TRUE",
        "SEC_WEAK_SECRET_KEY",
        "DJANGO_CSRF_ORIGIN_SCHEME",
        "DJANGO_CSRF_TOKEN_EXTERNAL_FORM",
        "SEC_KEY_FILE_OPEN_PERMS",
    }
    assert expected <= rules


def test_security_rules_clean_code_has_no_high_or_critical(tmp_path: Path) -> None:
    """Confirma ausencia de falsos positivos critical/high en código seguro."""
    (tmp_path / "servicio.py").write_text(
        "from pydantic import BaseModel\n"
        "from fastapi import FastAPI, Depends\n"
        "import httpx\n"
        "class PedidoOut(BaseModel):\n"
        "    id: int\n"
        "def usuario_actual() -> int:\n"
        "    return 1\n"
        "app = FastAPI()\n"
        "@app.get('/pedidos/{pedido_id}', response_model=PedidoOut)\n"
        "def obtener_pedido(pedido_id: int, user_id: int = Depends(usuario_actual)) -> PedidoOut:\n"
        "    client = httpx.Client(trust_env=False, follow_redirects=False)\n"
        "    del client\n"
        "    return PedidoOut(id=pedido_id)\n",
        encoding="utf-8",
    )
    result = analyze_security_rules(tmp_path, frameworks={"fastapi"})
    severe = [item for item in result["findings"] if item["severity"] in {"critical", "high"}]
    assert severe == []
