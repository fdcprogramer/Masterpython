"""Semilla Python puro + Flet 1.0+ + MCP sana."""

import flet as ft
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from mcp.server import MCPServer


def cifrar(llave: bytes, nonce: bytes, dato: bytes) -> bytes:
    aad = b"usuarios.secreto"
    return AESGCM(llave).encrypt(nonce, dato, aad)


async def main(page):
    await page.push_route("/inicio")
    return ft.Button(content=ft.Text("Abrir"))


srv = MCPServer("demo", log_level=None, subscriptions=False)
ft.run(main)
