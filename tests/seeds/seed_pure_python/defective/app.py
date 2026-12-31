"""Semilla Python puro + Flet 1.0+ + MCP defectuosa."""

import subprocess

import flet as ft
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from mcp.server import MCPServer


def cifrar(llave: bytes, nonce: bytes, dato: bytes) -> bytes:
    subprocess.run(["ls"], shell=True, check=False)
    return AESGCM(llave).encrypt(nonce, dato, None)


def main(page):
    print("ruido en stdout")
    page.go("/inicio")
    return ft.ElevatedButton(text="Abrir")


srv = MCPServer("demo", log_level=None, subscriptions=False)
ft.app(main)
