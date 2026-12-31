"""Configuración compartida para las pruebas de `fdc-pydev-mcp`."""

from __future__ import annotations

import pytest


@pytest.fixture
def anyio_backend() -> str:
    """Fuerza el respaldo asyncio en pruebas AnyIO (sin depender de trio)."""
    return "asyncio"
