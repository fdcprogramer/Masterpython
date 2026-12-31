"""Configuración sana de semilla Django 6.1."""

import os

DEBUG = os.environ.get("DJANGO_DEBUG", "false").lower() == "true"
CSRF_TRUSTED_ORIGINS = ["https://miportal.example"]
