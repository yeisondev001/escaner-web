"""Punto de entrada para Vercel: expone la app FastAPI de escaner/web/app.py."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from escaner.web.app import app  # noqa: E402,F401
