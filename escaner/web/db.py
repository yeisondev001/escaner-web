"""Historial de escaneos. Usa Postgres si hay DATABASE_URL (Vercel + Neon) y SQLite en local."""

import json
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from escaner.modelos import Resultado

ESQUEMA = """
CREATE TABLE IF NOT EXISTS escaneos (
    id {serial} PRIMARY KEY,
    url TEXT NOT NULL,
    creado TEXT NOT NULL,
    duracion REAL NOT NULL,
    peticiones INTEGER NOT NULL,
    peor INTEGER,
    conteo TEXT NOT NULL,
    resultado TEXT NOT NULL
)
"""


class SinBaseDeDatos(RuntimeError):
    """En Vercel no hay disco donde guardar: hace falta conectar Postgres (Neon)."""


class Historial:
    def __init__(self, url_bd: str | None = None):
        if url_bd is None:
            # La integración de Neon en Vercel crea DATABASE_URL (y también POSTGRES_URL).
            url_bd = os.environ.get("DATABASE_URL") or os.environ.get("POSTGRES_URL") or ""
        self.url_bd = url_bd
        self.postgres = self.url_bd.startswith(("postgres://", "postgresql://"))
        self._listo = False

    def _conectar(self):
        if self.postgres:
            import psycopg  # solo hace falta en el servidor

            return psycopg.connect(self.url_bd, autocommit=True)
        if os.environ.get("VERCEL"):
            raise SinBaseDeDatos("Falta conectar la base de datos: en Vercel, Storage → Neon → conectar al proyecto, y volver a publicar.")
        ruta = self.url_bd or str(Path(__file__).resolve().parents[2] / "salidas" / "historial.sqlite3")
        Path(ruta).parent.mkdir(parents=True, exist_ok=True)
        con = sqlite3.connect(ruta)
        con.row_factory = sqlite3.Row
        return con

    def _sql(self, consulta: str) -> str:
        return consulta.replace("?", "%s") if self.postgres else consulta

    def _ejecutar(self, consulta: str, params=(), *, uno=False, todos=False):
        con = self._conectar()
        try:
            if not self._listo:
                con.execute(ESQUEMA.format(serial="SERIAL" if self.postgres else "INTEGER"))
                self._listo = True
            cur = con.execute(self._sql(consulta), params)
            resultado = cur.rowcount
            if uno or todos:
                nombres = [d[0] for d in cur.description]
                filas = [dict(zip(nombres, f)) for f in cur.fetchall()]
                resultado = (filas[0] if filas else None) if uno else filas
            if not self.postgres:
                con.commit()
            return resultado
        finally:
            con.close()

    def guardar(self, r: Resultado) -> int:
        conteo = {s.etiqueta: n for s, n in r.conteo().items()}
        duracion = (r.fin - r.inicio).total_seconds() if r.fin else 0.0
        peor = r.peor()
        fila = self._ejecutar(
            "INSERT INTO escaneos (url, creado, duracion, peticiones, peor, conteo, resultado) "
            "VALUES (?, ?, ?, ?, ?, ?, ?) RETURNING id",
            (r.objetivo, datetime.now(timezone.utc).isoformat(timespec="seconds"), duracion, r.peticiones,
             int(peor) if peor is not None else None, json.dumps(conteo), r.model_dump_json()),
            uno=True)
        return int(fila["id"])

    def listar(self, limite: int = 200) -> list[dict]:
        filas = self._ejecutar(
            "SELECT id, url, creado, duracion, peticiones, peor, conteo FROM escaneos ORDER BY id DESC LIMIT ?",
            (limite,), todos=True)
        for f in filas:
            f["conteo"] = json.loads(f["conteo"])
        return filas

    def obtener(self, id_: int) -> Resultado | None:
        fila = self._ejecutar("SELECT resultado FROM escaneos WHERE id = ?", (id_,), uno=True)
        return Resultado.model_validate_json(fila["resultado"]) if fila else None

    def borrar(self, id_: int) -> bool:
        return self._ejecutar("DELETE FROM escaneos WHERE id = ?", (id_,)) > 0
