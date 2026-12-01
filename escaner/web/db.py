"""Historial de escaneos en Turso, Postgres o SQLite local (ver la explicación abajo)."""

- Turso (SQLite en la nube) si hay TURSO_DATABASE_URL y TURSO_AUTH_TOKEN: es lo que usa Vercel.
- Postgres si hay DATABASE_URL (por ejemplo, Neon).
- SQLite en un archivo local en cualquier otro caso (para trabajar en la PC).

Turso se usa por su API HTTP (sin librerías nativas), con el mismo SQL que SQLite."""

import base64
import json
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

import httpx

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
    """En Vercel no hay disco donde guardar: hace falta una base en la nube (Turso)."""


class Historial:
    def __init__(self, url_bd: str | None = None, token: str | None = None,
                 transporte: httpx.BaseTransport | None = None):
        if url_bd is None:
            url_bd = (os.environ.get("TURSO_DATABASE_URL") or os.environ.get("DATABASE_URL")
                      or os.environ.get("POSTGRES_URL") or "")
            token = token or os.environ.get("TURSO_AUTH_TOKEN")
        self.url_bd = url_bd
        self.token = token
        if url_bd.startswith(("postgres://", "postgresql://")):
            self.tipo = "postgres"
        elif url_bd.startswith(("libsql://", "https://")):
            self.tipo = "turso"
            self._turso_url = "https://" + url_bd.split("://", 1)[1].rstrip("/") + "/v2/pipeline"
            self._http = httpx.Client(timeout=20, transport=transporte)
        else:
            self.tipo = "sqlite"
        self._listo = False

    # ------------------------------------------------------------------ Postgres y SQLite local
    def _conectar(self):
        if self.tipo == "postgres":
            import psycopg  # solo hace falta si se usa Postgres

            return psycopg.connect(self.url_bd, autocommit=True)
        if os.environ.get("VERCEL"):
            raise SinBaseDeDatos("Falta conectar la base de datos: agrega TURSO_DATABASE_URL y TURSO_AUTH_TOKEN "
                                 "en las variables del proyecto en Vercel y vuelve a publicar.")
        ruta = self.url_bd or str(Path(__file__).resolve().parents[2] / "salidas" / "historial.sqlite3")
        Path(ruta).parent.mkdir(parents=True, exist_ok=True)
        return sqlite3.connect(ruta)

    def _ejecutar(self, consulta: str, params=(), *, uno=False, todos=False):
        if self.tipo == "turso":
            return self._turso(consulta, params, uno, todos)
        con = self._conectar()
        try:
            if not self._listo:
                con.execute(ESQUEMA.format(serial="SERIAL" if self.tipo == "postgres" else "INTEGER"))
                self._listo = True
            sql = consulta.replace("?", "%s") if self.tipo == "postgres" else consulta
            cur = con.execute(sql, params)
            resultado = cur.rowcount
            if uno or todos:
                nombres = [d[0] for d in cur.description]
                filas = [dict(zip(nombres, f)) for f in cur.fetchall()]
                resultado = (filas[0] if filas else None) if uno else filas
            if self.tipo == "sqlite":
                con.commit()
            return resultado
        finally:
            con.close()

    # ------------------------------------------------------------------ Turso (API HTTP "pipeline")
    def _turso(self, consulta: str, params, uno: bool, todos: bool):
        sentencias = [] if self._listo else [{"sql": ESQUEMA.format(serial="INTEGER")}]
        sentencias.append({"sql": consulta, "args": [_a_turso(p) for p in params]})
        cuerpo = {"requests": [{"type": "execute", "stmt": s} for s in sentencias] + [{"type": "close"}]}
        r = self._http.post(self._turso_url, json=cuerpo, headers={"Authorization": f"Bearer {self.token}"})
        if r.status_code in (401, 403):
            raise SinBaseDeDatos("Turso rechazó el token (TURSO_AUTH_TOKEN). Genera uno nuevo y actualízalo en Vercel.")
        r.raise_for_status()
        resultados = r.json()["results"]
        for res in resultados:
            if res.get("type") == "error":
                raise RuntimeError(f"Turso: {res['error'].get('message')}")
        self._listo = True
        final = resultados[len(sentencias) - 1]["response"]["result"]
        if not (uno or todos):
            return final["affected_row_count"]
        columnas = [c["name"] for c in final["cols"]]
        filas = [dict(zip(columnas, (_de_turso(v) for v in fila))) for fila in final["rows"]]
        return (filas[0] if filas else None) if uno else filas

    # ------------------------------------------------------------------ operaciones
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


def _a_turso(v) -> dict:
    if v is None:
        return {"type": "null"}
    if isinstance(v, bool | int):
        return {"type": "integer", "value": str(int(v))}
    if isinstance(v, float):
        return {"type": "float", "value": v}
    return {"type": "text", "value": str(v)}


def _de_turso(v: dict):
    tipo = v.get("type")
    if tipo == "null":
        return None
    if tipo == "integer":
        return int(v["value"])
    if tipo == "float":
        return float(v["value"])
    if tipo == "blob":
        return base64.b64decode(v["base64"])
    return v.get("value")
