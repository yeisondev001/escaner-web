"""Historial: SQLite local y Turso (con un servidor Turso simulado que guarda en SQLite en memoria)."""

import json
import sqlite3
from datetime import datetime, timedelta, timezone

import httpx
import pytest

from escaner.modelos import Hallazgo, Resultado, Severidad
from escaner.web.db import Historial, SinBaseDeDatos

TOKEN = "token-de-prueba"


def turso_simulado():
    """Implementa lo que usa Historial de la API /v2/pipeline de Turso."""
    bd = sqlite3.connect(":memory:")
    pedidos = []

    def valor(a):
        return {"null": None, "integer": lambda: int(a["value"]), "float": lambda: float(a["value"]),
                "text": lambda: a["value"]}[a["type"]]() if a["type"] != "null" else None

    def a_turso(v):
        if v is None:
            return {"type": "null"}
        if isinstance(v, int):
            return {"type": "integer", "value": str(v)}
        if isinstance(v, float):
            return {"type": "float", "value": v}
        return {"type": "text", "value": v}

    def responder(req: httpx.Request) -> httpx.Response:
        pedidos.append(req)
        if req.headers.get("authorization") != f"Bearer {TOKEN}":
            return httpx.Response(401, json={"error": "unauthorized"})
        assert req.url.path == "/v2/pipeline"
        resultados = []
        for p in json.loads(req.content)["requests"]:
            if p["type"] == "close":
                resultados.append({"type": "ok", "response": {"type": "close"}})
                continue
            st = p["stmt"]
            try:
                cur = bd.execute(st["sql"], [valor(a) for a in st.get("args", [])])
                filas = cur.fetchall()
                bd.commit()
            except sqlite3.Error as e:
                resultados.append({"type": "error", "error": {"message": str(e)}})
                continue
            cols = [{"name": d[0]} for d in (cur.description or [])]
            resultados.append({"type": "ok", "response": {"type": "execute", "result": {
                "cols": cols, "rows": [[a_turso(v) for v in f] for f in filas],
                "affected_row_count": cur.rowcount if cur.rowcount >= 0 else 0}}})
        return httpx.Response(200, json={"results": resultados})

    return httpx.MockTransport(responder), pedidos


def resultado(url="https://sitio.test/"):
    inicio = datetime.now(timezone.utc)
    return Resultado(objetivo=url, inicio=inicio, fin=inicio + timedelta(seconds=3), peticiones=12, hallazgos=[
        Hallazgo(revision="archivos", titulo="Archivo .env expuesto", severidad=Severidad.CRITICA, url=url + ".env",
                 descripcion="d", recomendacion="r"),
        Hallazgo(revision="cabeceras", titulo="Falta HSTS", severidad=Severidad.MEDIA, url=url,
                 descripcion="d", recomendacion="r")])


def probar_ciclo(h: Historial):
    id1 = h.guardar(resultado("https://uno.test/"))
    id2 = h.guardar(resultado("https://dos.test/"))
    lista = h.listar()
    assert [f["id"] for f in lista] == [id2, id1]            # el más nuevo primero
    assert lista[0]["conteo"]["Crítica"] == 1 and lista[0]["conteo"]["Media"] == 1
    assert lista[0]["peor"] == int(Severidad.CRITICA)
    completo = h.obtener(id1)
    assert completo.objetivo == "https://uno.test/" and len(completo.hallazgos) == 2
    assert h.obtener(9999) is None
    assert h.borrar(id1) is True and h.borrar(id1) is False
    assert [f["id"] for f in h.listar()] == [id2]


def test_sqlite_local(tmp_path):
    probar_ciclo(Historial(str(tmp_path / "h.sqlite3")))


def test_turso():
    transporte, pedidos = turso_simulado()
    h = Historial("libsql://escaner-yeison.turso.io", TOKEN, transporte)
    assert h.tipo == "turso"
    probar_ciclo(h)
    assert all(str(p.url) == "https://escaner-yeison.turso.io/v2/pipeline" for p in pedidos)


def test_turso_token_malo():
    transporte, _ = turso_simulado()
    h = Historial("libsql://escaner-yeison.turso.io", "otro-token", transporte)
    with pytest.raises(SinBaseDeDatos, match="token"):
        h.listar()


def test_en_vercel_sin_base_avisa(monkeypatch):
    for v in ("TURSO_DATABASE_URL", "TURSO_AUTH_TOKEN", "DATABASE_URL", "POSTGRES_URL"):
        monkeypatch.delenv(v, raising=False)
    monkeypatch.setenv("VERCEL", "1")
    with pytest.raises(SinBaseDeDatos, match="TURSO_DATABASE_URL"):
        Historial().listar()


def test_toma_turso_de_las_variables(monkeypatch):
    monkeypatch.setenv("TURSO_DATABASE_URL", "libsql://algo.turso.io")
    monkeypatch.setenv("TURSO_AUTH_TOKEN", "x")
    h = Historial()
    assert h.tipo == "turso" and h.token == "x"
