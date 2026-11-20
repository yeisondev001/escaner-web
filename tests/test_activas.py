"""Revisiones activas contra un laboratorio simulado (no se envía nada a la red)."""

import html
from urllib.parse import parse_qs

import httpx
import pytest

from escaner.alcance import Alcance
from escaner.modelos import Severidad
from escaner.motor import escanear
from escaner.revisiones import ACTIVAS, TODAS
from escaner.revisiones.activas import es_local

PAGINA = b'<html><body><a href="/buscar?q=hola">buscar</a><a href="/ir?next=/inicio">ir</a><a href="/item?id=1">item</a></body></html>'
HTML = {"content-type": "text/html"}


def laboratorio(vulnerable: bool):
    def responder(req: httpx.Request) -> httpx.Response:
        ruta, q = req.url.path, {k: v[0] for k, v in parse_qs(req.url.query.decode()).items()}
        if ruta == "/":
            return httpx.Response(200, content=PAGINA, headers=HTML)
        if ruta == "/buscar":
            valor = q.get("q", "")
            valor = valor if vulnerable else html.escape(valor)
            return httpx.Response(200, content=f"<p>Resultados para {valor}</p>".encode(), headers=HTML)
        if ruta == "/item":
            if vulnerable and "'" in q.get("id", ""):
                return httpx.Response(500, content=b'{"error":"SQLITE_ERROR: near \\"x\\": syntax error"}')
            return httpx.Response(200, content=b"<p>item</p>", headers=HTML)
        if ruta == "/ir":
            if vulnerable:
                return httpx.Response(302, headers={"location": q.get("next", "/")})
            destino = q.get("next", "/")
            return httpx.Response(302, headers={"location": destino if destino.startswith("/") else "/"})
        return httpx.Response(404)
    return httpx.MockTransport(responder)


async def correr(host: str, vulnerable: bool):
    return await escanear(f"http://{host}/", Alcance([host]), ACTIVAS, max_paginas=10, por_segundo=1000, transporte=laboratorio(vulnerable))


async def test_detecta_xss_sqli_y_redireccion():
    r = await correr("localhost", True)
    por_rev = {h.revision: h for h in r.hallazgos}
    assert set(por_rev) == {"xss", "sqli", "redireccion"}, r.errores
    assert por_rev["sqli"].severidad == Severidad.CRITICA
    assert por_rev["xss"].severidad == Severidad.ALTA
    assert "«q»" in por_rev["xss"].titulo and "«id»" in por_rev["sqli"].titulo and "«next»" in por_rev["redireccion"].titulo


async def test_sitio_seguro_sin_hallazgos():
    r = await correr("localhost", False)
    assert r.hallazgos == [] and r.errores == []


@pytest.mark.parametrize("host", ["sitio-real.com", "8.8.8.8"])
async def test_se_niega_fuera_de_un_laboratorio_local(host):
    r = await correr(host, True)
    assert r.hallazgos == []
    assert len(r.errores) == 3 and all("laboratorio local" in e for e in r.errores)


def test_es_local():
    assert all(es_local(h) for h in ("localhost", "127.0.0.1", "192.168.1.5", "10.0.0.2", "::1", "juice.localhost"))
    assert not any(es_local(h) for h in ("ejemplo.com", "8.8.8.8", "localhost.ejemplo.com"))


def test_las_activas_no_corren_por_defecto():
    assert not {r.id for r in ACTIVAS} & {r.id for r in TODAS}
    assert all(r.tipo == "activa" for r in ACTIVAS)
