"""API web: acceso con clave, permiso obligatorio, bloqueo de IPs internas (SSRF) e historial."""

import httpx
import pytest
from fastapi.testclient import TestClient

import escaner.web.app as web
from escaner.motor import escanear as escanear_real
from escaner.web.db import Historial

CLAVE = "clave-de-prueba-123"
PAGINA = b"<html><head><title>Demo</title></head><body>Hola</body></html>"


def sitio_simulado(req: httpx.Request) -> httpx.Response:
    if req.url.path == "/":
        return httpx.Response(200, content=PAGINA, headers={"content-type": "text/html"})
    if req.url.path == "/.env":
        return httpx.Response(200, text="A=1\nB=2\n")
    return httpx.Response(404)


@pytest.fixture
def cliente(monkeypatch, tmp_path):
    monkeypatch.setenv("ESCANER_CLAVE", CLAVE)
    monkeypatch.setattr(web, "historial", Historial(str(tmp_path / "historial.sqlite3")))

    async def escanear_simulado(url, alcance, **kw):
        kw.update(transporte=httpx.MockTransport(sitio_simulado), solo_ips_publicas=False, por_segundo=0)
        from escaner.revisiones import ArchivosExpuestos, Cabeceras
        return await escanear_real(url, alcance, [Cabeceras(), ArchivosExpuestos()], **kw)

    monkeypatch.setattr(web, "escanear", escanear_simulado)
    return TestClient(web.app, base_url="https://testserver")


def entrar(c: TestClient):
    assert c.post("/api/entrar", json={"clave": CLAVE}).status_code == 200


def test_todo_pide_sesion(cliente):
    for metodo, ruta in [("get", "/api/escaneos"), ("post", "/api/escaneos"), ("get", "/api/escaneos/1/reporte"),
                         ("delete", "/api/escaneos/1"), ("get", "/api/sesion")]:
        assert getattr(cliente, metodo)(ruta).status_code == 401, ruta


def test_clave_incorrecta(cliente, monkeypatch):
    monkeypatch.setattr(web.asyncio, "sleep", lambda s: _nada())
    r = cliente.post("/api/entrar", json={"clave": "otra-cosa-cualquiera"})
    assert r.status_code == 401
    assert "sesion" not in r.cookies


async def _nada():
    return None


def test_cookie_segura(cliente):
    r = cliente.post("/api/entrar", json={"clave": CLAVE})
    cookie = r.headers["set-cookie"].lower()
    assert "httponly" in cookie and "secure" in cookie and "samesite=strict" in cookie


def test_cookie_falsificada_no_sirve(cliente):
    cliente.cookies.set("sesion", "99999999999.firmafalsa", domain="testserver")
    assert cliente.get("/api/escaneos").status_code == 401


def test_sin_permiso_no_analiza(cliente):
    entrar(cliente)
    r = cliente.post("/api/escaneos", json={"url": "https://sitio.test", "permiso": False})
    assert r.status_code == 400 and "permiso" in r.json()["detail"]


@pytest.mark.parametrize("url", ["http://127.0.0.1/", "http://10.0.0.5/", "http://169.254.169.254/latest/meta-data/",
                                 "http://192.168.1.1/", "http://[::1]/", "http://[::ffff:127.0.0.1]/"])
def test_bloquea_direcciones_internas(cliente, url):
    entrar(cliente)
    r = cliente.post("/api/escaneos", json={"url": url, "permiso": True})
    assert r.status_code == 400, url


@pytest.mark.parametrize("url", ["https://sitio.test:8080/", "https://usuario:clave@sitio.test/", "localhost"])
def test_rechaza_urls_raras(cliente, url):
    entrar(cliente)
    assert cliente.post("/api/escaneos", json={"url": url, "permiso": True}).status_code == 400


def test_analizar_historial_reporte_y_borrar(cliente, monkeypatch):
    async def ok(self, url):
        return None
    monkeypatch.setattr(web.Cliente, "verificar_destino", ok)  # sitio.test no existe en DNS
    entrar(cliente)

    r = cliente.post("/api/escaneos", json={"url": "sitio.test", "permiso": True})
    assert r.status_code == 200, r.text
    nuevo = r.json()
    assert nuevo["conteo"]["Crítica"] == 1  # el .env expuesto

    lista = cliente.get("/api/escaneos").json()
    assert [f["id"] for f in lista] == [nuevo["id"]]
    assert lista[0]["url"] == "https://sitio.test"

    rep = cliente.get(f"/api/escaneos/{nuevo['id']}/reporte")
    assert rep.status_code == 200 and "Archivo .env expuesto" in rep.text
    assert "frame-ancestors 'none'" in rep.headers["content-security-policy"]

    assert cliente.delete(f"/api/escaneos/{nuevo['id']}").status_code == 200
    assert cliente.get("/api/escaneos").json() == []


def test_cabeceras_de_seguridad_propias(cliente):
    r = cliente.get("/api/salud")
    for c in ("strict-transport-security", "x-frame-options", "x-content-type-options", "content-security-policy"):
        assert c in r.headers
