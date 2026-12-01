"""API web del escáner (FastAPI). En Vercel corre como función; en local con `uvicorn escaner.web.app:app`.

Acceso con una sola clave (variable ESCANER_CLAVE). Cada análisis exige confirmar el permiso
y solo se aceptan sitios con IP pública en los puertos 80/443 (protección contra SSRF)."""

import asyncio
import hashlib
import hmac
import os
import time
from pathlib import Path
from urllib.parse import urlsplit

from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel

from escaner import reportes
from escaner.alcance import Alcance, FueraDeAlcance
from escaner.cliente import Cliente
from escaner.motor import escanear
from escaner.revisiones import HOSTS_FIREBASE
from escaner.web.db import Historial, SinBaseDeDatos

MAX_PAGINAS = int(os.environ.get("ESCANER_MAX_PAGINAS", "15"))
LIMITE_SEGUNDOS = int(os.environ.get("ESCANER_LIMITE_SEGUNDOS", "240"))
DURACION_SESION = 7 * 24 * 3600
COOKIE = "sesion"
PUBLICO = Path(__file__).resolve().parents[2] / "public"

CABECERAS = {
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Cache-Control": "no-store",
}
CSP_API = "default-src 'none'; frame-ancestors 'none'"
# La misma política está en vercel.json para la página que sirve Vercel.
CSP_PAGINA = ("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; "
              "base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
# El reporte trae su CSS dentro del HTML.
CSP_REPORTE = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

app = FastAPI(title="escaner-web", docs_url=None, redoc_url=None, openapi_url=None)
historial = Historial()


@app.exception_handler(SinBaseDeDatos)
async def sin_base_de_datos(request: Request, error: SinBaseDeDatos):
    return JSONResponse({"detail": str(error)}, status_code=503)


@app.middleware("http")
async def cabeceras_seguridad(request: Request, call_next):
    respuesta = await call_next(request)
    for k, v in CABECERAS.items():
        respuesta.headers.setdefault(k, v)
    csp = CSP_API if request.url.path.startswith("/api/") else CSP_PAGINA
    respuesta.headers.setdefault("Content-Security-Policy", csp)
    return respuesta


# ------------------------------------------------------------------ sesión
def _clave() -> str:
    clave = os.environ.get("ESCANER_CLAVE", "")
    if len(clave) < 12:
        raise HTTPException(503, "Falta configurar ESCANER_CLAVE (mínimo 12 caracteres) en el servidor.")
    return clave


def _firma(texto: str) -> str:
    secreto = os.environ.get("ESCANER_SECRETO") or hashlib.sha256(("sesion:" + _clave()).encode()).hexdigest()
    return hmac.new(secreto.encode(), texto.encode(), hashlib.sha256).hexdigest()


def _token_nuevo() -> str:
    vence = str(int(time.time()) + DURACION_SESION)
    return f"{vence}.{_firma(vence)}"


def requiere_sesion(request: Request) -> None:
    token = request.cookies.get(COOKIE, "")
    vence, _, firma = token.partition(".")
    if not (vence.isdigit() and int(vence) > time.time() and hmac.compare_digest(firma, _firma(vence))):
        raise HTTPException(401, "Inicia sesión.")


class Entrada(BaseModel):
    clave: str


@app.post("/api/entrar")
async def entrar(datos: Entrada, response: Response):
    if not hmac.compare_digest(datos.clave.encode(), _clave().encode()):
        await asyncio.sleep(1.5)  # frena los intentos de adivinar la clave
        raise HTTPException(401, "Clave incorrecta.")
    response.set_cookie(COOKIE, _token_nuevo(), max_age=DURACION_SESION, httponly=True, secure=True, samesite="strict", path="/")
    return {"ok": True}


@app.post("/api/salir")
async def salir(response: Response):
    response.delete_cookie(COOKIE, path="/")
    return {"ok": True}


@app.get("/api/sesion", dependencies=[Depends(requiere_sesion)])
async def sesion():
    return {"ok": True, "max_paginas": MAX_PAGINAS}


@app.get("/api/salud")
async def salud():
    return {"ok": True}


# ------------------------------------------------------------------ escaneos
class Pedido(BaseModel):
    url: str
    permiso: bool = False
    firebase: bool = False


def _normalizar(url: str) -> str:
    url = url.strip()
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    p = urlsplit(url)
    if not p.hostname or "." not in p.hostname:
        raise HTTPException(400, "Escribe una dirección válida, por ejemplo https://misitio.com")
    if p.port not in (None, 80, 443):
        raise HTTPException(400, "Solo se analizan sitios en los puertos normales (80 y 443).")
    if p.username or p.password:
        raise HTTPException(400, "La dirección no puede incluir usuario o contraseña.")
    return url


@app.post("/api/escaneos", dependencies=[Depends(requiere_sesion)])
async def nuevo_escaneo(pedido: Pedido):
    if not pedido.permiso:
        raise HTTPException(400, "Confirma que el sitio es tuyo o que tienes permiso escrito para analizarlo.")
    url = _normalizar(pedido.url)
    alcance = Alcance.desde_url(url, HOSTS_FIREBASE if pedido.firebase else [])

    async with Cliente(alcance, solo_ips_publicas=True) as previo:
        try:
            await previo.verificar_destino(url)
        except FueraDeAlcance as e:
            raise HTTPException(400, str(e))

    try:
        resultado = await asyncio.wait_for(
            escanear(url, alcance, por_segundo=5, max_paginas=MAX_PAGINAS, solo_ips_publicas=True),
            timeout=LIMITE_SEGUNDOS)
    except asyncio.TimeoutError:
        raise HTTPException(504, f"El análisis pasó de {LIMITE_SEGUNDOS} segundos y se canceló. Prueba de nuevo más tarde.")
    if not resultado.hallazgos and resultado.errores and resultado.peticiones <= 1:
        raise HTTPException(502, resultado.errores[0])

    id_ = await asyncio.to_thread(historial.guardar, resultado)
    return {"id": id_, "conteo": {s.etiqueta: n for s, n in resultado.conteo().items()},
            "hallazgos": len(resultado.hallazgos), "paginas": len(resultado.mapa.paginas) if resultado.mapa else 1}


@app.get("/api/escaneos", dependencies=[Depends(requiere_sesion)])
async def lista():
    return await asyncio.to_thread(historial.listar)


@app.get("/api/escaneos/{id_}", dependencies=[Depends(requiere_sesion)])
async def detalle(id_: int):
    r = await asyncio.to_thread(historial.obtener, id_)
    if not r:
        raise HTTPException(404, "No existe ese análisis.")
    return JSONResponse(r.model_dump(mode="json"))


@app.get("/api/escaneos/{id_}/reporte", dependencies=[Depends(requiere_sesion)])
async def reporte(id_: int):
    r = await asyncio.to_thread(historial.obtener, id_)
    if not r:
        raise HTTPException(404, "No existe ese análisis.")
    return HTMLResponse(reportes.html_texto(r), headers={"Content-Security-Policy": CSP_REPORTE})


@app.delete("/api/escaneos/{id_}", dependencies=[Depends(requiere_sesion)])
async def borrar(id_: int):
    if not await asyncio.to_thread(historial.borrar, id_):
        raise HTTPException(404, "No existe ese análisis.")
    return {"ok": True}


# En local, FastAPI sirve también la página. En Vercel la sirve la carpeta public/.
if PUBLICO.is_dir() and not os.environ.get("VERCEL"):
    from fastapi.staticfiles import StaticFiles

    app.mount("/", StaticFiles(directory=PUBLICO, html=True), name="publico")
