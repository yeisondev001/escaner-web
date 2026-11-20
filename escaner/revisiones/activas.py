"""Revisiones activas: envían pruebas de ataque inofensivas (solo GET) a los parámetros del sitio.

Por regla del proyecto solo corren contra laboratorios locales (OWASP Juice Shop, DVWA, etc.):
si el objetivo no es localhost o una IP privada, se niegan a ejecutarse."""

import ipaddress
import re
import secrets
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from escaner.modelos import Hallazgo, Mapa, Severidad
from escaner.revisiones.base import Revision, Sitio

MAX_OBJETIVOS = 40  # parámetros a probar por revisión; limita las peticiones enviadas
REF_XSS = "https://owasp.org/www-community/attacks/xss/"
REF_SQLI = "https://owasp.org/www-community/attacks/SQL_Injection"
REF_REDIR = "https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html"


class ObjetivoNoLocal(Exception):
    """Una revisión activa se negó a correr contra un sitio que no es un laboratorio local."""


def es_local(host: str) -> bool:
    host = host.lower().rstrip(".")
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        ip = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return False
    return ip.is_loopback or ip.is_private


def exigir_laboratorio(sitio: Sitio) -> None:
    if not es_local(sitio.host):
        raise ObjetivoNoLocal(
            f"{sitio.host} no es un laboratorio local. Las revisiones activas solo se prueban contra "
            "localhost o IP privadas (OWASP Juice Shop, DVWA).")


def objetivos(sitio: Sitio, mapa: Mapa | None = None) -> list[tuple[str, str, list[str]]]:
    """(URL sin query, parámetro a probar, todos los parámetros de esa URL) para cada parámetro GET conocido."""
    mapa = mapa or sitio.mapa
    por_url: dict[str, list[str]] = {}
    for p in sitio.paginas:  # parámetros de la URL de cada página recorrida
        partes = urlsplit(p.url)
        nombres = [k for k, _ in parse_qsl(partes.query, keep_blank_values=True)]
        if nombres:
            base = urlunsplit((partes.scheme, partes.netloc, partes.path or "/", "", ""))
            por_url.setdefault(base, []).extend(n for n in nombres if n not in por_url.get(base, []))
    if mapa:
        for base, nombres in mapa.parametros.items():
            actuales = por_url.setdefault(base, [])
            actuales.extend(n for n in nombres if n not in actuales)
        for f in mapa.formularios:
            if f.metodo != "GET":
                continue
            nombres = [c.nombre for c in f.campos if c.tipo not in ("submit", "button", "hidden", "password", "file", "checkbox", "radio")]
            actuales = por_url.setdefault(f.accion, [])
            actuales.extend(n for n in nombres if n not in actuales)
    lista = [(base, n, nombres) for base, nombres in por_url.items() for n in nombres]
    return lista[:MAX_OBJETIVOS]


def con_valor(base: str, parametro: str, valor: str, todos: list[str]) -> str:
    """URL con `parametro=valor` y los demás parámetros con un valor neutro."""
    q = {n: "1" for n in todos}
    q[parametro] = valor
    return f"{base}?{urlencode(q)}"


class XSSReflejado(Revision):
    id = "xss"
    nombre = "XSS reflejado"
    tipo = "activa"

    async def ejecutar(self, sitio: Sitio, cliente) -> list[Hallazgo]:
        exigir_laboratorio(sitio)
        h: list[Hallazgo] = []
        for base, param, todos in objetivos(sitio):
            marca = "esc" + secrets.token_hex(4)
            r = await cliente.get(con_valor(base, param, f'{marca}<i>"\'', todos))
            if not r.es_html:
                continue
            t = r.texto
            if f"{marca}<i>" in t:
                h.append(Hallazgo(
                    revision=self.id, severidad=Severidad.ALTA, url=f"{base}?{param}=…",
                    titulo=f"XSS reflejado en el parámetro «{param}»",
                    descripcion="El valor del parámetro vuelve en la página HTML sin escapar los caracteres < y >. "
                                "Un atacante puede armar un enlace que ejecute JavaScript en el navegador de quien lo abra "
                                "(robo de sesión, acciones en su nombre).",
                    recomendacion="Escapar el valor según el contexto de salida (HTML, atributo, JavaScript) y definir una "
                                  "Content-Security-Policy estricta.",
                    evidencia=f"Se envió {marca}<i> y volvió intacto en la respuesta ({r.estado}).", referencias=[REF_XSS]))
            elif f'{marca}&lt;i&gt;"' in t:
                h.append(Hallazgo(
                    revision=self.id, severidad=Severidad.MEDIA, url=f"{base}?{param}=…",
                    titulo=f"Comillas sin escapar en el parámetro «{param}»",
                    descripcion="Los < y > se escapan, pero las comillas no. Si el valor cae dentro de un atributo HTML, "
                                "se podría salir de él e inyectar un evento (onmouseover=…).",
                    recomendacion="Escapar también \" y ' al imprimir valores del usuario.",
                    evidencia=f"Se envió {marca}<i>\"' y las comillas volvieron sin escapar.", referencias=[REF_XSS]))
        return h


ERRORES_SQL = re.compile(
    r"you have an error in your sql syntax|mysql_fetch|mysqli?_|warning.{0,20}mysql|sqlstate\[|"
    r"unclosed quotation mark|quoted string not properly terminated|ora-\d{5}|pg_query\(|"
    r"postgresql.{0,30}error|syntax error at or near|sqlite_error|sqlite3::|near \".{0,20}\": syntax error|"
    r"microsoft ole db provider for sql server|odbc sql server driver|sqlexception|psycopg2\.errors", re.I)


class InyeccionSQL(Revision):
    id = "sqli"
    nombre = "Inyección SQL (por errores)"
    tipo = "activa"

    async def ejecutar(self, sitio: Sitio, cliente) -> list[Hallazgo]:
        exigir_laboratorio(sitio)
        h: list[Hallazgo] = []
        for base, param, todos in objetivos(sitio):
            normal = await cliente.get(con_valor(base, param, "1", todos))
            antes = ERRORES_SQL.search(normal.texto)
            for prueba in ("'", '"', "1'\""):
                r = await cliente.get(con_valor(base, param, prueba, todos))
                m = ERRORES_SQL.search(r.texto)
                if m and not antes:
                    ini = max(0, m.start() - 40)
                    h.append(Hallazgo(
                        revision=self.id, severidad=Severidad.CRITICA, url=f"{base}?{param}=…",
                        titulo=f"Posible inyección SQL en el parámetro «{param}»",
                        descripcion="Al enviar una comilla el servidor devolvió un error de la base de datos que no aparece con un valor normal: "
                                    "el parámetro llega sin protección a una consulta SQL. Un atacante podría leer, modificar o borrar datos.",
                        recomendacion="Usar consultas parametrizadas (sentencias preparadas) o un ORM; nunca concatenar texto del usuario "
                                      "en SQL. No mostrar errores de la base de datos al usuario.",
                        evidencia=f"Con {prueba!r}: …{r.texto[ini:m.end() + 40]!r}…", referencias=[REF_SQLI]))
                    break
        return h


NOMBRES_REDIRECCION = re.compile(
    r"^(url|uri|next|redirect|redirect_?(to|url|uri)|return|return_?(to|url)|returnto|dest|destination|goto|go|"
    r"continue|target|to|out|link|forward|callback|back|r|u)$", re.I)
DESTINO_PRUEBA = "https://example.org/escaner-prueba"


class RedireccionAbierta(Revision):
    id = "redireccion"
    nombre = "Redirección abierta"
    tipo = "activa"

    async def ejecutar(self, sitio: Sitio, cliente) -> list[Hallazgo]:
        exigir_laboratorio(sitio)
        h: list[Hallazgo] = []
        for base, param, todos in objetivos(sitio):
            if not NOMBRES_REDIRECCION.match(param):
                continue
            # seguir=False: se mira a dónde apunta la redirección sin visitar el sitio externo.
            r = await cliente.get(con_valor(base, param, DESTINO_PRUEBA, todos), seguir=False)
            destino = r.cabeceras.get("location", "")
            if 300 <= r.estado < 400 and urlsplit(destino).hostname == "example.org":
                h.append(Hallazgo(
                    revision=self.id, severidad=Severidad.MEDIA, url=f"{base}?{param}=…",
                    titulo=f"Redirección abierta en el parámetro «{param}»",
                    descripcion="El sitio redirige a cualquier dirección indicada en el parámetro. Sirve para phishing: "
                                "el enlace parece del sitio legítimo pero termina en uno falso.",
                    recomendacion="Permitir solo destinos de una lista fija o rutas relativas del mismo sitio.",
                    evidencia=f"Con {param}={DESTINO_PRUEBA} respondió {r.estado} con Location: {destino}", referencias=[REF_REDIR]))
        return h
