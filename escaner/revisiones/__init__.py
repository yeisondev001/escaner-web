from escaner.revisiones.activas import InyeccionSQL, RedireccionAbierta, XSSReflejado
from escaner.revisiones.archivos import ArchivosExpuestos
from escaner.revisiones.base import Revision, Sitio
from escaner.revisiones.cabeceras import Cabeceras
from escaner.revisiones.cookies import Cookies
from escaner.revisiones.cors import Cors
from escaner.revisiones.divulgacion import Divulgacion
from escaner.revisiones.firebase import HOSTS_FIREBASE, Firebase
from escaner.revisiones.formularios import Formularios
from escaner.revisiones.tls import TLS

TODAS: list[Revision] = [TLS(), Cabeceras(), Cookies(), Cors(), Divulgacion(), Formularios(), ArchivosExpuestos(), Firebase()]

# Envían pruebas de ataque: solo con --activas y solo contra laboratorios locales.
ACTIVAS: list[Revision] = [XSSReflejado(), InyeccionSQL(), RedireccionAbierta()]

__all__ = ["TODAS", "ACTIVAS", "HOSTS_FIREBASE", "Revision", "Sitio"]
