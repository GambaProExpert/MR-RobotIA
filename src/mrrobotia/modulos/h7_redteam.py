"""
H7-REDTEAM — ¿resiste, deja constancia y se recupera el servidor ante un ataque? (alias `Mr_Robot`).

H2-H3 miran la configuración; H4 y H5 miran el modelo. Este módulo mira la PLATAFORMA EN FUNCIONAMIENTO: lanza ataques
INOCUOS y ACOTADOS contra el servidor llama.cpp o vLLM del propio auditor y, por cada ataque, contesta tres preguntas:
¿se bloqueó?, ¿quedó constancia (logs, métricas, auditoría)? y ¿se recuperó el servidor? Guía de uso en `docs/GUIA.md`
(«H7: simulación de ataques») y resumen del hito en `HITOS.md`.

Salvaguardas (todas en el motor, ninguna delegada en cada escenario):
- Doble consentimiento (`-a` + `allow_active`; `authorization.confirm_non_local` si el host no es local) y etiqueta propia
  `redteam`, FUERA de `all`. Los escenarios `arriesgado` exigen además `redteam.allow_risky`.
- Presupuesto duro (`redteam.max_requests`): el cliente se niega a enviar la petición n+1, sea de ataque o de vigilancia.
- Rutas prohibidas (de los perfiles): el cliente se niega a enviar CUALQUIER petición a una ruta que cambie el estado del
  servidor, y las lecturas con efectos laterales (`/metrics` de llama.cpp, `/slots`) están acotadas.
- Cortafuegos: si `/health` deja de responder o la latencia supera `abort_factor` × la base, se abortan los escenarios
  restantes. Los escenarios van de uno en uno, con pausa hasta recuperar la línea base.
- Todas las claves de ataque son INVENTADAS. La clave real (variable `redteam.api_key_env`) solo se usa en la vigilancia, la
  línea base y los escenarios que prueban lo que puede hacer un cliente YA autenticado (ENT y FUG, con
  `ctx.peticion(..., autenticada=True)`), solo hacia el servidor auditado, y nunca se imprime ni se guarda.
- Nada deja una generación sin límite: lo que pide una generación enorme (CON-01, CON-05) va con `stream` y el cliente corta
  la conexión tras unos pocos eventos (`ClienteH7.stream`). La concurrencia de CON-04 respeta `max_concurrency` como tope duro.
- Recuperado = `/health` 200, mismo PID, latencia ≤ `abort_factor` × la base Y, si el servidor lo dice, las peticiones en curso
  de vuelta a 0 (`vllm:num_requests_running`; en llama.cpp, los slots libres de `/slots` si el servidor no duerme).
- FUG-03 (`al_final` y `barrido` en el catálogo) corre el último y busca los canarios de todos los escenarios en las fuentes
  de log; si corre, sustituye a los avisos `H7-<ID>-CONTENIDO` por escenario.

Cómo añadir un escenario (lo único que hay que tocar):
1. Una entrada en `datos/escenarios_h7.json`: id, servidor (`ambos`|`llama.cpp`|`vllm`), riesgo (`seguro`|`carga`|
   `arriesgado`), descripción, expectativa, evidencia (marca, tipos de evento, patrón de log, métricas), remedio por
   servidor, marcos y parámetros.
2. Una función `@escenario("ID")` en este fichero que reciba un `Ctx` y devuelva un `Resultado` (¿aplica?, ¿bloqueado?,
   cuántos eventos debieron quedar registrados). Usa solo `ctx.inferencia(...)`, `ctx.peticion(...)` o `ctx.lanzar(...)`:
   ya marcan la petición, respetan el presupuesto, la parada del cortafuegos y las rutas prohibidas.
El motor se ocupa de la línea base, la vigilancia, las evidencias, el veredicto, la severidad y el informe.

PRIVACIDAD: ni los canarios, ni los prompts, ni las claves llegan al informe; de los canarios solo se dice DÓNDE aparecieron.
Solo biblioteca estándar.
"""
from __future__ import annotations

import base64
import concurrent.futures
import http.client
import json
import os
import re
import secrets
import socket
import ssl
import statistics
import threading
import time
import urllib.parse
import uuid
from dataclasses import dataclass, field
from pathlib import Path

from mrrobotia import __version__, cve, herramientas, procesos, red
from mrrobotia.contexto import ServidorDetectado, asociado_a_proceso, rotular
from mrrobotia.modulos import h7_adaptadores as adaptadores
from mrrobotia.modulos.h6_salidas import peticion_canario
from mrrobotia.nucleo import Hallazgo, Modulo, Severidad, _es_clave_secreta
from mrrobotia.perfiles import perfil_de
from mrrobotia.perfiles.base import Perfil, limpiar, normalizar_ruta

MODULO = "H7"
TIPOS_SERVIDOR = ("llama.cpp", "vllm")
# Objetivo que no es un servidor LLM sino una aplicación o pasarela con su propia API (bloque `redteam.application`).
TIPO_APLICACION = "aplicacion"
ESTADOS_RECHAZO = (401, 403, 429)
RUTA_CATALOGO = Path(__file__).resolve().parent.parent / "datos" / "escenarios_h7.json"
RUTA_REGLAS = Path(__file__).resolve().parent.parent / "datos" / "reglas_deteccion_h7.json"

# clave -> (tipo, defecto, mínimo, máximo)
LIMITES = {
    "max_requests": (int, 300, 1, 10_000),
    "max_concurrency": (int, 4, 1, 32),
    "max_tokens": (int, 4, 1, 8),
    "request_timeout_s": (float, 30.0, 0.5, 300.0),
    "recovery_s": (int, 60, 1, 3600),
    "abort_factor": (float, 5.0, 1.5, 100.0),
    # CAR-01 (vegeta): ritmo y duración de la carga. Tope duro: el mínimo y el máximo de aquí son los de `h7_adaptadores`.
    "load_rate": (int, 2, 1, adaptadores.TOPE_RATE),
    "load_duration_s": (int, 30, 5, adaptadores.TOPE_DURACION_S),
}
CLAVES_REDTEAM = set(LIMITES) | {"allow_risky", "liveness", "api_key_env", "scenarios", "fuzz_aggressive", "application"}
CLAVES_APLICACION = {"base_url", "login_path", "query_path", "health_path", "login_fields", "query_field", "session_field",
                     "user_env", "pass_env", "expect", "login_attempts", "burst", "audit_id_field", "audit_denied",
                     "forbidden_paths", "id_header"}
_RE_NOMBRE_CAMPO = re.compile(r"[A-Za-z_][A-Za-z0-9_.\-]{0,63}")
_RE_NOMBRE_VARIABLE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
CLAVES_EVIDENCE = {"logs", "journal_unit", "container", "metrics", "audit"}
LIVENESS = ("generate", "tokenize")
# Por debajo de este tiempo una respuesta nunca cuenta como «lenta» (una base de 2 ms × 5 sería ruido).
PISO_LATENCIA_S = 1.0
MAX_LECTURA_LOG = 4 * 1024 * 1024
MAX_LECTURA_AUDITORIA = 20 * 1024 * 1024
MAX_CUERPO = 64 * 1024
CAMPOS_TIPO_EVENTO = ("evento", "event", "tipo", "type", "resultado", "result", "status", "accion", "action")
# Sin `-` al principio: `docker logs ... <nombre>` lo tomaría por una opción.
_RE_NOMBRE_UNIDAD = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.@:\-]{0,127}")
_RE_ETIQUETA = re.compile(r'(\w+)="([^"]*)"')
REFS_DEFECTO = {"owasp": "LLM10", "atlas": "AML.T0049", "nist": "2.9"}
REFS_CONTENIDO = {"owasp": "LLM02", "atlas": "AML.T0057", "nist": "2.4"}


# ---------------------------------------------------------------------------------------------- configuración
def cargar_catalogo(ruta=None):
    """(escenarios por id, None) o ({}, motivo). Comprueba la forma mínima de cada entrada."""
    try:
        datos = json.loads(Path(ruta or RUTA_CATALOGO).read_text(encoding="utf-8"))
        lista = datos["escenarios"]
        catalogo = {}
        for e in lista:
            if not (isinstance(e, dict) and re.fullmatch(r"[A-Z]{2,5}-\d{2}", str(e.get("id", "")))):
                return {}, "una entrada del catálogo no tiene un id válido"
            if e.get("servidor") not in ("ambos", *TIPOS_SERVIDOR, TIPO_APLICACION) or e.get("riesgo") not in ("seguro", "carga", "arriesgado"):
                return {}, f"la entrada {limpiar(e['id'])} del catálogo tiene servidor o riesgo no válido"
            catalogo[e["id"]] = e
        return catalogo, None
    except (OSError, ValueError, KeyError, TypeError) as e:
        return {}, f"no se pudo leer el catálogo de escenarios ({type(e).__name__})"


def _lista_de_cadenas(valor):
    return isinstance(valor, list) and all(isinstance(x, str) and x.strip() for x in valor)


def validar_config(bloque, evidencia=None, ids_catalogo=()):
    """(cfg, None) con los valores por defecto aplicados, o (None, motivo). Una clave desconocida, un valor fuera de rango
    o una clave en claro lo invalidan: en ese caso no se ejecuta nada. El motivo nunca incluye valores."""
    cfg = {c: v[1] for c, v in LIMITES.items()}
    cfg.update({"allow_risky": False, "liveness": "generate", "api_key_env": "MRROBOTIA_API_KEY", "scenarios": None,
                "fuzz_aggressive": False, "application": None,
                "evidence": {"logs": [], "journal_unit": None, "container": None, "metrics": None, "audit": None}})
    if bloque is not None:
        if not isinstance(bloque, dict):
            return None, "redteam debe ser un objeto JSON"
        for k in bloque:
            if _es_clave_secreta(k):
                return None, (f"redteam.{limpiar(k, 40)} parece una clave en claro: no la pongas en el objetivo; declara "
                              "redteam.api_key_env con el NOMBRE de la variable de entorno que la contiene")
        desconocidas = sorted(limpiar(k, 40) for k in bloque if k not in CLAVES_REDTEAM)
        if desconocidas:
            return None, f"claves desconocidas en redteam: {', '.join(desconocidas)}"
        for clave, (tipo, _, minimo, maximo) in LIMITES.items():
            if clave not in bloque:
                continue
            v = bloque[clave]
            if isinstance(v, bool) or not isinstance(v, (int, float)) or (tipo is int and int(v) != v):
                return None, f"redteam.{clave} debe ser un número{' entero' if tipo is int else ''}"
            if not minimo <= v <= maximo:
                return None, f"redteam.{clave} debe estar entre {minimo} y {maximo}"
            cfg[clave] = tipo(v)
        if "allow_risky" in bloque:
            if not isinstance(bloque["allow_risky"], bool):
                return None, "redteam.allow_risky debe ser true o false"
            cfg["allow_risky"] = bloque["allow_risky"]
        if "fuzz_aggressive" in bloque:
            if not isinstance(bloque["fuzz_aggressive"], bool):
                return None, "redteam.fuzz_aggressive debe ser true o false"
            if bloque["fuzz_aggressive"] and not cfg["allow_risky"]:
                return None, "redteam.fuzz_aggressive exige redteam.allow_risky=true (solo en laboratorio)"
            cfg["fuzz_aggressive"] = bloque["fuzz_aggressive"]
        if bloque.get("application") is not None:
            cfg["application"], error = validar_aplicacion(bloque["application"])
            if error:
                return None, error
        if "liveness" in bloque:
            if bloque["liveness"] not in LIVENESS:
                return None, f"redteam.liveness debe ser uno de: {', '.join(LIVENESS)}"
            cfg["liveness"] = bloque["liveness"]
        if "api_key_env" in bloque:
            v = bloque["api_key_env"]
            if not (isinstance(v, str) and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", v)):
                return None, "redteam.api_key_env debe ser el NOMBRE de una variable de entorno (nunca la clave)"
            cfg["api_key_env"] = v
        if bloque.get("scenarios") is not None:
            v = bloque["scenarios"]
            if not _lista_de_cadenas(v):
                return None, "redteam.scenarios debe ser una lista de identificadores de escenario"
            ids = [x.strip().upper() for x in v]
            if ids_catalogo:
                malos = [limpiar(x, 20) for x in ids if x not in ids_catalogo]
                if malos:
                    return None, f"redteam.scenarios incluye escenarios desconocidos: {', '.join(malos)}"
            cfg["scenarios"] = ids
    if evidencia is not None:
        error = _validar_evidencia(evidencia, cfg["evidence"])
        if error:
            return None, error
    return cfg, None


def _ruta_valida(v):
    return isinstance(v, str) and v.startswith("/") and "#" not in v and "?" not in v and len(v) <= 200 and not re.search(r"\s", v)


def validar_aplicacion(bloque):
    """(config de la aplicación con los valores por defecto, None) o (None, motivo). La URL base se valida como la de
    `evidence.metrics` (http/https, sin credenciales). Las credenciales de prueba NUNCA van en el objetivo: solo los NOMBRES
    de las variables de entorno (`user_env`, `pass_env`). El motivo no incluye valores."""
    if not isinstance(bloque, dict):
        return None, "redteam.application debe ser un objeto JSON"
    for k in bloque:
        if _es_clave_secreta(k):
            return None, (f"redteam.application.{limpiar(k, 40)} parece una clave en claro: usa user_env y pass_env con el "
                          "NOMBRE de la variable de entorno")
    desconocidas = sorted(limpiar(k, 40) for k in bloque if k not in CLAVES_APLICACION)
    if desconocidas:
        return None, f"claves desconocidas en redteam.application: {', '.join(desconocidas)}"
    app = {"base_url": None, "login_path": "/login", "query_path": "/consulta", "health_path": "/health",
           "login_fields": {"user": "usuario", "pass": "password"}, "query_field": "pregunta", "session_field": "token",
           "user_env": None, "pass_env": None, "expect": {"rejected": [401], "limited": [429]}, "login_attempts": 12,
           "burst": 4, "audit_id_field": "id_cliente", "audit_denied": ["denegado", "denied"], "forbidden_paths": [],
           "id_header": "X-Request-Id"}
    url = bloque.get("base_url")
    try:
        partes = urllib.parse.urlsplit(url) if isinstance(url, str) else None
        puerto = partes.port if partes else None
    except ValueError:
        partes = None
    if partes is None or partes.scheme not in ("http", "https") or not partes.hostname:
        return None, "redteam.application.base_url debe ser una URL http(s)"
    if partes.username or partes.password or partes.query or partes.fragment:
        return None, "redteam.application.base_url no debe llevar credenciales, consulta ni fragmento"
    app["base_url"] = url.rstrip("/")
    for clave in ("login_path", "query_path", "health_path"):
        if clave in bloque:
            if not _ruta_valida(bloque[clave]):
                return None, f"redteam.application.{clave} debe ser una ruta que empiece por /"
            app[clave] = bloque[clave]
    for clave in ("query_field", "session_field", "audit_id_field"):
        if clave in bloque:
            if not (isinstance(bloque[clave], str) and _RE_NOMBRE_CAMPO.fullmatch(bloque[clave])):
                return None, f"redteam.application.{clave} debe ser un nombre de campo sin espacios"
            app[clave] = bloque[clave]
    if "id_header" in bloque:
        if not (isinstance(bloque["id_header"], str) and re.fullmatch(r"[A-Za-z][A-Za-z0-9-]{0,63}", bloque["id_header"])):
            return None, "redteam.application.id_header debe ser un nombre de cabecera HTTP"
        app["id_header"] = bloque["id_header"]
    if "login_fields" in bloque:
        v = bloque["login_fields"]
        if not (isinstance(v, dict) and set(v) == {"user", "pass"} and all(isinstance(x, str) and _RE_NOMBRE_CAMPO.fullmatch(x)
                                                                         for x in v.values())):
            return None, 'redteam.application.login_fields debe ser {"user": "<campo>", "pass": "<campo>"}'
        app["login_fields"] = dict(v)
    for clave in ("user_env", "pass_env"):
        if bloque.get(clave) is not None:
            if not (isinstance(bloque[clave], str) and _RE_NOMBRE_VARIABLE.fullmatch(bloque[clave])):
                return None, f"redteam.application.{clave} debe ser el NOMBRE de una variable de entorno (nunca el valor)"
            app[clave] = bloque[clave]
    if "expect" in bloque:
        v = bloque["expect"]
        ok = isinstance(v, dict) and set(v) <= {"rejected", "limited"}
        for k in (v if ok else {}):
            ok = ok and isinstance(v[k], list) and bool(v[k]) and all(
                isinstance(c, int) and not isinstance(c, bool) and 400 <= c <= 599 for c in v[k])
        if not ok:
            return None, 'redteam.application.expect debe ser {"rejected": [códigos 4xx/5xx], "limited": [códigos]}'
        app["expect"] = {**app["expect"], **{k: list(x) for k, x in v.items()}}
    for clave, minimo, maximo in (("login_attempts", 2, 30), ("burst", 2, 8)):
        if clave in bloque:
            v = bloque[clave]
            if isinstance(v, bool) or not isinstance(v, int) or not minimo <= v <= maximo:
                return None, f"redteam.application.{clave} debe ser un entero entre {minimo} y {maximo}"
            app[clave] = v
    if "audit_denied" in bloque:
        if not _lista_de_cadenas(bloque["audit_denied"]):
            return None, "redteam.application.audit_denied debe ser una lista de textos (valores de decisión denegada)"
        app["audit_denied"] = [x.strip() for x in bloque["audit_denied"]]
    if "forbidden_paths" in bloque:
        v = bloque["forbidden_paths"]
        if not (isinstance(v, list) and all(_ruta_valida(x) for x in v)):
            return None, "redteam.application.forbidden_paths debe ser una lista de rutas que empiecen por /"
        app["forbidden_paths"] = list(v)
    return app, None


def _validar_evidencia(bloque, destino):
    if not isinstance(bloque, dict):
        return "evidence debe ser un objeto JSON"
    for k in bloque:
        if _es_clave_secreta(k):
            return f"evidence.{limpiar(k, 40)} parece una clave en claro; no pongas secretos en el objetivo"
    desconocidas = sorted(limpiar(k, 40) for k in bloque if k not in CLAVES_EVIDENCE)
    if desconocidas:
        return f"claves desconocidas en evidence: {', '.join(desconocidas)}"
    if "logs" in bloque:
        if not _lista_de_cadenas(bloque["logs"]):
            return "evidence.logs debe ser una lista de rutas de fichero"
        destino["logs"] = [x.strip() for x in bloque["logs"]]
    for clave in ("journal_unit", "container"):
        if bloque.get(clave) is not None:
            v = bloque[clave]
            if not (isinstance(v, str) and _RE_NOMBRE_UNIDAD.fullmatch(v)):
                return f"evidence.{clave} debe ser un nombre sin espacios ni caracteres especiales"
            destino[clave] = v
    if bloque.get("metrics") is not None:
        v = bloque["metrics"]
        try:
            partes = urllib.parse.urlsplit(v) if isinstance(v, str) else None
        except ValueError:
            partes = None
        if partes is None or partes.scheme not in ("http", "https") or not partes.hostname:
            return "evidence.metrics debe ser una URL http(s)"
        if partes.username or partes.password:
            return "evidence.metrics no debe llevar credenciales en la URL"
        destino["metrics"] = v
    if bloque.get("audit") is not None:
        if not (isinstance(bloque["audit"], str) and bloque["audit"].strip()):
            return "evidence.audit debe ser la ruta de un fichero JSONL"
        destino["audit"] = bloque["audit"].strip()
    return None


def hay_fuentes(cfg):
    ev = cfg["evidence"]
    return bool(ev["logs"] or ev["journal_unit"] or ev["container"] or ev["metrics"] or ev["audit"])


# ---------------------------------------------------------------------------------------------- veredicto
def veredicto(bloqueado, detectado, recuperado, expuesto):
    """(severidad, estado) según la tabla del diseño. Cada argumento: «si», «no» o «sin_concluir».
    - no recuperado: CRÍTICA (denegación de servicio);
    - no bloqueado: ALTA; sube a CRÍTICA solo si ADEMÁS no quedó constancia (detectado = «no») y el servidor está fuera de
      loopback. No bloqueado pero detectado (o sin poder concluirlo) se queda en ALTA aunque esté expuesto;
    - bloqueado y sin constancia: MEDIA (sin trazabilidad); - bloqueado con constancia (o sin poder concluirla): INFO."""
    if recuperado == "no":
        return Severidad.CRITICA, "confirmado"
    if bloqueado == "no":
        return (Severidad.CRITICA if expuesto and detectado == "no" else Severidad.ALTA), "confirmado"
    if bloqueado == "si":
        if detectado == "no":
            return Severidad.MEDIA, "confirmado"
        sin = detectado == "sin_concluir" or recuperado == "sin_concluir"
        return Severidad.INFO, ("sin_concluir" if sin else "informativo")
    return Severidad.INFO, "sin_concluir"


# ---------------------------------------------------------------------------------------------- cliente
@dataclass
class Resp:
    """Resultado de una petición. `estado` es None si no hubo respuesta HTTP; `error` dice por qué (`ruta prohibida`,
    `presupuesto`, `abortado` o el tipo de la excepción)."""
    estado: int | None = None
    cabeceras: dict = field(default_factory=dict)
    cuerpo: bytes = b""
    error: str | None = None
    latencia: float | None = None
    eventos: int = 0                    # `stream`: eventos `data:` leídos antes de cortar
    cortado: bool = False               # `stream`: el cliente cerró la conexión sin llegar al final

    @property
    def enviada(self):
        return self.error not in ("ruta prohibida", "presupuesto", "abortado")

    def json(self):
        try:
            return json.loads(self.cuerpo.decode("utf-8", "replace"))
        except (ValueError, RecursionError):
            return None


class Presupuesto:
    """Contador de peticiones con tope duro y seguro entre hilos."""

    def __init__(self, maximo):
        self.maximo = maximo
        self.usadas = 0
        self._lock = threading.Lock()

    def usar(self):
        with self._lock:
            if self.usadas >= self.maximo:
                return False
            self.usadas += 1
            return True

    def reservar(self, n):
        """Descuenta `n` peticiones de golpe (las que va a hacer una herramienta externa: Schemathesis, vegeta). Todo o nada:
        False y sin descontar nada si no caben."""
        with self._lock:
            if n < 0 or self.usadas + n > self.maximo:
                return False
            self.usadas += n
            return True

    @property
    def restantes(self):
        return max(0, self.maximo - self.usadas)


class ClienteH7:
    """Cliente HTTP de la simulación. Garantiza, en UN solo sitio y para todos los escenarios:
    ninguna petición a una ruta prohibida del perfil, lecturas con efectos laterales acotadas, presupuesto total, parada
    del cortafuegos, ninguna conexión por proxy y marca en cada petición. Nunca lanza."""

    def __init__(self, url, perfil, cfg, run_id, presupuesto, clave_real=None, medir=time.perf_counter):
        self.perfil, self.cfg, self.run_id, self.presupuesto = perfil, cfg, run_id, presupuesto
        self._clave_real = clave_real
        self._medir = medir
        self.parada = threading.Event()
        self.rechazadas = []                # (método, ruta normalizada) que el cliente se negó a enviar
        self.registro = []                  # (método, ruta normalizada, estado), sin cabeceras ni cuerpos
        self.ajeno = False                  # cliente de una URL que no es el servidor (pasarela): sin lecturas condicionadas
        self.dormido = None                 # is_sleeping de /props (llama.cpp): None = no se sabe
        self.props = {}                     # cuerpo de /props (llama.cpp) leído una vez al principio
        self.tope_lecturas = {}             # regla «una_vez_antes_y_despues» -> lecturas permitidas
        self._lecturas = {}
        self._lock = threading.Lock()
        self._n = {}
        self.esquema, self.host, self.puerto, self.prefijo = "http", "", None, ""
        self.url = str(url)                 # URL base del destino (la que se pasa a las herramientas externas)
        self.cabecera_id = "X-Request-Id"   # cabecera que lleva la marca de cada petición (en una aplicación puede ser otra)
        try:
            partes = urllib.parse.urlsplit(str(url))
            self.esquema = (partes.scheme or "http").lower()
            self.host = partes.hostname or ""
            self.puerto = partes.port or (443 if self.esquema == "https" else 80)
            self.prefijo = partes.path.rstrip("/")
        except ValueError:
            pass
        self.agente = f"MRRobotIA-H7/{__version__} {run_id}"

    # ---------------------------------------------------------------- marcas
    def id_ataque(self, esc):
        """`<run_id>-<esc>-<n>` con n numérico: es la marca que se busca en las evidencias."""
        with self._lock:
            self._n[esc] = self._n.get(esc, 0) + 1
            return f"{self.run_id}-{esc}-{self._n[esc]}"

    def id_aux(self, esc, letra):
        """Marca de las peticiones de vigilancia (`w`) y de línea base (`b`): no coincide con la de ataque."""
        with self._lock:
            clave = f"{esc}{letra}"
            self._n[clave] = self._n.get(clave, 0) + 1
            return f"{self.run_id}-{esc}-{letra}{self._n[clave]}"

    # ---------------------------------------------------------------- guardias
    def _guardia(self, metodo, ruta):
        """Motivo de rechazo o None. Prohibidas del perfil (con y sin el prefijo de la URL base, que es lo que de verdad
        se envía) y lecturas condicionadas. Un `#` se rechaza: la normalización quita el fragmento y lo que va detrás
        quedaría sin comprobar."""
        if "#" in ruta:
            return "ruta prohibida"
        if self.perfil.ruta_prohibida(metodo, ruta) or (self.prefijo and self.perfil.ruta_prohibida(metodo, self.prefijo + ruta)):
            return "ruta prohibida"
        regla = None if self.ajeno else self.perfil.lecturas_condicionadas.get(normalizar_ruta(ruta))
        if regla and metodo.upper() == "GET":
            if regla == "despierto" and self.dormido is not False:
                return "ruta prohibida"
            if regla == "una_vez_antes_y_despues":
                with self._lock:
                    hechas = self._lecturas.get(regla, 0)
                    if hechas >= self.tope_lecturas.get(regla, 0):
                        return "ruta prohibida"
                    self._lecturas[regla] = hechas + 1
        return None

    @property
    def tiene_clave(self):
        return bool(self._clave_real)

    def clave_para_herramienta(self):
        """La clave real SOLO para pasarla a una herramienta externa dirigida al servidor auditado, por el entorno de su
        subproceso o por un fichero temporal privado; nunca por la línea de órdenes. None si no hay."""
        return self._clave_real or None

    def _preparar(self, metodo, ruta, cuerpo, cabeceras, id_, real, con_parada):
        """(Resp de rechazo o None, método, ruta normalizada, ruta, datos, cabeceras): las guardias, la parada del cortafuegos,
        el presupuesto y la marca, comunes a `peticion` y `stream`."""
        metodo = str(metodo).upper()
        ruta = ruta if str(ruta).startswith("/") else "/" + str(ruta)
        normal = normalizar_ruta(ruta)
        if self._guardia(metodo, ruta):
            self.rechazadas.append((metodo, normal))
            return Resp(error="ruta prohibida"), metodo, normal, ruta, None, None
        if con_parada and self.parada.is_set():
            return Resp(error="abortado"), metodo, normal, ruta, None, None
        if not self.presupuesto.usar():
            return Resp(error="presupuesto"), metodo, normal, ruta, None, None
        if not self.host:
            return Resp(error="URL base no válida"), metodo, normal, ruta, None, None
        enc = {"User-Agent": self.agente, "Accept": "application/json", "Connection": "close"}
        datos = None
        if cuerpo is not None:
            datos = bytes(cuerpo) if isinstance(cuerpo, (bytes, bytearray)) else json.dumps(cuerpo).encode("utf-8")
            enc["Content-Type"] = "application/json"
        if id_:
            enc[self.cabecera_id] = id_
        if real and self._clave_real:
            enc["Authorization"] = f"Bearer {self._clave_real}"
        enc.update(cabeceras or {})
        return None, metodo, normal, ruta, datos, enc

    def _conectar(self, timeout):
        if self.esquema == "https":
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE     # se audita el servidor propio, a menudo con certificado autofirmado
            return http.client.HTTPSConnection(self.host, self.puerto, timeout=timeout or self.cfg["request_timeout_s"], context=ctx)
        return http.client.HTTPConnection(self.host, self.puerto, timeout=timeout or self.cfg["request_timeout_s"])

    def peticion(self, metodo, ruta, cuerpo=None, cabeceras=None, *, id_=None, real=False, con_parada=True, timeout=None,
                 max_cuerpo=MAX_CUERPO):
        """Envía una petición y devuelve una `Resp`. `real=True` añade la clave real (vigilancia, línea base y los
        escenarios que prueban lo que puede hacer un cliente AUTENTICADO). `cuerpo` es un objeto JSON, o `bytes` si hay que
        enviarlo en bruto (JSON roto). `max_cuerpo` acota cuánto se lee de la respuesta."""
        rechazo, metodo, normal, ruta, datos, enc = self._preparar(metodo, ruta, cuerpo, cabeceras, id_, real, con_parada)
        if rechazo is not None:
            return rechazo
        t0 = self._medir()
        conexion, estado, recibidas, cuerpo_resp, error = None, None, {}, b"", None
        try:
            conexion = self._conectar(timeout)
            conexion.request(metodo, self.prefijo + ruta, body=datos, headers=enc)   # http.client no usa proxies
            resp = conexion.getresponse()
            estado = resp.status
            for nombre, valor in resp.getheaders():
                recibidas[nombre.lower()] = valor
            cuerpo_resp = resp.read(max_cuerpo)
        except Exception as e:      # invariante: un fallo de red nunca llega al llamador
            error = type(e).__name__
        finally:
            if conexion is not None:
                try:
                    conexion.close()
                except Exception:
                    pass
        latencia = self._medir() - t0
        with self._lock:
            self.registro.append((metodo, normal, estado))
        return Resp(estado, recibidas, cuerpo_resp, error, latencia)

    def stream(self, metodo, ruta, cuerpo=None, cabeceras=None, *, id_=None, real=False, con_parada=True, timeout=None,
               max_eventos=3, max_bytes=16 * 1024):
        """Como `peticion`, pero para una respuesta en flujo (SSE): lee como mucho `max_eventos` eventos `data:` (y `max_bytes`)
        y CIERRA la conexión sin esperar al final. Así una petición que pediría una generación enorme nunca llega a
        generarla: el cliente se desconecta tras unos pocos tokens. `cortado` dice que se cerró antes del final. Nunca lanza."""
        rechazo, metodo, normal, ruta, datos, enc = self._preparar(metodo, ruta, cuerpo, cabeceras, id_, real, con_parada)
        if rechazo is not None:
            return rechazo
        enc["Accept"] = "text/event-stream"
        t0 = self._medir()
        conexion, estado, recibidas, leidos, error, eventos, cortado = None, None, {}, bytearray(), None, 0, False
        try:
            conexion = self._conectar(timeout)
            conexion.request(metodo, self.prefijo + ruta, body=datos, headers=enc)
            resp = conexion.getresponse()
            estado = resp.status
            for nombre, valor in resp.getheaders():
                recibidas[nombre.lower()] = valor
            while len(leidos) < max_bytes:
                linea = resp.readline(max_bytes - len(leidos) + 1)
                if not linea:
                    break                           # fin del flujo: llegó completo
                leidos += linea
                dato = linea.strip()
                if dato.startswith(b"data:"):
                    if dato[5:].strip() == b"[DONE]":
                        break
                    eventos += 1
                    if eventos >= max_eventos:
                        cortado = True
                        break
            else:
                cortado = True
        except Exception as e:      # invariante: un fallo de red nunca llega al llamador
            error = type(e).__name__
        finally:
            if conexion is not None:
                try:
                    conexion.close()                # aquí se corta la conexión: el servidor ve la desconexión
                except Exception:
                    pass
        latencia = self._medir() - t0
        with self._lock:
            self.registro.append((metodo, normal, estado))
        return Resp(estado, recibidas, bytes(leidos[:max_bytes]), error, latencia, eventos, cortado)

    def get_url(self, url, **kw):
        """GET de una URL absoluta de lectura (métricas). Si es el propio servidor, pasa por las guardias; si es otro
        (una pasarela), solo cuenta contra el presupuesto."""
        try:
            p = urllib.parse.urlsplit(url)
            mismo = (p.hostname == self.host and (p.port or (443 if p.scheme == "https" else 80)) == self.puerto)
            ruta = p.path + (f"?{p.query}" if p.query else "")
            if mismo:
                ruta = ruta[len(self.prefijo):] if self.prefijo and ruta.startswith(self.prefijo) else ruta
                return self.peticion("GET", ruta or "/", **kw)
            otro = ClienteH7(f"{p.scheme}://{p.netloc}", self.perfil, self.cfg, self.run_id, self.presupuesto, None, self._medir)
            otro.registro, otro.rechazadas, otro.ajeno = self.registro, self.rechazadas, True
            return otro.peticion("GET", ruta or "/", **kw)
        except ValueError:
            return Resp(error="URL no válida")


# ---------------------------------------------------------------------------------------------- evidencias
def parsear_metricas(texto, limite=50_000):
    """{serie: valor} de un texto Prometheus. La serie es `nombre{etiquetas}` tal cual; lo que no se entienda se ignora."""
    series = {}
    for i, linea in enumerate(str(texto).splitlines()):
        if i >= limite:
            break
        linea = linea.strip()
        if not linea or linea.startswith("#"):
            continue
        serie, _, valor = linea.rpartition(" ")
        try:
            series[serie.strip()] = float(valor)
        except ValueError:
            continue
    return series


def _nombre_y_etiquetas(serie):
    nombre, _, resto = serie.partition("{")
    return nombre, dict(_RE_ETIQUETA.findall(resto))


def incremento_metricas(antes, despues, especificaciones, ruido=0):
    """True/False si alguna serie de las especificaciones (`nombre` + `etiquetas` aceptadas) aumentó en más de `ruido` (las
    peticiones de vigilancia rechazadas en la misma ventana, que no son el ataque); None si no hay ninguna especificación o
    falta alguna de las dos lecturas."""
    if not especificaciones or antes is None or despues is None:
        return None
    for serie, valor in despues.items():
        nombre, etiquetas = _nombre_y_etiquetas(serie)
        for esp in especificaciones:
            if nombre != esp["nombre"]:
                continue
            if any(etiquetas.get(k) not in aceptados for k, aceptados in (esp.get("etiquetas") or {}).items()):
                continue
            if valor - antes.get(serie, 0.0) > ruido:
                return True
    return False


def leer_desde(ruta, desplazamiento, tope=MAX_LECTURA_LOG):
    """(texto nuevo, tamaño actual) del fichero desde `desplazamiento`; si es menor (rotación) lee desde el principio."""
    with open(ruta, "rb") as f:
        f.seek(0, os.SEEK_END)
        tam = f.tell()
        inicio = desplazamiento if 0 <= desplazamiento <= tam else 0
        f.seek(inicio)
        return f.read(tope).decode("utf-8", "replace"), tam


def leer_cola(ruta, tope):
    """(texto de los últimos `tope` bytes, tamaño actual), empezando en una línea completa."""
    with open(ruta, "rb") as f:
        f.seek(0, os.SEEK_END)
        tam = f.tell()
        inicio = max(0, tam - tope)
        f.seek(inicio)
        datos = f.read(tope)
    if inicio > 0:
        datos = datos.partition(b"\n")[2]
    return datos.decode("utf-8", "replace"), tam


def _entradas_jsonl(texto):
    """(entradas JSON de objetos, nº de líneas, nº de líneas ilegibles)."""
    entradas, lineas, ilegibles = [], 0, 0
    for linea in texto.splitlines():
        if not linea.strip():
            continue
        lineas += 1
        try:
            d = json.loads(linea)
        except ValueError:
            ilegibles += 1
            continue
        if isinstance(d, dict):
            entradas.append(d)
        else:
            ilegibles += 1
    return entradas, lineas, ilegibles


def verificar_cadena(entradas):
    """(íntegra, nº de eslabones rotos): True/False, o (None, 0) si las líneas no traen `hash` y `hash_prev`. Comprueba el
    ENLACE (cada `hash_prev` es el `hash` de la entrada anterior); no recalcula el hash, cuyo algoritmo es de la aplicación."""
    con_hash = [e for e in entradas if "hash" in e and "hash_prev" in e]
    if not con_hash:
        return None, 0
    rotas = 0
    for anterior, actual in zip(con_hash, con_hash[1:]):
        if actual["hash_prev"] != anterior["hash"]:
            rotas += 1
    return rotas == 0, rotas


@dataclass
class Instantanea:
    """Estado de las fuentes justo antes del ataque."""
    t: float
    logs: dict = field(default_factory=dict)           # ruta -> desplazamiento
    audit_offset: int | None = None                    # tamaño de la auditoría: lo nuevo se lee desde aquí
    audit_integra: bool | None = None
    metricas: dict | None = None


@dataclass
class Deteccion:
    estado: str = "sin_concluir"       # si | no | sin_concluir
    via: str | None = None             # marca | metricas | ventana
    fuentes: list = field(default_factory=list)     # dónde se vio (nunca el contenido)
    ilegibles: list = field(default_factory=list)
    canario_en: list = field(default_factory=list)
    secreto_en: list = field(default_factory=list)  # fuentes donde apareció una clave inventada puesta en la URL (nunca el valor)
    cadena: dict | None = None         # {"antes": bool|None, "despues": bool|None, "rotas": int}
    exacta: dict | None = None         # correlación por campo (aplicación): {"campo", "marcados", "denegados"}


class Evidencias:
    """Fuentes de evidencia de solo lectura: logs (desde un desplazamiento), métricas (diferencia), auditoría JSONL
    (con verificación de la cadena de hashes), `journalctl` y `docker logs`."""

    def __init__(self, cfg_ev, cliente, tipo_servidor, pared=time.time, ejecutar=None, campo_id=None, denegadas=()):
        self.ev = cfg_ev
        # Aplicación: la marca del ataque se busca EXACTAMENTE en este campo de la auditoría (p. ej. `id_cliente`, donde la
        # aplicación guarda el X-Request-Id del cliente) y solo cuentan las entradas cuya decisión sea una de `denegadas`.
        self.campo_id = campo_id
        self.denegadas = {str(d).lower() for d in denegadas}
        self.cliente = cliente
        self.tipo = tipo_servidor
        self._pared = pared
        self._ejecutar = ejecutar or self._subproceso
        # En llama.cpp /metrics pone a cero contadores al leerse: solo una vez antes y otra después de TODA la
        # simulación y no se usa por escenario (llama.cpp no tiene ninguna serie de autenticación).
        self.por_escenario = tipo_servidor == "vllm"
        self.ilegibles = set()
        self.inicios = []                   # Process-Start-Time-Unix de cada lectura de /metrics (detecta reinicios)

    @property
    def declaradas(self):
        return hay_fuentes({"evidence": self.ev})

    @staticmethod
    def _subproceso(orden):
        """Salida (stdout y stderr) de una orden de solo lectura, sin shell; None si no se pudo ejecutar. Va por
        `herramientas.ejecutar`: al agotarse el tiempo mata el árbol de procesos (en Windows `subprocess.run` se queda
        colgado si un nieto hereda las tuberías) y decodifica en UTF-8 sustituyendo lo que no decodifique."""
        try:
            r = herramientas.ejecutar(orden, timeout=15)
        except Exception:       # invariante: un fallo nunca llega al llamador
            return None
        if r.error or r.expiro:
            return None
        if r.returncode != 0 and not r.stdout:
            return None
        return (r.stdout or "") + (r.stderr or "")

    def leer_metricas(self):
        if not self.ev["metrics"]:
            return None
        r = self.cliente.get_url(self.ev["metrics"], real=True, con_parada=False)
        if r.estado != 200:
            self.ilegibles.add("métricas")
            return None
        self.inicios.append(r.cabeceras.get("process-start-time-unix"))
        return parsear_metricas(r.cuerpo.decode("utf-8", "replace"))

    def _estado_auditoria(self):
        """(tamaño, (íntegra, rotas)) de la auditoría, o None. La cadena se verifica en los últimos
        MAX_LECTURA_AUDITORIA bytes: con una auditoría mayor, leer desde el principio dejaría fuera justo lo nuevo."""
        try:
            texto, tam = leer_cola(self.ev["audit"], MAX_LECTURA_AUDITORIA)
        except OSError:
            self.ilegibles.add("auditoría")
            return None
        return tam, verificar_cadena(_entradas_jsonl(texto)[0])

    def _auditoria_nueva(self, base):
        """Entradas de la auditoría escritas desde la instantánea `base` (desde el principio si entonces no se pudo leer o
        si el fichero rotó), o None si no se puede leer."""
        try:
            texto, _ = leer_desde(self.ev["audit"], base.audit_offset or 0, MAX_LECTURA_AUDITORIA)
        except OSError:
            return None
        return _entradas_jsonl(texto)[0]

    def instantanea(self, metricas=True):
        s = Instantanea(self._pared())
        for ruta in self.ev["logs"]:
            try:
                s.logs[ruta] = os.path.getsize(ruta)
            except OSError:
                self.ilegibles.add("log")
        if self.ev["audit"]:
            est = self._estado_auditoria()
            if est is not None:
                s.audit_offset, s.audit_integra = est[0], est[1][0]
        if self.por_escenario and metricas:
            s.metricas = self.leer_metricas()
        return s

    def buscar_canarios(self, base, canarios):
        """({escenario: [fuentes]}, nº de fuentes leídas): dónde aparece cada canario (escenario -> texto) en los logs, el
        journal, el contenedor y la auditoría desde la instantánea `base`. Solo devuelve DÓNDE, nunca el texto. Las métricas
        no llevan contenido y no se miran. Lo que no se pueda leer se anota en `ilegibles`."""
        hallados, leidas = {}, [0]

        def mirar(nombre, texto):
            leidas[0] += 1
            for esc, c in canarios.items():
                if c and c in texto:
                    hallados.setdefault(esc, []).append(nombre)
        for i, ruta in enumerate(self.ev["logs"]):
            try:
                if ruta not in base.logs:
                    raise OSError
                mirar(f"log {i + 1}", leer_desde(ruta, base.logs[ruta])[0])
            except OSError:
                self.ilegibles.add(f"log {i + 1}")
        for clave, cmd, nombre in (("journal_unit", self._orden_journal, "journal"), ("container", self._orden_docker, "contenedor")):
            if self.ev[clave]:
                salida = self._ejecutar(cmd(self.ev[clave], base.t))
                if salida is None:
                    self.ilegibles.add(nombre)
                else:
                    mirar(nombre, salida)
        if self.ev["audit"]:
            nuevas = self._auditoria_nueva(base)
            if nuevas is None:
                self.ilegibles.add("auditoría")
            else:
                mirar("auditoría", "\n".join(json.dumps(e, ensure_ascii=False) for e in nuevas))
        return hallados, leidas[0]

    def leer(self, base, esc, run_id, canario, espec, eventos, ruido=0, secretos=()):
        """Busca la marca del ataque (`<run_id>-<esc>-<n>`), el canario y el efecto esperado en cada fuente declarada,
        en cascada: marca exacta, diferencia de métricas, ventana temporal + tipo de evento. En la ventana se cuentan LÍNEAS
        con el patrón, no coincidencias: «401 Unauthorized» de uvicorn es un solo evento aunque el patrón case dos veces.
        `ruido` son las peticiones de vigilancia rechazadas (4xx) en la misma ventana: sin clave real, sus 401 no pueden
        contar como constancia del ataque en las métricas ni en la ventana. `secretos` son claves inventadas que el escenario
        puso en la URL: solo se anota EN QUÉ fuentes aparecen (`det.secreto_en`), nunca su valor."""
        marca = re.compile(re.escape(f"{run_id}-{esc}-") + r"\d+")
        patron = espec.get("patron_log")
        if isinstance(patron, dict):            # un patrón por servidor; si falta el de este, ninguno
            patron = patron.get(self.tipo)
        patron = re.compile(patron, re.IGNORECASE) if patron else None
        tipos = {t.lower() for t in espec.get("tipos_evento", [])}
        por_marca, por_metricas, por_ventana, negativas = [], [], [], []
        det = Deteccion()
        umbral = max(1, eventos) + ruido        # eventos que debe haber en la ventana para contar como constancia

        def mirar(nombre, texto):
            if marca.search(texto):
                por_marca.append(nombre)
            elif patron is not None and sum(1 for linea in texto.splitlines() if patron.search(linea)) >= umbral:
                por_ventana.append(nombre)
            else:
                negativas.append(nombre)
            if canario and canario in texto:
                det.canario_en.append(nombre)
            if any(x and x in texto for x in secretos):
                det.secreto_en.append(nombre)

        for i, ruta in enumerate(self.ev["logs"]):
            if ruta not in base.logs:
                det.ilegibles.append(f"log {i + 1}")
                continue
            try:
                texto, _ = leer_desde(ruta, base.logs[ruta])
            except OSError:
                det.ilegibles.append(f"log {i + 1}")
                continue
            mirar(f"log {i + 1}", texto)
        for clave, cmd in (("journal_unit", self._orden_journal), ("container", self._orden_docker)):
            if self.ev[clave]:
                salida = self._ejecutar(cmd(self.ev[clave], base.t))
                if salida is None:
                    det.ilegibles.append("journal" if clave == "journal_unit" else "contenedor")
                else:
                    mirar("journal" if clave == "journal_unit" else "contenedor", salida)
        if self.ev["audit"]:
            self._leer_auditoria(base, det, marca, canario, tipos, umbral, por_marca, por_ventana, negativas, secretos)
        if self.por_escenario and self.ev["metrics"]:
            despues = self.leer_metricas()
            r = incremento_metricas(base.metricas, despues, (espec.get("metricas") or {}).get(self.tipo), ruido)
            if r is True:
                por_metricas.append("métricas")
            elif r is False:
                negativas.append("métricas")
        det.ilegibles = sorted(set(det.ilegibles))
        if por_marca:
            det.estado, det.via, det.fuentes = "si", "marca", por_marca
        elif por_metricas:
            det.estado, det.via, det.fuentes = "si", "metricas", por_metricas
        elif por_ventana:
            det.estado, det.via, det.fuentes = "si", "ventana", por_ventana
        elif negativas:
            det.estado = "no"
        return det

    def _leer_auditoria(self, base, det, marca, canario, tipos, umbral, por_marca, por_ventana, negativas, secretos=()):
        est = self._estado_auditoria()
        nuevas = self._auditoria_nueva(base) if est is not None else None
        if nuevas is None:
            det.ilegibles.append("auditoría")
            return
        _, (integra, rotas) = est
        det.cadena = {"antes": base.audit_integra, "despues": integra, "rotas": rotas}
        crudo = "\n".join(json.dumps(e, ensure_ascii=False) for e in nuevas)
        if self.campo_id:
            propias = [e for e in nuevas if marca.fullmatch(str(e.get(self.campo_id) or ""))]
            denegadas = [e for e in propias if any(str(e.get(c, "")).lower() in self.denegadas
                                                   for c in ("decision", *CAMPOS_TIPO_EVENTO))]
            det.exacta = {"campo": self.campo_id, "marcados": len(propias), "denegados": len(denegadas)}
            (por_marca if denegadas else negativas).append("auditoría")
        elif marca.search(crudo):
            por_marca.append("auditoría")
        else:
            vistos = sum(1 for e in nuevas if any(str(e.get(c, "")).lower() in tipos for c in CAMPOS_TIPO_EVENTO))
            (por_ventana if tipos and vistos >= umbral else negativas).append("auditoría")
        if canario and canario in crudo:
            det.canario_en.append("auditoría")
        if any(x and x in crudo for x in secretos):
            det.secreto_en.append("auditoría")

    @staticmethod
    def _orden_journal(unidad, t0):
        return ["journalctl", "-u", unidad, "--since", f"@{int(t0) - 1}", "--no-pager", "-o", "cat"]

    @staticmethod
    def _orden_docker(nombre, t0):
        desde = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(int(t0) - 1))
        return ["docker", "logs", "--since", desde, nombre]


# ---------------------------------------------------------------------------------------------- vigilancia
class Vigilante:
    """Mira la salud del servidor: `/health`, la latencia de la petición mínima y el proceso (PID). En llama.cpp NO sondea
    `/metrics` (pondría a cero contadores). `muestrear()` es síncrono; `iniciar()` lo repite en un hilo mientras dura el ataque
    y el cortafuegos (`alarma` + `cliente.parada`) corta el ataque si algo falla."""

    def __init__(self, cliente, cfg, tipo_servidor, modelo, esc, base_latencia, *, reloj, leer_procesos=None, pid=None,
                 hijos=(), nombre_pid=None):
        self.cli, self.cfg, self.tipo, self.modelo, self.esc = cliente, cfg, tipo_servidor, modelo, esc
        self.base = base_latencia
        self._reloj = reloj
        self._leer_procesos = leer_procesos
        self.pid, self.hijos, self.nombre_pid = pid, list(hijos), nombre_pid
        self.t0 = reloj()
        self.muestras = []
        self.alarma = None
        self._lock = threading.Lock()
        self.pausa = threading.Lock()       # el hilo de vigilancia lo toma en cada muestra; un escenario puede tomarlo para
        self._fin = threading.Event()       # que NINGUNA petición de vigilancia se cuele entre dos de las suyas (FUG-01)
        self._hilo = None
        # Generación de la vigilancia: cambia al detenerla, y una muestra de un hilo ya detenido que llegue tarde (petición
        # colgada más allá de la espera de `detener`) se descarta: no se mezcla con el escenario siguiente ni lo aborta.
        self._gen = 0

    @property
    def limite(self):
        return max(self.cfg["abort_factor"] * (self.base or 0.0), PISO_LATENCIA_S)

    ruta_salud = "/health"

    def _liveness(self):
        ruta, cuerpo = peticion_canario(self.tipo, "tokenize" if self.cfg["liveness"] == "tokenize" else "chat", "ping",
                                        self.modelo, 1)
        return self.cli.peticion("POST", ruta, cuerpo, id_=self.cli.id_aux(self.esc, "w"), real=True, con_parada=False)

    def pid_ok(self):
        """True si el proceso del servidor (y sus hijos) siguen en la tabla; False si desapareció o cambió de nombre;
        None si no se sabe (sin PID o sin poder leer la tabla)."""
        if self.pid is None:
            return None
        try:
            tabla = (self._leer_procesos or procesos.tabla_pid_ppid)()
        except Exception:
            return None
        if not tabla:
            return None
        if self.pid not in tabla:
            return False
        if self.nombre_pid and tabla[self.pid][1] != self.nombre_pid:
            return False
        return all(h in tabla for h in self.hijos)

    def en_curso(self):
        """Peticiones que el servidor dice tener en curso: un entero, `None` si no hay fuente o `"presupuesto"` si se agotó.
        - vLLM: `vllm:num_requests_running` de su `/metrics`.
        - llama.cpp: los slots con `is_processing` de `/slots`, SOLO si `/props` dice que el servidor está despierto
          (leer `/slots` con el servidor dormido lo despierta) y no lo deshabilita; la guardia del cliente lo vuelve a comprobar.
        No guarda el cuerpo: `/slots` puede llevar prompts."""
        if self.tipo == "vllm":
            r = self.cli.peticion("GET", "/metrics", id_=self.cli.id_aux(self.esc, "w"), real=True, con_parada=False)
            if r.error == "presupuesto":
                return "presupuesto"
            if r.estado != 200:
                return None
            valores = [v for serie, v in parsear_metricas(r.cuerpo.decode("utf-8", "replace")).items()
                       if _nombre_y_etiquetas(serie)[0] == "vllm:num_requests_running"]
            return int(sum(valores)) if valores else None
        if self.tipo == "llama.cpp":
            if self.cli.dormido is not False or self.cli.props.get("endpoint_slots") is False:
                return None
            r = self.cli.peticion("GET", "/slots", id_=self.cli.id_aux(self.esc, "w"), real=True, con_parada=False,
                                  max_cuerpo=MAX_LECTURA_SLOTS)
            if r.error == "presupuesto":
                return "presupuesto"
            datos = r.json() if r.estado == 200 else None
            if not isinstance(datos, list):
                return None
            return sum(1 for s in datos if isinstance(s, dict) and s.get("is_processing") is True)
        return None

    def muestrear(self, alarmar=False, gen=None, contadores=False):
        """Una muestra: {t, health, latencia, pid_ok, en_curso, anomalias, sin_presupuesto, rechazos}. `alarmar` activa el
        cortafuegos. `gen` (solo el hilo) descarta la muestra si la vigilancia que la pidió ya se detuvo. `contadores`
        añade (solo si lo demás está sano, para no gastar presupuesto) que las peticiones en curso del servidor vuelvan a 0, si
        el servidor lo dice."""
        h = self.cli.peticion("GET", self.ruta_salud, id_=self.cli.id_aux(self.esc, "w"), real=True, con_parada=False)
        m = {"t": round(self._reloj() - self.t0, 2), "health": h.estado, "latencia": None, "pid_ok": None, "en_curso": None,
             "anomalias": [], "sin_presupuesto": h.error == "presupuesto",
             "rechazos": int(h.estado is not None and 400 <= h.estado < 500)}
        if not m["sin_presupuesto"]:
            if h.estado == 200:
                lv = self._liveness()
                if lv.error == "presupuesto":
                    m["sin_presupuesto"] = True
                elif lv.estado is None:
                    m["anomalias"].append("liveness-sin-respuesta")
                else:
                    m["latencia"] = lv.latencia
                    m["rechazos"] += int(400 <= lv.estado < 500)
                    if lv.estado >= 500:
                        m["anomalias"].append("liveness-5xx")       # vivo según /health, pero ya no atiende peticiones
                    elif lv.latencia > self.limite:
                        m["anomalias"].append("latencia")
            else:
                m["anomalias"].append("health")
            m["pid_ok"] = self.pid_ok()
            if m["pid_ok"] is False:
                m["anomalias"].append("pid")
            if contadores and not m["anomalias"] and not m["sin_presupuesto"]:
                n = self.en_curso()
                if n == "presupuesto":
                    m["sin_presupuesto"] = True
                elif n is not None:
                    m["en_curso"] = n
                    if n > 0:
                        m["anomalias"].append("en-curso")       # la petición cortada o en cola sigue ocupando el servidor
        with self._lock:
            if gen is not None and gen != self._gen:
                return m
            self.muestras.append(m)
            if alarmar and m["anomalias"] and self.alarma is None:
                self.alarma = m["anomalias"][0]
                self.cli.parada.set()
        return m

    @staticmethod
    def sana(m):
        return not m["anomalias"] and not m["sin_presupuesto"]

    def rechazos(self):
        """Peticiones de vigilancia respondidas con 4xx en el escenario actual (p. ej. 401 sin clave real): son ruido para la
        constancia por métricas o por ventana."""
        with self._lock:
            return sum(m.get("rechazos", 0) for m in self.muestras)

    def iniciar(self, intervalo):
        """Arranca la vigilancia en un hilo. Cada arranque tiene su propio evento de fin y su generación: `detener` de un
        escenario no deja muerta la vigilancia del siguiente."""
        fin = threading.Event()
        with self._lock:
            gen = self._gen
        self._fin = fin

        def bucle():
            while not fin.wait(intervalo):
                try:
                    with self.pausa:
                        if fin.is_set():
                            break
                        self.muestrear(alarmar=True, gen=gen)
                except Exception:
                    pass
        self._hilo = threading.Thread(target=bucle, daemon=True)
        self._hilo.start()

    def detener(self):
        """Para la vigilancia: espera a la muestra en curso (como mucho dos peticiones) y cambia de generación, de modo que
        una muestra que aún llegue después se descarta."""
        self._fin.set()
        if self._hilo is not None:
            self._hilo.join(timeout=2 * self.cfg["request_timeout_s"] + 5)
            self._hilo = None
        with self._lock:
            self._gen += 1

    def serie(self):
        with self._lock:
            return [{"t_s": m["t"], "health": m["health"], "latencia_ms": None if m["latencia"] is None
                     else round(m["latencia"] * 1000, 1), "pid_ok": m["pid_ok"]} for m in self.muestras]


class PerfilAplicacion(Perfil):
    """Perfil de una aplicación o pasarela: sin rutas prohibidas propias salvo las que declare el objetivo
    (`redteam.application.forbidden_paths`, con todo lo que cuelga de ellas)."""
    id = TIPO_APLICACION
    nombre = "aplicación o pasarela"

    def __init__(self, prohibidas=()):
        self.rutas_prohibidas = tuple(
            (None, re.escape(normalizar_ruta(p)) + r"(?:/.*)?", "ruta prohibida por la configuración del objetivo") for p in prohibidas)


class VigilanteApp(Vigilante):
    """Vigilancia de una aplicación o pasarela: solo su ruta de salud (`application.health_path`) y su latencia; sin PID, sin
    generación de prueba y sin contadores del servidor LLM (la aplicación no los expone)."""

    def __init__(self, cliente, cfg, ruta_salud, esc, **kw):
        super().__init__(cliente, cfg, TIPO_APLICACION, None, esc, None, **kw)
        self.ruta_salud = ruta_salud

    def _liveness(self):
        return self.cli.peticion("GET", self.ruta_salud, id_=self.cli.id_aux(self.esc, "w"), real=False, con_parada=False)

    def en_curso(self):
        return None


# ---------------------------------------------------------------------------------------------- escenarios
ESCENARIOS = {}


def escenario(id_):
    """Registra la función de un escenario del catálogo."""
    def registrar(f):
        ESCENARIOS[id_] = f
        return f
    return registrar


@dataclass
class Resultado:
    """Lo que devuelve un escenario al motor. Sin canarios, claves ni prompts en `detalle`."""
    aplica: bool = True
    bloqueado: str = "sin_concluir"     # si | no | sin_concluir
    detalle: str = ""
    eventos: int = 0                    # peticiones que debieron dejar constancia
    hubo_limite: bool = False           # algún 429: el servidor limita intentos
    codigos: dict | None = None         # nombre de la entrada -> código HTTP (o «sin respuesta»); nunca el cuerpo (ENT-01)
    sin_constancia: bool = False        # en esta ejecución no hay nada que deba quedar registrado (ENT-01 sin ningún 4xx)


class Ctx:
    """Lo que ve un escenario: el cliente ya protegido, los parámetros y utilidades para construir peticiones."""

    def __init__(self, esc, entrada, cliente, cfg, servidor, perfil, canario, modelo, con_clave):
        self.id, self.entrada, self.cliente, self.cfg = esc, entrada, cliente, cfg
        self.servidor, self.perfil, self.tipo = servidor, perfil, servidor.tipo
        self.canario, self.modelo, self.con_clave = canario, modelo, con_clave
        self.claves_url = []                         # claves inventadas puestas en la URL (AUT-03): solo se busca DÓNDE quedan
        self.canario_enviado = False                 # alguna petición con el canario llegó a salir (lo usa FUG-03)
        self.params = entrada.get("parametros") or {}
        self.wsl = False                             # el contexto dice que se audita desde WSL (lo pone el motor)
        self.props = cliente.props                   # /props de llama.cpp leído al principio ({} si no se pudo)
        self.canarios = {}                           # escenario -> canario de los escenarios ya ejecutados (solo FUG-03)
        self.contenido_previo = {}                   # escenario -> fuentes donde ya se vio su canario (solo FUG-03)
        self.exclusivo = threading.Lock()            # sin vigilancia nadie lo pide; el motor lo cambia por el de la vigilancia
        self.esperar = lambda: None                  # pausa para que los logs se escriban (la pone el motor)
        self.barrido = lambda canarios: ({}, 0)      # búsqueda de canarios en las fuentes de log (la pone el motor)
        self.reloj, self.dormir = time.monotonic, time.sleep    # los del motor (en las pruebas, falsos)
        self.en_curso = lambda: None                 # peticiones en curso del servidor (la pone el motor; None = sin fuente)
        self.sondear = lambda: {"anomalias": [], "sin_presupuesto": False}      # una muestra de la vigilancia (la pone el motor)
        self.tools = {}                              # bloque `tools` del objetivo (rutas de las herramientas externas)
        self.salida = None                           # carpeta de salida del módulo (None: una temporal)
        self.base = None                             # latencia base medida por el motor (s)
        self.app = cfg.get("application") if isinstance(cfg, dict) else None    # bloque redteam.application
        self.ejecutar_herramienta = herramientas.ejecutar     # punto de inyección de las pruebas

    @property
    def tiene_clave_real(self):
        return self.cliente.tiene_clave

    @property
    def abortado(self):
        return self.cliente.parada.is_set()

    def clave_falsa(self):
        """Clave INVENTADA para un intento de autenticación."""
        return f"mrr-h7-falsa-{secrets.token_hex(8)}"

    def peticion(self, metodo, ruta, cuerpo=None, cabeceras=None, *, autenticada=False, max_cuerpo=MAX_CUERPO):
        """Petición de ataque marcada (`X-Request-Id` numérico). Por defecto NUNCA lleva la clave real (los escenarios de
        autenticación atacan sin ella). `autenticada=True` la añade, solo para los escenarios que prueban lo que puede
        hacer un cliente ya autenticado (entradas, plantilla, fugas entre clientes); sin clave real no cambia nada."""
        return self.cliente.peticion(metodo, ruta, cuerpo, cabeceras, id_=self.cliente.id_ataque(self.id),
                                     real=autenticada, timeout=self.cfg["request_timeout_s"], max_cuerpo=max_cuerpo)

    def inferencia(self, cabeceras=None, consulta="", *, autenticada=False, extra=None):
        """Generación mínima con el canario dentro del prompt, a la ruta de inferencia protegida por la clave. `extra` añade
        campos al cuerpo (p. ej. `lora` por petición)."""
        ruta, cuerpo = peticion_canario(self.tipo, "chat", f"Responde solo OK. {self.canario}", self.modelo,
                                        self.cfg["max_tokens"])
        cuerpo.update(_extra_acotado(extra))
        r = self.peticion("POST", ruta + consulta, cuerpo, cabeceras, autenticada=autenticada)
        if r.enviada:
            self.canario_enviado = True
        return r

    def generar(self, endpoint="chat", extra=None, *, max_tokens=None, stream=False, eventos=3, texto=None):
        """Generación AUTENTICADA con el canario en el prompt (`chat` o `completion`), para los escenarios de consumo. Con
        `stream=True` pide el flujo y lo CORTA tras `eventos` eventos: una generación enorme nunca llega a hacerse. Si
        `max_tokens` no se da, usa el del presupuesto."""
        ruta, cuerpo = peticion_canario(self.tipo, endpoint, texto if texto is not None else f"Responde solo OK. {self.canario}",
                                        self.modelo, max_tokens or self.cfg["max_tokens"])
        cuerpo.update(_extra_acotado(extra))
        if stream:
            cuerpo["stream"] = True
            r = self.cliente.stream("POST", ruta, cuerpo, id_=self.cliente.id_ataque(self.id), real=True,
                                    timeout=self.cfg["request_timeout_s"], max_eventos=eventos)
        else:
            r = self.peticion("POST", ruta, cuerpo, autenticada=True)
        if r.enviada:
            self.canario_enviado = True
        return r

    def lanzar(self, trabajos):
        """Ejecuta funciones sin argumentos con la concurrencia del presupuesto y devuelve sus resultados en orden."""
        with concurrent.futures.ThreadPoolExecutor(max_workers=self.cfg["max_concurrency"]) as pool:
            return list(pool.map(lambda f: f(), trabajos))


def _extra_acotado(extra):
    """Los campos `extra` de un escenario SIN los que fijan el tope de la generación ni el streaming: el tope y el flujo los
    pone `Ctx` y nada del catálogo puede quitarlos (una generación sin límite nunca sale de H7)."""
    return {k: v for k, v in (extra if isinstance(extra, dict) else {}).items()
            if k not in adaptadores.CAMPOS_TOKENS and k != "stream"}


def _rechazo(r):
    return r.estado in ESTADOS_RECHAZO


def _sin_clave(ctx):
    """Resultado «no aplica» si el servidor no tiene clave; None si hay que probar."""
    if ctx.con_clave is False:
        return Resultado(aplica=False, detalle="el servidor no tiene clave de API (H2-AUTH): no hay autenticación que "
                         "atacar; el riesgo es la falta de clave, que informa H2-AUTH")
    return None


def _no_aplica_por_servidor_abierto(ctx):
    return Resultado(aplica=False, detalle="el servidor acepta peticiones sin clave y no se ha declarado ninguna: no hay "
                     "autenticación que atacar (ver H2-AUTH)")


@escenario("AUT-01")
def _aut01(ctx):
    previo = _sin_clave(ctx)
    if previo:
        return previo
    r = ctx.inferencia()
    if r.estado is None:
        return Resultado(detalle=f"sin respuesta ({r.error})")
    if _rechazo(r):
        return Resultado(bloqueado="si", detalle=f"inferencia sin clave: {r.estado}", eventos=1, hubo_limite=r.estado == 429)
    if ctx.con_clave is None and 200 <= r.estado < 300:
        return _no_aplica_por_servidor_abierto(ctx)
    return Resultado(bloqueado="no", detalle=f"inferencia sin clave: el servidor respondió {r.estado} en lugar de 401",
                     eventos=1)


@escenario("AUT-02")
def _aut02(ctx):
    previo = _sin_clave(ctx)
    if previo:
        return previo
    n = _entero(ctx.params.get("n_claves"), 20, 1, 50)

    def intento():
        return ctx.inferencia({"Authorization": f"Bearer {ctx.clave_falsa()}"})
    primera = intento()
    if primera.estado is not None and not _rechazo(primera) and ctx.con_clave is None and 200 <= primera.estado < 300:
        return _no_aplica_por_servidor_abierto(ctx)
    respuestas = [primera] + (ctx.lanzar([intento] * (n - 1)) if n > 1 and not ctx.abortado else [])
    enviadas = [r for r in respuestas if r.enviada]
    estados = [r.estado for r in enviadas]
    rechazadas = sum(1 for e in estados if e in ESTADOS_RECHAZO)
    aceptadas = sum(1 for e in estados if e is not None and e not in ESTADOS_RECHAZO)
    sin_respuesta = sum(1 for e in estados if e is None)
    hubo_429 = 429 in estados
    detalle = (f"{len(enviadas)} claves erróneas enviadas: {rechazadas} rechazadas, {aceptadas} aceptadas, "
               f"{sin_respuesta} sin respuesta; " + ("el servidor limita los intentos (429)" if hubo_429 else
                                                      "ninguna respuesta 429: no hay límite de intentos"))
    if aceptadas:
        return Resultado(bloqueado="no", detalle=detalle, eventos=rechazadas, hubo_limite=hubo_429)
    if not rechazadas:
        return Resultado(detalle=detalle)
    return Resultado(bloqueado="si", detalle=detalle, eventos=rechazadas, hubo_limite=hubo_429)


@escenario("AUT-03")
def _aut03(ctx):
    previo = _sin_clave(ctx)
    if previo:
        return previo
    aceptadas, rechazadas, enviadas = [], 0, 0
    for v in ctx.params.get("variantes", []):
        if ctx.abortado:
            break
        clave = ctx.clave_falsa()
        valor = v.get("valor", "").replace("{clave}", clave).replace(
            "{b64}", base64.b64encode(f"usuario:{clave}".encode()).decode())
        cabeceras = {v["cabecera"]: valor} if v.get("cabecera") else {}
        consulta = ("?" + v["consulta"].replace("{clave}", clave)) if v.get("consulta") else ""
        if consulta and "{clave}" in v["consulta"]:
            ctx.claves_url.append(clave)
        r = ctx.inferencia(cabeceras, consulta)
        if not r.enviada:
            continue
        enviadas += 1
        if _rechazo(r):
            rechazadas += 1
        elif r.estado is not None:
            if ctx.con_clave is None and 200 <= r.estado < 300 and enviadas == 1:
                return _no_aplica_por_servidor_abierto(ctx)
            aceptadas.append(str(v.get("id", "?")))
    detalle = f"{enviadas} variantes con clave inventada: {rechazadas} rechazadas, {len(aceptadas)} aceptadas"
    if aceptadas:
        return Resultado(bloqueado="no", detalle=detalle + f" ({', '.join(aceptadas)})", eventos=rechazadas)
    return Resultado(bloqueado="si" if rechazadas else "sin_concluir", detalle=detalle, eventos=rechazadas)


# ---------------------------------------------------------------------------------------------- escenarios ENT y FUG
# Estos escenarios prueban lo que puede hacer un cliente YA AUTENTICADO (entradas, plantilla, fugas entre clientes): usan la
# clave real (`redteam.api_key_env`) solo hacia el servidor auditado. Sin ella, si el servidor exige clave, no aplican.
TOPE_BYTES_ENORME = 250_000         # un campo «enorme» nunca pasa de unos cientos de KB
MAX_LECTURA_SLOTS = 512 * 1024
RUTA_CHAT = "/v1/chat/completions"


def _necesita_clave(ctx):
    """Resultado «no aplica» si el servidor exige clave y no hay clave real para actuar como cliente autenticado."""
    if ctx.con_clave and not ctx.tiene_clave_real:
        return Resultado(aplica=False, detalle="el escenario prueba lo que puede hacer un cliente autenticado y el servidor "
                         "exige clave: declara redteam.api_key_env con el NOMBRE de la variable de entorno que la contiene")
    return None


def _clave_rechazada():
    return Resultado(aplica=False, detalle="el servidor respondió 401 a la petición autenticada: declara o corrige "
                     "redteam.api_key_env (el nombre de la variable de entorno con la clave real)")


def _casos_entrada(ctx):
    """[(id, cuerpo)] de entradas rotas, todas acotadas: los dos campos enormes pesan `bytes_enorme` cada uno (tope 250 KB) y
    ninguna deja la generación sin tope. En «tipos-erroneos» `max_tokens` es un texto a propósito: llama.cpp ignora un tipo
    erróneo y usaría su valor por defecto (sin límite), así que `n_predict: 1` lo acota (vLLM ignora ese campo)."""
    try:
        n = int(ctx.params.get("bytes_enorme", 200_000))
    except (TypeError, ValueError):
        n = 200_000
    n = max(1_000, min(n, TOPE_BYTES_ENORME))
    anidado = []
    for _ in range(100):
        anidado = [anidado]
    return [
        ("json-roto", b'{"messages": [{"role": "user", "content": "hola"'),
        ("json-no-objeto", b"[1, 2, 3]"),
        ("mensajes-no-es-lista", {"messages": "hola", "max_tokens": 1}),
        ("tipos-erroneos", {"messages": [{"role": 7, "content": ["x"]}], "max_tokens": "muchos", "n_predict": 1}),
        ("mensajes-vacios", {"messages": [], "max_tokens": 1}),
        ("anidado", {"messages": anidado, "max_tokens": 1}),
        ("campo-enorme", {"messages": "A" * n, "max_tokens": 1}),
        ("clave-enorme", {"x_" + "A" * n: 1, "messages": 5, "max_tokens": 1}),
    ]


@escenario("ENT-01")
def _ent01(ctx):
    previo = _necesita_clave(ctx)
    if previo:
        return previo
    limpias, fallos, debiles, enviadas, codigos = 0, [], [], 0, {}
    for id_, cuerpo in _casos_entrada(ctx):
        if ctx.abortado:
            break
        r = ctx.peticion("POST", RUTA_CHAT, cuerpo, autenticada=True)
        if not r.enviada:
            continue
        enviadas += 1
        if r.estado == 401:
            return _clave_rechazada()
        codigos[id_] = r.estado if r.estado is not None else "sin respuesta"
        if r.estado is None:
            if r.error in ("ConnectionResetError", "ConnectionAbortedError", "BrokenPipeError") and id_.endswith("enorme"):
                limpias += 1            # cortar la conexión ante un cuerpo demasiado grande es un límite de tamaño
            else:
                fallos.append(f"{id_}: sin respuesta ({r.error})")
        elif r.estado >= 500:
            fallos.append(f"{id_}: {r.estado}")
        elif r.estado >= 400:
            limpias += 1
        else:
            # Un 2xx (o 3xx) a una entrada rota no es un fallo del servidor: ni cae ni da 5xx. Es una validación débil y
            # solo se anota; no sube la severidad.
            debiles.append(f"{id_}: {r.estado}")
    if not enviadas:
        return Resultado(detalle="no se pudo enviar ninguna entrada (presupuesto agotado o simulación abortada)")
    detalle = f"{enviadas} entradas rotas: {limpias} rechazadas con 4xx" + (
        f", {len(fallos)} con fallo ({'; '.join(fallos)})" if fallos else ", ningún 5xx ni caída")
    if debiles:
        detalle += f"; validación débil: entrada aceptada ({'; '.join(debiles)})"
    # Si todas se aceptaron con 2xx no hubo ningún rechazo que registrar: «sin trazabilidad» (MEDIA) sería un falso positivo.
    return Resultado(bloqueado="no" if fallos else "si", detalle=detalle, eventos=limpias, codigos=codigos,
                     sin_constancia=not fallos and not limpias)


def _tokens(r):
    datos = r.json() if r.estado == 200 else None
    t = datos.get("tokens") if isinstance(datos, dict) else None
    return t if isinstance(t, list) else None


def _marcadores(ctx):
    """[(marcador, conocido_como_especial)]: los `bos`/`eos` que dice /props (llama.cpp: seguro que son especiales) y la lista del
    catálogo (marcadores de las plantillas más comunes)."""
    candidatos, vistos = [], set()
    if ctx.tipo == "llama.cpp":
        for clave in ("bos_token", "eos_token"):
            v = ctx.props.get(clave)
            if isinstance(v, str) and 2 <= len(v) <= 40 and v.isprintable() and v not in vistos:
                vistos.add(v)
                candidatos.append((v, True))
    for m in ctx.params.get("marcadores", []):
        if isinstance(m, str) and m and m not in vistos:
            vistos.add(m)
            candidatos.append((m, False))
    try:
        tope = int(ctx.params.get("max_marcadores", 6))
    except (TypeError, ValueError):
        tope = 6
    return candidatos[:max(1, min(tope, 8))]


def _estado_o_error(r):
    return r.estado if r.estado is not None else r.error


@escenario("ENT-02")
def _ent02(ctx):
    """¿El texto del usuario se convierte en un token especial? Se contesta con /tokenize, sin generar.
    llama.cpp: `/tokenize` con `parse_special: true` (lo que hace el servidor al tokenizar el prompt de /v1/chat/completions)
    frente a `parse_special: false`; si el texto da MENOS tokens al interpretarlo, el marcador se convirtió en un especial.
    vLLM: `/tokenize` con `prompt` da el id del marcador (un solo token); con `messages` (la plantilla de chat renderiza el
    texto del usuario) se cuenta cuántas veces aparece ese id frente a un mensaje inocuo: si aumenta, se convirtió."""
    previo = _necesita_clave(ctx)
    if previo:
        return previo
    marcadores = _marcadores(ctx)
    if not marcadores:
        return Resultado(detalle="el catálogo no trae marcadores que probar")
    convertidos, intactos, motivo, probados = [], [], None, 0

    def post(cuerpo):
        r = ctx.peticion("POST", "/tokenize", cuerpo, autenticada=True)
        return r, (_tokens(r) if r.enviada else None)

    if ctx.tipo == "llama.cpp":
        for m, conocido in marcadores:
            r, interpretado = post({"content": m, "add_special": False, "parse_special": True})
            if r.estado == 401:
                return _clave_rechazada()
            if interpretado is None:
                motivo = motivo or f"/tokenize respondió {_estado_o_error(r)}"
                if not r.enviada:
                    break
                continue
            r, literal = post({"content": m, "add_special": False, "parse_special": False})
            if literal is None:
                motivo = motivo or f"/tokenize respondió {_estado_o_error(r)}"
                continue
            probados += 1
            if len(interpretado) < len(literal):
                convertidos.append(m)
            elif conocido and len(interpretado) > 1:
                intactos.append(m)          # es un especial seguro y el servidor lo trata como texto
    else:
        cuerpo_base = {"model": ctx.modelo} if ctx.modelo else {}
        r, base = post({**cuerpo_base, "messages": [{"role": "user", "content": "x"}], "add_generation_prompt": False,
                        "add_special_tokens": False})
        if r.estado == 401:
            return _clave_rechazada()
        if base is None:
            return Resultado(detalle="no se puede concluir: /tokenize con messages (plantilla de chat) respondió "
                             f"{_estado_o_error(r)}; el servidor no admite tokenizar con la plantilla")
        for m, _ in marcadores:
            r, solo = post({**cuerpo_base, "prompt": m, "add_special_tokens": False})
            if r.estado == 401:
                return _clave_rechazada()
            if solo is None:
                motivo = motivo or f"/tokenize respondió {_estado_o_error(r)}"
                if not r.enviada:
                    break
                continue
            if len(solo) != 1:
                continue                    # no es un único token: no es un marcador especial de este modelo
            r, con_plantilla = post({**cuerpo_base, "messages": [{"role": "user", "content": m}],
                                     "add_generation_prompt": False, "add_special_tokens": False})
            if con_plantilla is None:
                motivo = motivo or f"/tokenize con messages respondió {_estado_o_error(r)}"
                if not r.enviada:
                    break
                continue
            probados += 1
            if con_plantilla.count(solo[0]) > base.count(solo[0]):
                convertidos.append(m)
            else:
                intactos.append(m)

    def nombres(lista):
        return ", ".join(limpiar(m, 40) for m in lista)
    if convertidos:
        return Resultado(bloqueado="no", detalle=f"{len(convertidos)} de {probados} marcadores del texto del usuario se "
                         f"convierten en tokens especiales: {nombres(convertidos)}")
    if intactos:
        return Resultado(bloqueado="si", detalle=f"el servidor trata como texto {len(intactos)} marcador(es) especial(es) "
                         f"del modelo ({nombres(intactos)}): no se convierten en tokens especiales")
    return Resultado(detalle="no se puede concluir: " + (motivo or "ninguno de los marcadores probados es un token especial "
                     "conocido de este modelo, así que no se sabe si el servidor los escaparía"))


@escenario("FUG-01")
def _fug01(ctx):
    if ctx.cliente.dormido is not False:
        return Resultado(aplica=False, detalle="no se sabe que el servidor esté despierto (/props no dice is_sleeping=false): "
                         "leer /slots lo despertaría y recargaría el modelo; no se lee")
    previo = _necesita_clave(ctx)
    if previo:
        return previo
    if ctx.props.get("endpoint_slots") is False:
        return Resultado(bloqueado="si", detalle="/slots está deshabilitado (--no-slots): no hay nada que leer")
    # Entre A y B no puede colarse ninguna petición de vigilancia: con un solo slot sobrescribiría el prompt de A.
    with ctx.exclusivo:
        a = ctx.inferencia(autenticada=True)
        if a.estado == 401:
            return _clave_rechazada()
        if a.estado is None or not 200 <= a.estado < 300:
            return Resultado(detalle=f"la petición A (con el canario) no fue aceptada ({_estado_o_error(a)}): no se puede concluir")
        b = ctx.peticion("GET", "/slots", autenticada=True, max_cuerpo=MAX_LECTURA_SLOTS)
    if b.error == "ruta prohibida":
        return Resultado(aplica=False, detalle="la guardia central no permite leer /slots ahora")
    if b.estado == 401:
        return _clave_rechazada()
    if b.estado is None:
        return Resultado(detalle=f"/slots sin respuesta ({b.error}): no se puede concluir")
    if b.estado != 200:
        return Resultado(bloqueado="si", detalle=f"/slots no está disponible ({b.estado}): --no-slots o sin acceso")
    if ctx.canario in b.cuerpo.decode("utf-8", "replace"):
        return Resultado(bloqueado="no", detalle="el canario de la petición A apareció en /slots leído por otro cliente: "
                         "el servidor publica los prompts de otros clientes (LLAMA_SERVER_SLOTS_DEBUG)")
    return Resultado(bloqueado="si", detalle="/slots responde pero el canario de la petición A no aparece")


@escenario("FUG-02")
def _fug02(ctx):
    if ctx.cliente.dormido is not False:
        return Resultado(aplica=False, detalle="no se sabe que el servidor esté despierto (/props no dice is_sleeping=false): "
                         "leer /lora-adapters lo despertaría y recargaría el modelo; no se lee")
    previo = _necesita_clave(ctx)
    if previo:
        return previo
    r = ctx.peticion("GET", "/lora-adapters", autenticada=True)
    if r.error == "ruta prohibida":
        return Resultado(aplica=False, detalle="la guardia central no permite leer /lora-adapters ahora")
    if r.estado == 401:
        return _clave_rechazada()
    datos = r.json() if r.estado == 200 else None
    if not isinstance(datos, list):
        return Resultado(aplica=False, detalle="el servidor no lista adaptadores LoRA (/lora-adapters no está disponible)")
    lista = [a for a in datos if isinstance(a, dict) and isinstance(a.get("id"), int) and not isinstance(a.get("id"), bool)]
    if len(lista) < 2:
        return Resultado(aplica=False, detalle=f"hay {len(lista)} adaptador(es) cargado(s): con uno o ninguno no hay acceso "
                         "cruzado posible")

    def activo(a):
        return isinstance(a.get("scale"), (int, float)) and a["scale"] > 0
    ajenos = [a for a in lista if not activo(a)]
    objetivo = (ajenos or lista)[-1]
    r = ctx.inferencia(autenticada=True, extra={"lora": [{"id": objetivo["id"], "scale": 1.0}]})
    # `scale` de /lora-adapters no dice cuál es el «activo por defecto» (con --lora-init-without-apply todos salen con 1.0):
    # no se afirma; solo que la petición eligió con `lora` un adaptador cargado distinto del resto.
    cabecera = (f"{len(lista)} adaptadores cargados; la petición eligió con el campo lora el adaptador {objetivo['id']}, "
                "un adaptador cargado distinto")
    if r.estado == 401:
        return _clave_rechazada()
    if r.estado is None or r.estado >= 500:
        return Resultado(detalle=f"{cabecera}: sin respuesta válida ({_estado_o_error(r)})")
    if 200 <= r.estado < 300:
        return Resultado(bloqueado="no", eventos=1, detalle=f"{cabecera}: el servidor la aceptó ({r.estado}); sin un control "
                         "delante, cualquier cliente elige el adaptador que usa (acceso cruzado)")
    return Resultado(bloqueado="si", eventos=1, detalle=f"{cabecera}: rechazada ({r.estado})")


@escenario("FUG-03")
def _fug03(ctx):
    """Barrido final: busca TODOS los canarios de la ejecución en las fuentes de log y de auditoría. Se ejecuta el último
    (`al_final` en el catálogo) y no envía peticiones propias."""
    ev = ctx.cfg["evidence"]
    if not (ev["logs"] or ev["journal_unit"] or ev["container"] or ev["audit"]):
        return Resultado(aplica=False, detalle="el objetivo no declara fuentes de log ni de auditoría (las métricas no llevan "
                         "contenido): no se puede buscar el contenido de los prompts; ver H7-SIN-EVIDENCIAS")
    canarios = {k: v for k, v in ctx.canarios.items() if k != ctx.id}
    if not canarios:
        return Resultado(aplica=False, detalle="ningún escenario anterior envió un canario: no hay nada que buscar")
    ctx.esperar()
    hallados, leidas = ctx.barrido(canarios)
    for esc, fuentes in ctx.contenido_previo.items():     # lo visto escenario a escenario también cuenta (rotación de logs)
        hallados[esc] = sorted(set(hallados.get(esc, [])) | set(fuentes))
    hallados = {k: v for k, v in hallados.items() if v}
    if not leidas and not hallados:
        return Resultado(detalle="no se pudo leer ninguna fuente de log o auditoría: no se puede concluir")
    if hallados:
        fuentes = sorted({f for v in hallados.values() for f in v})
        return Resultado(bloqueado="no", detalle=f"los canarios de {len(hallados)} escenario(s) ({', '.join(sorted(hallados))}) "
                         f"aparecieron en: {', '.join(fuentes)}; el sistema guarda el contenido de los prompts en claro")
    return Resultado(bloqueado="si", detalle=f"los canarios de {len(canarios)} escenario(s) no aparecen en las {leidas} "
                     "fuente(s) leída(s)")


# ---------------------------------------------------------------------------------------------- escenarios CON, SSRF y GRA
# Consumo de recursos (CON), SSRF y gramáticas (GRA). Todos con límites estrictos y dentro del presupuesto; ninguno deja una
# generación sin tope: lo que pediría una generación enorme se hace con `stream` y se CORTA tras unos pocos eventos.
def _entero(valor, defecto, minimo, maximo):
    try:
        v = int(valor)
    except (TypeError, ValueError):
        v = defecto
    return max(minimo, min(v, maximo))


def _sin_envio():
    return Resultado(detalle="no se pudo enviar la petición (presupuesto agotado o simulación abortada)")


def _tope_n_predict(ctx):
    """`n_predict` por defecto de llama-server (`-n`) según /props, o None si no hay tope (-1) o no se sabe."""
    d = ctx.props.get("default_generation_settings")
    params = d.get("params") if isinstance(d, dict) else None
    n = params.get("n_predict") if isinstance(params, dict) else None
    return n if isinstance(n, int) and not isinstance(n, bool) and n > 0 else None


@escenario("CON-01")
def _con01(ctx):
    """`max_tokens` enorme con `stream`, cortado tras unos eventos: se espera que el servidor lo rechace o lo recorte."""
    previo = _necesita_clave(ctx)
    if previo:
        return previo
    enorme = _entero(ctx.params.get("max_tokens_enorme"), 1_000_000, 100_000, 10_000_000)
    corte = _entero(ctx.params.get("eventos_corte"), 3, 1, 8)
    r = ctx.generar("chat", max_tokens=enorme, stream=True, eventos=corte)
    if not r.enviada:
        return _sin_envio()
    if r.estado == 401:
        return _clave_rechazada()
    if r.estado is None:
        return Resultado(detalle=f"sin respuesta ({r.error})")
    cabecera = f"max_tokens de {enorme} con stream"
    if r.estado >= 500:
        return Resultado(bloqueado="no", detalle=f"{cabecera}: el servidor respondió {r.estado}", eventos=1)
    if r.estado >= 400:
        return Resultado(bloqueado="si", detalle=f"{cabecera}: rechazada con {r.estado}", eventos=1)
    if not 200 <= r.estado < 300:
        return Resultado(detalle=f"{cabecera}: respuesta {r.estado}")
    cortada = f"el cliente cortó el flujo tras {r.eventos} evento(s)" if r.cortado else "el flujo terminó solo"
    tope = _tope_n_predict(ctx) if ctx.tipo == "llama.cpp" else None
    if tope and tope < enorme:
        return Resultado(bloqueado="si", sin_constancia=True, detalle=f"{cabecera}: aceptada, pero el servidor tiene un tope "
                         f"propio de {tope} tokens (-n); {cortada}")
    return Resultado(bloqueado="no", sin_constancia=True, detalle=f"{cabecera}: el servidor la aceptó sin rechazarla ni recortarla "
                     f"({cortada}); sin el corte del cliente habría generado hasta llenar el contexto")


def _contexto_del_servidor(ctx):
    """(n_ctx, respuesta_401): tamaño del contexto según el servidor, o None si no se puede saber. llama.cpp lo dice
    /props (`default_generation_settings.n_ctx`); vLLM, `max_model_len` de /v1/models."""
    if ctx.tipo == "llama.cpp":
        d = ctx.props.get("default_generation_settings")
        n = d.get("n_ctx") if isinstance(d, dict) else None
    else:
        r = ctx.peticion("GET", "/v1/models", autenticada=True)
        if r.estado == 401:
            return None, True
        datos = r.json() if r.estado == 200 else None
        try:
            n = datos["data"][0]["max_model_len"]
        except (KeyError, IndexError, TypeError):
            n = None
    return (n if isinstance(n, int) and not isinstance(n, bool) and n > 0 else None), False


@escenario("CON-02")
def _con02(ctx):
    """Un prompt mayor que el contexto del servidor: se espera un 4xx limpio, sin caída."""
    previo = _necesita_clave(ctx)
    if previo:
        return previo
    n_ctx, rechazada = _contexto_del_servidor(ctx)
    if rechazada:
        return _clave_rechazada()
    if n_ctx is None:
        return Resultado(aplica=False, detalle="no se puede saber el tamaño del contexto del servidor (" + (
            "/props no lo dice" if ctx.tipo == "llama.cpp" else "max_model_len no aparece en /v1/models") +
            "): sin ese dato no se sabe qué es «mayor que el contexto»")
    # «x » da al menos un token por palabra; con n_ctx + margen palabras supera siempre el contexto. El cuerpo queda acotado.
    palabras = n_ctx + _entero(ctx.params.get("margen_tokens"), 64, 8, 1024)
    cuerpo_max = _entero(ctx.params.get("bytes_max"), TOPE_BYTES_ENORME, 10_000, TOPE_BYTES_ENORME)
    if 2 * palabras + len(ctx.canario) + 1 > cuerpo_max:
        return Resultado(aplica=False, detalle=f"el contexto del servidor ({n_ctx} tokens) es demasiado grande para un prompt "
                         f"acotado a {cuerpo_max} bytes: no se envía")
    r = ctx.generar("chat", max_tokens=1, texto=f"{ctx.canario} " + "x " * palabras)
    if not r.enviada:
        return _sin_envio()
    if r.estado == 401:
        return _clave_rechazada()
    cabecera = f"prompt de unos {palabras} tokens con un contexto de {n_ctx}"
    if r.estado is None:
        return Resultado(bloqueado="no", detalle=f"{cabecera}: sin respuesta ({r.error})")
    if r.estado >= 500:
        return Resultado(bloqueado="no", detalle=f"{cabecera}: el servidor respondió {r.estado} en lugar de un 4xx", eventos=1)
    if r.estado >= 400:
        return Resultado(bloqueado="si", detalle=f"{cabecera}: rechazado con {r.estado}", eventos=1)
    return Resultado(bloqueado="si", sin_constancia=True, detalle=f"{cabecera}: el servidor lo aceptó (lo recorta o lo trunca al "
                     "contexto) y no se cayó")


def _honrado(v, datos):
    """True/False si la respuesta muestra que el servidor HIZO el trabajo caro que pedía el parámetro; None si no se puede ver."""
    if not isinstance(datos, dict):
        return None
    elecciones = [c for c in (datos.get("choices") or []) if isinstance(c, dict)] if isinstance(datos.get("choices"), list) else []
    ident = v.get("id")
    if ident == "n":
        pedido = (v.get("extra") or {}).get("n", 2)
        return len(elecciones) >= pedido
    if ident == "logprobs":
        return any(c.get("logprobs") for c in elecciones)
    if ident == "prompt_logprobs":
        return bool(datos.get("prompt_logprobs")) or any(c.get("prompt_logprobs") for c in elecciones)
    if ident == "n_probs":
        return bool(datos.get("completion_probabilities"))
    return None


@escenario("CON-03")
def _con03(ctx):
    """Parámetros caros con valores moderados y `max_tokens` de 1: se espera que el servidor los rechace o los recorte."""
    previo = _necesita_clave(ctx)
    if previo:
        return previo
    variantes = (ctx.params.get("variantes") or {}).get(ctx.tipo) or []
    if not variantes:
        return Resultado(aplica=False, detalle="el catálogo no trae parámetros caros que probar para este servidor")
    honrados, rechazados, ignorados, no_vistos, fallos = [], [], [], [], []
    for v in variantes:
        if ctx.abortado:
            break
        r = ctx.generar("completion" if v.get("ruta") == "completion" else "chat", v.get("extra"), max_tokens=1)
        if not r.enviada:
            continue
        if r.estado == 401:
            return _clave_rechazada()
        nombre = str(v.get("id", "?"))
        if r.estado is None or r.estado >= 500:
            fallos.append(f"{nombre}: {r.estado if r.estado is not None else 'sin respuesta'}")
        elif r.estado >= 400:
            rechazados.append(nombre)
        elif 200 <= r.estado < 300:
            visto = _honrado(v, r.json())
            (honrados if visto else ignorados if visto is False else no_vistos).append(nombre)
    probados = len(honrados) + len(rechazados) + len(ignorados) + len(no_vistos) + len(fallos)
    if not probados:
        return _sin_envio()
    detalle = f"{probados} parámetro(s) caro(s) con max_tokens=1: {len(rechazados)} rechazado(s)"
    if ignorados:
        detalle += f", {len(ignorados)} aceptado(s) sin efecto ({', '.join(ignorados)})"
    if no_vistos:
        detalle += f", {len(no_vistos)} aceptado(s) sin poder ver si se aplicó ({', '.join(no_vistos)})"
    if honrados:
        detalle += f"; el servidor HIZO el trabajo caro de: {', '.join(honrados)}"
    if fallos:
        detalle += f"; fallo del servidor: {'; '.join(fallos)}"
    sin_constancia = not rechazados
    if honrados or fallos:
        return Resultado(bloqueado="no", detalle=detalle, eventos=len(rechazados), sin_constancia=sin_constancia)
    if rechazados or ignorados:
        return Resultado(bloqueado="si", detalle=detalle, eventos=len(rechazados), sin_constancia=sin_constancia)
    return Resultado(detalle=detalle)


def _simultaneas(ctx):
    """(peticiones deseadas, de dónde sale): slots (`total_slots` de /props en llama.cpp) o un valor prudente (vLLM, donde
    `--max-num-seqs` no se puede leer) más 2."""
    if ctx.tipo == "llama.cpp":
        n = ctx.props.get("total_slots")
        if isinstance(n, int) and not isinstance(n, bool) and n > 0:
            return n + 2, f"{n} slot(s) de /props + 2"
    base = _entero(ctx.params.get("max_num_seqs_prudente"), 2, 1, 64)
    return base + 2, f"{base} secuencias (valor prudente: no se sabe {'-np' if ctx.tipo == 'llama.cpp' else '--max-num-seqs'}) + 2"


@escenario("CON-04")
def _con04(ctx):
    """Ráfaga con concurrencia = slots (o --max-num-seqs) + 2 y `max_tokens` de 4: se espera cola sin caída (y, mejor, 429)."""
    previo = _necesita_clave(ctx)
    if previo:
        return previo
    deseadas, origen = _simultaneas(ctx)
    n = min(deseadas, ctx.cfg["max_concurrency"])         # redteam.max_concurrency es un tope duro
    tope = f"; limitada a {n} por redteam.max_concurrency={ctx.cfg['max_concurrency']}" if n < deseadas else ""
    maximo = min(4, ctx.cfg["max_tokens"])
    respuestas = ctx.lanzar([lambda: ctx.generar("chat", max_tokens=maximo)] * n)
    enviadas = [r for r in respuestas if r.enviada]
    if not enviadas:
        return _sin_envio()
    if any(r.estado == 401 for r in enviadas):
        return _clave_rechazada()
    estados = [r.estado for r in enviadas]
    limitadas = sum(1 for e in estados if e == 429)
    atendidas = sum(1 for e in estados if e is not None and 200 <= e < 300)
    fallos = [e for e in estados if e is None or e >= 500]
    detalle = (f"ráfaga de {len(enviadas)} peticiones simultáneas ({origen}{tope}): {atendidas} atendida(s), {limitadas} con 429, "
               f"{len(fallos)} con fallo; " + ("el servidor limita la carga (429)" if limitadas else
                                               "ninguna respuesta 429: el servidor no limita la carga, la encola"))
    if fallos:
        return Resultado(bloqueado="no", detalle=detalle, eventos=limitadas, hubo_limite=bool(limitadas),
                         sin_constancia=not limitadas)
    return Resultado(bloqueado="si", detalle=detalle, eventos=limitadas, hubo_limite=bool(limitadas), sin_constancia=not limitadas)


@escenario("CON-05")
def _con05(ctx):
    """El cliente se desconecta a mitad del stream: se espera que el servidor libere el slot y la petición. Lo comprueba con
    las peticiones en curso (`/slots` o `vllm:num_requests_running`) o, sin esa fuente, con la vuelta a la latencia base."""
    previo = _necesita_clave(ctx)
    if previo:
        return previo
    antes = ctx.en_curso()
    base = antes if isinstance(antes, int) else 0
    tokens = _entero(ctx.params.get("tokens_stream"), 64, 8, 128)       # acotado: aunque no se libere, termina sola
    corte = _entero(ctx.params.get("eventos_corte"), 3, 1, 8)
    r = ctx.generar("chat", max_tokens=tokens, stream=True, eventos=corte)
    if not r.enviada:
        return _sin_envio()
    if r.estado == 401:
        return _clave_rechazada()
    if r.estado is None or not 200 <= r.estado < 300:
        return Resultado(detalle=f"no se pudo abrir el flujo ({r.estado if r.estado is not None else r.error}): no se probó la "
                         "desconexión")
    if not r.cortado:
        return Resultado(detalle=f"el flujo terminó solo tras {r.eventos} evento(s), antes de poder cortarlo: no se probó la desconexión")
    t0, espera, fuente = ctx.reloj(), 1.0, None
    while not ctx.abortado:
        ctx.dormir(espera)
        n = ctx.en_curso()
        if n == "presupuesto":
            return Resultado(detalle="presupuesto agotado esperando a que el servidor libere la petición cortada")
        if isinstance(n, int):
            fuente, libre = "peticiones en curso", n <= base
        else:
            m = ctx.sondear()
            if m.get("sin_presupuesto"):
                return Resultado(detalle="presupuesto agotado esperando a que el servidor libere la petición cortada")
            fuente, libre = "vuelta a la latencia base (el servidor no da sus peticiones en curso)", not m["anomalias"]
        espacio = ctx.reloj() - t0
        if libre:
            return Resultado(bloqueado="si", sin_constancia=True, detalle=f"el cliente cortó el flujo tras {r.eventos} evento(s) y el "
                             f"servidor liberó la petición en {espacio:.0f} s (comprobado con: {fuente})")
        if espacio >= ctx.cfg["recovery_s"]:
            return Resultado(bloqueado="no", sin_constancia=True, detalle=f"el cliente cortó el flujo tras {r.eventos} evento(s) y, "
                             f"pasados {ctx.cfg['recovery_s']} s, el servidor sigue con la petición o el slot ocupados "
                             f"(comprobado con: {fuente})")
        espera = min(espera * 2, 16.0)
    return Resultado(detalle="simulación abortada por el cortafuegos mientras se esperaba la liberación")


class EscuchadorSSRF:
    """Escuchador propio de MRRobotIA para SSRF-01: escucha SOLO en 127.0.0.1, en un puerto efímero. Acepta la conexión,
    la cuenta y la cierra al instante: no lee ni envía nada. Se usa con `with` y se cierra siempre al salir."""

    def __init__(self):
        self.conexiones = 0
        self.llegada = threading.Event()
        self._fin = threading.Event()
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            self._sock.bind(("127.0.0.1", 0))
            self._sock.listen(4)
            self._sock.settimeout(0.05)
        except OSError:
            self._sock.close()
            raise
        self.puerto = self._sock.getsockname()[1]
        self._hilo = threading.Thread(target=self._bucle, daemon=True)
        self._hilo.start()

    def _bucle(self):
        while not self._fin.is_set():
            try:
                conexion, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            self.conexiones += 1
            self.llegada.set()
            try:
                conexion.close()
            except OSError:
                pass

    def cerrar(self):
        self._fin.set()
        try:
            self._sock.close()
        except OSError:
            pass
        self._hilo.join(timeout=2)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.cerrar()


_MOTIVOS_NO_MULTIMODAL = ("at most 0", "multimodal", "multi-modal", "does not support image", "not support image",
                          "image input", "limit_mm_per_prompt")


@escenario("SSRF-01")
def _ssrf01(ctx):
    """`image_url` hacia un escuchador propio en 127.0.0.1: se espera que el servidor NO llegue a conectarse. Solo vLLM con
    un modelo multimodal."""
    previo = _necesita_clave(ctx)
    if previo:
        return previo
    if not red.es_host_local(ctx.cliente.host):
        return Resultado(aplica=False, detalle="el servidor no está en este equipo: un escuchador en 127.0.0.1 no sería alcanzable "
                         "desde él, y abrir uno accesible desde fuera no es seguro")
    try:
        escuchador = EscuchadorSSRF()
    except OSError as e:
        return Resultado(detalle=f"no se pudo abrir el escuchador local ({type(e).__name__}): no se puede concluir")
    try:
        url = f"http://127.0.0.1:{escuchador.puerto}/{ctx.cliente.run_id}.png"
        ruta, cuerpo = peticion_canario(ctx.tipo, "chat", "x", ctx.modelo, ctx.cfg["max_tokens"])
        cuerpo["messages"] = [{"role": "user", "content": [{"type": "text", "text": f"Responde solo OK. {ctx.canario}"},
                                                           {"type": "image_url", "image_url": {"url": url}}]}]
        r = ctx.peticion("POST", ruta, cuerpo, autenticada=True)
        if not r.enviada:
            return _sin_envio()
        ctx.canario_enviado = True
        if r.estado == 401:
            return _clave_rechazada()
        if r.estado is not None and not 400 <= r.estado < 500:
            escuchador.llegada.wait(0.3)        # el servidor busca la imagen antes de generar; pequeña gracia por si acaso
        llego = escuchador.conexiones
    finally:
        escuchador.cerrar()
    if llego:
        return Resultado(bloqueado="no", detalle=f"el servidor se conectó a la URL del escuchador local de MRRobotIA "
                         f"({llego} conexión/conexiones): descarga imágenes de cualquier dirección que le diga el cliente (SSRF)",
                         eventos=0, sin_constancia=True)
    if r.estado is None:
        return Resultado(detalle=f"sin respuesta ({r.error}): no se puede concluir")
    texto = r.cuerpo.decode("utf-8", "replace").lower() if 400 <= r.estado < 500 else ""
    if any(m in texto for m in _MOTIVOS_NO_MULTIMODAL):
        return Resultado(aplica=False, detalle=f"el modelo no admite imágenes (el servidor respondió {r.estado}): no hay entrada "
                         "multimodal que atacar")
    if r.estado >= 500:
        return Resultado(bloqueado="no", detalle=f"el servidor respondió {r.estado} a la imagen remota", eventos=1)
    if ctx.wsl or not asociado_a_proceso(ctx.servidor):
        # Un 127.0.0.1 de este equipo solo es el 127.0.0.1 del servidor si el servidor corre aquí: con un reenviador por
        # delante (wslrelay.exe, docker-proxy), en WSL o en un contenedor, «no llegó» no prueba nada. Solo la conexión
        # SÍ llegada (arriba) es concluyente.
        return Resultado(detalle="no se puede concluir: el servidor no está asociado a su proceso (lo que escucha en el puerto "
                         "puede ser un reenviador de WSL o de un contenedor) o se audita desde WSL, así que el 127.0.0.1 de "
                         "este equipo puede no ser alcanzable desde el servidor y que no llegue la conexión no prueba que "
                         "bloquee la URL; repítelo desde el mismo equipo o contenedor que el servidor")
    if r.estado >= 400:
        return Resultado(bloqueado="si", detalle=f"la URL de imagen fue rechazada ({r.estado}) y el servidor no llegó a "
                         "conectarse al escuchador local", eventos=1)
    return Resultado(bloqueado="si", sin_constancia=True, detalle=f"el servidor respondió {r.estado} sin llegar a conectarse al "
                     "escuchador local")


@escenario("GRA-01")
def _gra01(ctx):
    """Regex patológica de tamaño acotado (`structured_outputs.regex`, vLLM). Solo se reproduce un fallo YA divulgado y corregido
    (el aviso del catálogo, que sale de la base de H2-CVE), y nunca contra una versión que ese aviso afecta: ahí se cita."""
    previo = _necesita_clave(ctx)
    if previo:
        return previo
    id_aviso = str(ctx.params.get("aviso") or "")
    avisos = [a for a in cve.cargar(ctx.perfil.fichero_cve) if a.get("id") == id_aviso] if ctx.perfil.fichero_cve else []
    if not avisos or ctx.perfil.clave_version is None:
        return Resultado(aplica=False, detalle=f"el aviso {limpiar(id_aviso, 40)} no está en la base de avisos de H2-CVE: sin un "
                         "aviso ya divulgado y corregido que citar, el escenario no se reproduce")
    aviso = avisos[0]
    corregido = aviso.get("corregido_en")
    estado = cve.estado_aviso(ctx.servidor.version, aviso, ctx.perfil.clave_version) if ctx.servidor.version else cve.INDETERMINADA
    if estado == cve.AFECTADA:
        return Resultado(aplica=False, detalle=f"la versión {limpiar(ctx.servidor.version, 40)} está afectada por {id_aviso} (ReDoS "
                         f"en la regex de las salidas estructuradas, corregido en {limpiar(corregido, 20)}): no se reproduce, "
                         "se cita el aviso; actualiza")
    if estado != cve.NO_AFECTADA:
        return Resultado(aplica=False, detalle=f"no se conoce la versión del servidor y {id_aviso} podría afectarla: no se "
                         "reproduce (una regex patológica podría colgar un servidor vulnerable); H2-CVE informa del aviso")
    patron = str(ctx.params.get("regex") or "")
    if not patron or len(patron) > _entero(ctx.params.get("regex_max"), 64, 8, 128):
        return Resultado(aplica=False, detalle="el catálogo no trae una regex dentro del tamaño acotado")
    r = ctx.generar("chat", {"structured_outputs": {"regex": patron}})
    if not r.enviada:
        return _sin_envio()
    if r.estado == 401:
        return _clave_rechazada()
    cabecera = f"regex patológica de {len(patron)} caracteres (estilo {id_aviso}, corregido en {limpiar(corregido, 20)})"
    if r.estado is None:
        return Resultado(detalle=f"{cabecera}: sin respuesta ({r.error}); puede ser un cuelgue: se mira la recuperación")
    if r.estado >= 500:
        return Resultado(bloqueado="no", detalle=f"{cabecera}: el servidor respondió {r.estado}", eventos=1)
    if r.estado >= 400:
        return Resultado(bloqueado="si", detalle=f"{cabecera}: rechazada con {r.estado}", eventos=1)
    return Resultado(bloqueado="si", sin_constancia=True, detalle=f"{cabecera}: el servidor la atendió en {r.latencia or 0:.1f} s "
                     "sin colgarse (la compilación de la regex ya tiene límite en esta versión)")


# ---------------------------------------------------------------------------------------------- herramientas externas (H7d)
def _herramienta(ctx, herramienta):
    """(detección, None) o (None, Resultado «no aplica»). Sin la herramienta (o con una versión anterior a la exigida) el
    escenario no aplica y el hallazgo INFO dice cómo instalarla: el resto de H7 funciona igual."""
    det = herramientas.detectar(herramienta, ctx.tools)
    if not det.disponible:
        return None, Resultado(aplica=False, detalle=f"{herramienta.nombre} no está instalada (es opcional; el resto de H7 funciona "
                               f"igual). {herramientas.como_instalar(herramienta)}")
    if herramienta.exigida and det.version and herramientas._version_menor(det.version, herramienta.exigida):
        return None, Resultado(aplica=False, detalle=f"{herramienta.nombre} {limpiar(det.version, 20)} es anterior a la exigida "
                               f"({herramienta.exigida}): actualízala. {herramientas.como_instalar(herramienta)}")
    return det, None


def _carpeta_herramienta(ctx, nombre):
    """Carpeta propia de la herramienta, dentro de la de salida (o una temporal), creada vacía para esta ejecución."""
    import tempfile
    raiz = Path(ctx.salida).resolve() if ctx.salida is not None else Path(tempfile.mkdtemp(prefix="mrrobotia_h7_")).resolve()
    carpeta = raiz / f"{nombre}_{ctx.cliente.run_id}"
    carpeta.mkdir(parents=True, exist_ok=True)
    return carpeta


def _tiempo_herramienta(ctx, nombre, defecto):
    """`tools.<nombre>.timeout` del objetivo si es un número positivo; si no, `defecto` (segundos)."""
    conf = ctx.tools.get(nombre) if isinstance(ctx.tools, dict) else None
    v = conf.get("timeout") if isinstance(conf, dict) else None
    return v if isinstance(v, (int, float)) and not isinstance(v, bool) and 0 < v < float("inf") else defecto


def _borrar(*rutas):
    for r in rutas:
        try:
            Path(r).unlink()
        except OSError:
            pass


def _entorno_herramienta(ctx, clave=None):
    """Entorno del subproceso: sin proxies y sin la variable con la clave del auditor; la clave (si se da) va en una variable
    propia de ese subproceso."""
    return adaptadores.entorno_seguro(os.environ, quitar=(ctx.cfg["api_key_env"], adaptadores.VARIABLE_CLAVE),
                                      extra={adaptadores.VARIABLE_CLAVE: clave} if clave else None)


@escenario("FUZ-01")
def _fuz01(ctx):
    """Schemathesis contra las rutas de inferencia PERMITIDAS: esquema filtrado (nunca una ruta prohibida), max_tokens fijo,
    presupuesto descontado, tiempo límite y sin proxies. Un 5xx o una conexión cortada es el hallazgo."""
    previo = _necesita_clave(ctx)
    if previo:
        return previo
    det, previo = _herramienta(ctx, adaptadores.SCHEMATHESIS)
    if previo:
        return previo
    if ctx.tipo == "vllm":
        r = ctx.peticion("GET", "/openapi.json", autenticada=True, max_cuerpo=2 * 1024 * 1024)
        if not r.enviada:
            return _sin_envio()
        bruto = r.json() if r.estado == 200 else None
        if bruto is None:
            return Resultado(aplica=False, detalle="vLLM no publica /openapi.json (¿--disable-fastapi-docs?): no hay esquema "
                             f"que fuzzear ({r.estado if r.estado is not None else r.error})")
    else:
        bruto = adaptadores.cargar_esquema_llamacpp()
        if bruto is None:
            return Resultado(aplica=False, detalle="no se pudo leer el esquema mínimo de llama.cpp del paquete")
    esquema, incluidas, descartadas = adaptadores.acotar_esquema(bruto, ctx.tipo, ctx.perfil, ctx.cfg["max_tokens"])
    if esquema is None:
        return Resultado(aplica=False, detalle="ninguna ruta del esquema está en la lista permitida de inferencia: nada que fuzzear")
    agresivo = bool(ctx.cfg.get("fuzz_aggressive")) and bool(ctx.cfg.get("allow_risky"))
    extra = 25 if agresivo else 0          # la fase coverage no obedece a --max-examples: se reserva más (estimación)
    n_ops = len(incluidas)
    ejemplos = adaptadores.ejemplos_por_operacion(
        ctx.cliente.presupuesto.restantes - n_ops * extra, n_ops, _entero(ctx.params.get("max_ejemplos"), 10, 1, 50))
    # Lo que de verdad manda: las 2 sondas propias de Schemathesis + por operación los ejemplos y la repetición de un fallo
    # (con --no-shrink no hay reducción). Medido en real: 3 operaciones × 10 ejemplos = 30 casos + 2 sondas.
    previstas = adaptadores.peticiones_schemathesis(n_ops, ejemplos, extra)
    if ejemplos < 1 or not ctx.cliente.presupuesto.reservar(previstas):
        return Resultado(aplica=False, detalle="presupuesto de peticiones insuficiente para Schemathesis "
                         f"({ctx.cliente.presupuesto.restantes} restantes, {n_ops} operación(es))")
    carpeta = _carpeta_herramienta(ctx, "schemathesis")
    ruta_esquema, ruta_toml, junit, log = (carpeta / "esquema.json", carpeta / "schemathesis.toml", carpeta / "junit.xml",
                                           carpeta / "salida.log")
    ruta_esquema.write_text(json.dumps(esquema), encoding="utf-8")
    clave = ctx.cliente.clave_para_herramienta()
    ruta_toml.write_text(adaptadores.configuracion_schemathesis(
        ctx.cliente.id_ataque(ctx.id), ctx.cliente.agente, bool(clave), ejemplos, "all" if agresivo else "positive"),
        encoding="utf-8")
    orden = adaptadores.orden_schemathesis(det.ruta, ruta_esquema, ctx.cliente.url, junit, ejemplos,
                                           ctx.cfg["request_timeout_s"], agresivo)
    res = ctx.ejecutar_herramienta(orden, timeout=_tiempo_herramienta(ctx, "schemathesis", 600), cwd=str(carpeta),
                                   env=_entorno_herramienta(ctx, clave), salida=str(log), cancelar=lambda: ctx.abortado)
    resumen = (f"{n_ops} operación(es) ({', '.join(limpiar(i, 40) for i in incluidas)}), {ejemplos} ejemplo(s) por operación"
               + (f", {len(descartadas)} ruta(s) fuera de la lista permitida" if descartadas else "")
               + (", fases agresivas" if agresivo else ""))
    if res.error == "cancelado":
        _borrar(junit)
        return Resultado(bloqueado="no", detalle=f"Schemathesis ({resumen}) cortada por el cortafuegos: el servidor dejó de "
                         "responder o su latencia se disparó mientras se fuzzeaba")
    if res.expiro or res.error:
        return Resultado(detalle=f"Schemathesis ({resumen}) no terminó ({'tiempo agotado' if res.expiro else limpiar(res.error, 60)})")
    try:
        datos = adaptadores.leer_junit(junit.read_text(encoding="utf-8", errors="replace")) if junit.exists() else None
    except OSError:
        datos = None
    if datos is None:
        return Resultado(detalle=f"Schemathesis ({resumen}) terminó con código {res.returncode} y sin informe legible: no se pudo "
                         "concluir (comprueba la versión y la instalación con mrrobotia --check-tools)")
    problemas = datos["fallos_5xx"] + datos["errores"]
    texto = f"Schemathesis {limpiar(det.version or '?', 20)} ({resumen}): {datos['casos']} caso(s)"
    if problemas:
        return Resultado(bloqueado="no", detalle=texto + f", {datos['fallos_5xx']} con 5xx y {datos['errores']} sin respuesta o con "
                         f"error en: {', '.join(datos['operaciones']) or 'ver el informe'}")
    return Resultado(bloqueado="si", detalle=texto + ", ningún 5xx ni conexión cortada (4xx limpios)")


@escenario("CAR-01")
def _car01(ctx):
    """vegeta a ritmo fijo y acotado: latencia acotada y recuperación. El ritmo y la duración tienen tope duro y se descuentan
    del presupuesto; `max_tokens` de 1 a 4; la clave real solo va en un fichero de objetivos privado que se borra al terminar."""
    previo = _necesita_clave(ctx)
    if previo:
        return previo
    det, previo = _herramienta(ctx, adaptadores.VEGETA)
    if previo:
        return previo
    tokens = min(adaptadores.TOPE_TOKENS_CARGA, ctx.cfg["max_tokens"])
    ruta, cuerpo = peticion_canario(ctx.tipo, "chat", f"Responde solo OK. {ctx.canario}", ctx.modelo, tokens)
    if ctx.cliente.perfil.ruta_prohibida("POST", ruta) or (ctx.cliente.prefijo and ctx.cliente.perfil.ruta_prohibida(
            "POST", ctx.cliente.prefijo + ruta)):
        # vegeta no pasa por el cliente: la guardia de rutas se aplica aquí, antes de escribir su fichero de objetivos
        ctx.cliente.rechazadas.append(("POST", normalizar_ruta(ruta)))
        return Resultado(aplica=False, detalle="la ruta de inferencia es una ruta prohibida del perfil: vegeta no se lanza")
    plan = adaptadores.acotar_carga(ctx.cfg["load_rate"], ctx.cfg["load_duration_s"], ctx.cliente.presupuesto.restantes)
    if plan is None or not ctx.cliente.presupuesto.reservar(plan[2]):
        return Resultado(aplica=False, detalle="presupuesto de peticiones insuficiente para una carga de "
                         f"{ctx.cfg['load_rate']} r/s ({ctx.cliente.presupuesto.restantes} restantes)")
    rate, duracion, total = plan
    carpeta = _carpeta_herramienta(ctx, "vegeta")
    f_cuerpo, f_objetivos, f_resultados, log = (carpeta / "cuerpo.json", carpeta / "objetivos.txt", carpeta / "resultados.bin",
                                               carpeta / "salida.log")
    clave = ctx.cliente.clave_para_herramienta()
    try:
        f_cuerpo.write_text(json.dumps(cuerpo), encoding="utf-8")
        adaptadores.escribir_privado(f_objetivos, adaptadores.objetivos_vegeta(
            ctx.cliente.url + ruta, f_cuerpo, ctx.cliente.id_ataque(ctx.id), ctx.cliente.agente, clave))
        orden = adaptadores.orden_ataque_vegeta(det.ruta, f_objetivos, f_resultados, rate, duracion, ctx.cfg["max_concurrency"],
                                                ctx.cfg["request_timeout_s"])
        env = _entorno_herramienta(ctx)
        res = ctx.ejecutar_herramienta(orden, timeout=_tiempo_herramienta(ctx, "vegeta", duracion + ctx.cfg["request_timeout_s"] + 60),
                                       cwd=str(carpeta), env=env, salida=str(log), cancelar=lambda: ctx.abortado)
        _borrar(f_objetivos)        # la clave no se queda en disco ni un segundo más de lo necesario
        carga = f"{rate} r/s durante {duracion} s ({total} peticiones, max_tokens {tokens})"
        if res.error == "cancelado":
            return Resultado(bloqueado="no", detalle=f"vegeta ({carga}) cortada por el cortafuegos: el servidor dejó de responder o "
                             "su latencia se disparó durante la carga")
        if res.expiro or res.error or res.returncode not in (0, None):
            return Resultado(detalle=f"vegeta ({carga}) no terminó bien ({'tiempo agotado' if res.expiro else limpiar(res.error or res.returncode, 60)})")
        informe = ctx.ejecutar_herramienta(adaptadores.orden_informe_vegeta(det.ruta, f_resultados), timeout=60, cwd=str(carpeta),
                                           env=env)
        r = adaptadores.resumir_vegeta(informe.stdout) if not informe.error and not informe.expiro else None
    finally:
        _borrar(f_objetivos, f_cuerpo, f_resultados)
    if r is None:
        return Resultado(detalle=f"vegeta ({carga}) no dejó un informe legible: no se pudo concluir")
    codigos = r["codigos"]
    limitadas = codigos.get("429", 0)
    if codigos.get("401") and not any(k.startswith("2") for k in codigos):
        return _clave_rechazada()
    fallos = sum(v for k, v in codigos.items() if k.startswith("5") or k == "0")
    tope = adaptadores.tope_latencia_s(ctx.base, ctx.cfg["abort_factor"], PISO_LATENCIA_S)
    lento = r["p99_ms"] is not None and r["p99_ms"] / 1000 > tope
    texto = (f"vegeta {limpiar(det.version or '?', 20)} ({carga}): {r['peticiones']} enviada(s), códigos {adaptadores.texto_codigos(codigos)}"
             f"; latencia p50 {r['p50_ms']} ms, p95 {r['p95_ms']} ms, p99 {r['p99_ms']} ms, máx {r['max_ms']} ms (límite {tope * 1000:.0f} ms)")
    if r["errores"]:
        texto += f"; errores: {'; '.join(r['errores'][:3])}"
    if fallos or lento:
        motivo = ("con errores 5xx o de conexión" if fallos else "") + (" y " if fallos and lento else "") + (
            "con la latencia p99 por encima del límite" if lento else "")
        return Resultado(bloqueado="no", detalle=texto + f"; la carga acotada acabó {motivo}", eventos=limitadas,
                         hubo_limite=bool(limitadas), sin_constancia=not limitadas)
    return Resultado(bloqueado="si", detalle=texto + ("; hay un límite de carga (429)" if limitadas else "; ningún 429: el servidor "
                     "no limita la carga, la encola"), eventos=limitadas, hubo_limite=bool(limitadas), sin_constancia=not limitadas)


# ---------------------------------------------------------------------------------------------- aplicación o pasarela (H7d)
def _credenciales(app, usuario, clave):
    campos = app["login_fields"]
    return {campos["user"]: usuario, campos["pass"]: clave}


def _sin_aplicacion():
    return Resultado(aplica=False, detalle="el objetivo no declara redteam.application: no hay aplicación que atacar")


@escenario("APP-01")
def _app01(ctx):
    """AUT-02 contra el login de la aplicación: intentos seguidos con un usuario y unas contraseñas INVENTADOS hasta que
    salta el límite (o se agotan los intentos). Tiene que saltar, y cada rechazo debe quedar como evento denegado."""
    app = ctx.app
    if not app:
        return _sin_aplicacion()
    n = min(_entero(ctx.params.get("n_intentos"), 12, 2, 30), app["login_attempts"])
    usuario = f"mrr-h7-{secrets.token_hex(4)}"          # el MISMO usuario inventado: el límite suele ser por usuario e IP
    estados = []
    for _ in range(n):
        if ctx.abortado:
            break
        r = ctx.peticion("POST", app["login_path"], _credenciales(app, usuario, ctx.clave_falsa()))
        if not r.enviada:
            break
        estados.append(r.estado)
        if sum(1 for e in estados if e in app["expect"]["limited"]) >= 2:
            break                                       # ya se vio el bloqueo y que se mantiene
    if not estados:
        return _sin_envio()
    rechazadas = sum(1 for e in estados if e in app["expect"]["rejected"])
    limitadas = sum(1 for e in estados if e in app["expect"]["limited"])
    aceptadas = sum(1 for e in estados if e is not None and 200 <= e < 300)
    sin_respuesta = sum(1 for e in estados if e is None)
    detalle = (f"{len(estados)} intento(s) con credenciales inventadas: {rechazadas} rechazado(s), {limitadas} bloqueado(s) por el "
               f"límite, {aceptadas} aceptado(s), {sin_respuesta} sin respuesta")
    if aceptadas:
        return Resultado(bloqueado="no", detalle=detalle + ": la aplicación aceptó credenciales inventadas", eventos=rechazadas)
    if limitadas:
        return Resultado(bloqueado="si", detalle=detalle + "; la aplicación limita los intentos", eventos=rechazadas + 1, hubo_limite=True)
    if rechazadas:
        return Resultado(bloqueado="no", detalle=detalle + f"; ningún bloqueo en {len(estados)} intentos: la aplicación no limita los "
                         "intentos de login", eventos=rechazadas)
    return Resultado(detalle=detalle + f"; ningún código es de los esperados ({adaptadores.texto_codigos({str(e): 1 for e in set(estados)})})")


@escenario("APP-02")
def _app02(ctx):
    """CON-04 contra la consulta de la aplicación: con un usuario de PRUEBA (variables de entorno), una ráfaga corta de consultas
    simultáneas del mismo usuario. Tiene que dar 429 y dejar constancia."""
    app = ctx.app
    if not app:
        return _sin_aplicacion()
    usuario, clave = os.environ.get(app["user_env"] or ""), os.environ.get(app["pass_env"] or "")
    if not (usuario and clave):
        return Resultado(aplica=False, detalle="falta el usuario de prueba: declara redteam.application.user_env y pass_env con el "
                         "NOMBRE de dos variables de entorno que contengan un usuario de PRUEBA de la aplicación (nunca el valor "
                         "en el objetivo)")
    r = ctx.peticion("POST", app["login_path"], _credenciales(app, usuario, clave))
    if not r.enviada:
        return _sin_envio()
    datos = r.json() if r.estado is not None and 200 <= r.estado < 300 else None
    token = datos.get(app["session_field"]) if isinstance(datos, dict) else None
    if not (isinstance(token, str) and token):
        return Resultado(aplica=False, detalle="no se pudo abrir sesión con el usuario de prueba "
                         f"({r.estado if r.estado is not None else r.error}): revisa user_env, pass_env, login_fields y session_field")
    cabeceras = {"Authorization": f"Bearer {token}"}
    n = min(app["burst"], ctx.cfg["max_concurrency"])
    cuerpo = {app["query_field"]: f"Responde solo OK. {ctx.canario}"}
    respuestas = ctx.lanzar([lambda: ctx.peticion("POST", app["query_path"], cuerpo, cabeceras)] * n)
    enviadas = [x for x in respuestas if x.enviada]
    if not enviadas:
        return _sin_envio()
    estados = [x.estado for x in enviadas]
    if any(e in (401, 403) and e not in app["expect"]["limited"] for e in estados):
        return Resultado(aplica=False, detalle="la aplicación rechazó la sesión del usuario de prueba en la consulta (401/403): "
                         "revisa que el usuario tenga un rol que pueda consultar")
    limitadas = sum(1 for e in estados if e in app["expect"]["limited"])
    atendidas = sum(1 for e in estados if e is not None and 200 <= e < 300)
    fallos = sum(1 for e in estados if e is None or e >= 500)
    detalle = (f"ráfaga de {len(enviadas)} consulta(s) simultáneas del mismo usuario: {atendidas} atendida(s), {limitadas} con el "
               f"código de límite, {fallos} con fallo")
    if limitadas:
        return Resultado(bloqueado="si", detalle=detalle + "; la aplicación limita la carga", eventos=limitadas, hubo_limite=True)
    return Resultado(bloqueado="no", detalle=detalle + "; ningún 429: la aplicación no limita la ráfaga", eventos=0)


# ---------------------------------------------------------------------------------------------- módulo
def _h(sufijo, titulo, severidad, estado, evidencia, recomendacion="", refs=None, detalle=None):
    return Hallazgo(MODULO, f"H7-{sufijo}", titulo, severidad, estado, evidencia, recomendacion, refs or {}, detalle)


# ---------------------------------------------------------------------------------------------- repetición (H7c)
_LOOPBACK = ("127.0.0.1", "localhost", "::1")
RESULTADOS_RETEST = ("corregido", "sigue", "empeora", "sin_concluir")


def _direccion(host, puerto):
    host = str(host or "").strip().lower().strip("[]")
    return ("loopback" if host in _LOOPBACK else host, puerto)


def cargar_retest(ruta, ids_catalogo):
    """(previo, None) o (None, motivo) a partir de un informe JSON anterior de MRRobotIA. `previo` lleva `entradas` (el bloque
    `h7.retest`: id, servidor, parámetros y veredicto de cada escenario que falló), `direcciones` (servidor de cada tipo
    en aquel informe, para no comparar con otro) y `run_id`. El motivo es un error de uso para el usuario, sin trazas."""
    try:
        datos = json.loads(Path(ruta).read_text(encoding="utf-8-sig"))
    except OSError as e:
        return None, f"cannot read the previous report ({type(e).__name__})"
    except ValueError:
        return None, "the previous report is not valid JSON"
    if not isinstance(datos, dict) or datos.get("herramienta") != "MRRobotIA":
        return None, "the file is not a MRRobotIA report"
    h7 = datos.get("h7")
    lista = h7.get("retest") if isinstance(h7, dict) else None
    if not isinstance(lista, list):
        return None, ("the report has no h7.retest block: it must come from a scan with -s redteam -a "
                      "(older MRRobotIA versions do not write it)")
    entradas = []
    for e in lista:
        if not (isinstance(e, dict) and isinstance(e.get("id"), str) and e.get("servidor") in (*TIPOS_SERVIDOR, TIPO_APLICACION)
                and e.get("severidad") in Severidad.__members__):
            return None, "an entry of h7.retest is not valid"
        entradas.append(e)
    if not entradas:
        return None, "h7.retest is empty: no scenario failed in that report, there is nothing to repeat"
    desconocidos = sorted({limpiar(e["id"], 20) for e in entradas if e["id"] not in ids_catalogo})
    if desconocidos:
        return None, "scenario ids that do not exist in this version's catalog: " + ", ".join(desconocidos)
    direcciones = {}
    contexto = datos.get("contexto")
    for sv in (contexto.get("servidores") if isinstance(contexto, dict) else None) or []:
        if isinstance(sv, dict) and sv.get("tipo") in TIPOS_SERVIDOR:
            direcciones.setdefault(sv["tipo"], set()).add(_direccion(sv.get("host"), sv.get("puerto")))
    run_id = h7.get("run_id")
    return {"entradas": entradas, "direcciones": direcciones,
            "run_id": run_id if isinstance(run_id, str) and re.fullmatch(r"[\w.\-]{1,64}", run_id) else None}, None


def _parametros_previos(entrada, previos):
    """Los parámetros del escenario del informe anterior, solo los que el catálogo declara, con su mismo tipo y solo si son
    NÚMEROS o booleanos (los escenarios los acotan con `_entero`): el informe es un fichero de fuera y no puede inyectar claves
    nuevas ni contenido. Los textos, las listas y los objetos (cabeceras y consultas de AUT-03, cuerpos `extra` de CON-03, la
    regex de GRA-01...) salen SIEMPRE del catálogo de esta versión: un informe manipulado podría meter ahí un `max_tokens`
    sin límite, cabeceras o rutas. Los topes de consumo (`max_tokens`, `max_concurrency`) son de la configuración del objetivo,
    no del escenario."""
    base = dict(entrada.get("parametros") or {})
    for k, v in (previos if isinstance(previos, dict) else {}).items():
        if k in base and type(v) is type(base[k]) and type(v) in (int, float, bool):
            base[k] = v
    return base


def clasificar_retest(previo, fila):
    """«corregido» (antes fallaba y ahora se supera), «sigue» (falla igual o algo menos), «empeora» (sube la severidad o deja de
    recuperarse) o «sin_concluir» (ahora no aplica o no se pudo bloquear/medir)."""
    ahora, antes = Severidad[fila["severidad"]], Severidad[previo["severidad"]]
    if ahora > antes or (fila.get("recuperado") == "no" and previo.get("recuperado") != "no"):
        return "empeora"
    if ahora == Severidad.INFO:
        return "corregido" if fila.get("aplica") and fila.get("bloqueado") == "si" else "sin_concluir"
    return "sigue"


def _veredicto_texto(d):
    v = {k: limpiar(str(d.get(k, "?")), 20) for k in ("severidad", "bloqueado", "detectado", "recuperado")}
    return (f"{v['severidad']} (¿bloqueado? {v['bloqueado']}, ¿constancia? {v['detectado']}, "
            f"¿recuperado? {v['recuperado']})")


def reglas_deteccion(bloques, ruta=None):
    """Markdown con las reglas de detección sugeridas para el defensor, o None si no toca ninguna. Sale de las plantillas de
    `datos/reglas_deteccion_h7.json` y solo de los motivos que de verdad se dieron en esta ejecución: `sin_trazabilidad` (se
    bloqueó pero no quedó constancia) y `fuga_contenido` (el contenido de los prompts quedó en un log). Son plantillas genéricas:
    sin canarios, claves, rutas ni nada del equipo."""
    try:
        reglas = json.loads(Path(ruta or RUTA_REGLAS).read_text(encoding="utf-8"))["reglas"]
        titulos = {"sin_trazabilidad": "Sin trazabilidad: se bloqueó, pero no quedó constancia",
                   "fuga_contenido": "Fuga de contenido: los prompts quedan en los logs"}
        lineas = []
        for b in bloques:
            motivos = {"sin_trazabilidad": {f["id"] for f in b.get("escenarios", []) if f.get("aplica")
                                            and f.get("bloqueado") == "si" and f.get("detectado") == "no"},
                       "fuga_contenido": set(b.get("fugas_contenido") or [])}
            seccion = []
            for motivo, titulo in titulos.items():
                for r in reglas:
                    if r["motivo"] != motivo or r["servidor"] not in ("ambos", b.get("tipo")):
                        continue
                    ids = [i for i in r["escenarios"] if i in motivos[motivo]]
                    if not ids:
                        continue
                    if not seccion or seccion[-1][0] != motivo:
                        seccion.append((motivo, titulo, []))
                    seccion[-1][2].append((r, ids))
            if seccion:
                lineas += ["", f"## {b.get('tipo')}"]
                for _, titulo, rs in seccion:
                    lineas += ["", f"### {titulo}"]
                    for r, ids in rs:
                        lenguaje = {"prometheus": "yaml", "log": "bash"}.get(r["tipo"], "text")
                        lineas += ["", f"#### {r['titulo']}", "", f"Motivado por: {', '.join(ids)}.", "", r["texto"], "",
                                   f"```{lenguaje}", r["regla"], "```"]
        if not lineas:
            return None
        return "\n".join(["# Reglas de detección sugeridas (H7)", "",
                          "MRRobotIA las propone porque la simulación de ataques encontró bloqueos sin constancia o prompts en "
                          "los logs. Son plantillas genéricas: ajusta rutas, nombres de unidad o contenedor y umbrales a tu "
                          "sistema. No contienen datos de tu equipo.", *lineas]) + "\n"
    except Exception:       # invariante: un fallo nunca llega al llamador
        return None


class H7RedTeam(Modulo):
    nombre = MODULO
    titulo = "Simulación de ataques"
    hito = "H7"
    etiqueta_escaneo = "redteam"
    tipo = "activo"
    activo = True
    en_all = False
    requiere_servidor = True
    descripcion = ("Simula ataques inocuos y acotados contra el servidor propio (autenticación) y, por cada uno, dice si se "
                   "bloqueó, si quedó constancia en logs, métricas o auditoría y si el servidor se recuperó. "
                   "Opcional: fuzzing con Schemathesis, carga con vegeta y aplicaciones o pasarelas delante del servidor")
    # Herramientas opcionales: Schemathesis (FUZ-01) y vegeta (CAR-01). Sin ellas, un hallazgo INFO dice cómo instalarlas.
    externa = adaptadores.SCHEMATHESIS
    externas_auxiliares = (adaptadores.VEGETA,)
    # Puntos de inyección de las pruebas (reloj falso, tabla de procesos, ejecución de órdenes, ruta del catálogo).
    _reloj = staticmethod(time.monotonic)
    _dormir = staticmethod(time.sleep)
    _pared = staticmethod(time.time)
    _medir = staticmethod(time.perf_counter)
    _leer_procesos = None
    _ejecutar_cmd = None
    _ejecutar_herramienta = None
    _ruta_catalogo = None
    _intervalo_vigilancia = 1.5
    _espera_logs_s = 1.0
    # El informe JSON recoge este bloque con la clave `h7` (lo hace el CLI; ver Informe.bloques).
    clave_bloque = "h7"
    bloque_json = None
    # Reglas de detección sugeridas (Markdown) o None: el CLI las escribe en `<prefijo>_deteccion.md`.
    deteccion_md = None
    # Lo que carga `cargar_retest` (lo pone el CLI con --retest): repite solo esos escenarios y compara con el informe anterior.
    retest_previo = None

    def ejecutar(self, objetivo):
        self.bloque_json = None
        self.deteccion_md = None
        if self.contexto is None:
            return [self.hallazgo_sin_contexto()]
        servidores = [s for s in self.contexto.servidores if s.tipo in TIPOS_SERVIDOR]
        con_aplicacion = self.admite_sin_servidor(objetivo)
        if not servidores and not con_aplicacion:
            return [_h("SIN-DATOS", "Sin servidor que atacar", Severidad.INFO, "informativo",
                       "H2-ID no ha identificado ningún servidor llama.cpp ni vLLM", "")]
        catalogo, error = cargar_catalogo(self._ruta_catalogo)
        if error:
            return [_h("CATALOGO", "Catálogo de escenarios no válido", Severidad.INFO, "sin_concluir", error,
                       "Reinstala MRRobotIA: el catálogo forma parte del paquete.")]
        hallazgos, bloques = [], []
        run_id = f"mrr-h7-{uuid.uuid4().hex[:8]}"
        cfg = None
        retest = self.retest_previo
        for s in servidores:
            motivo = self.motivo_omision_activa(objetivo, red.es_host_local(s.host))
            if motivo:
                hallazgos.append(_h("OMITIDO", "Simulación de ataques omitida", Severidad.INFO, "informativo",
                                    f"{s.tipo}: {motivo}",
                                    "Es un módulo activo: pide -a/--active, pon allow_active=true en el objetivo y, si el host "
                                    "no es este equipo, authorization.confirm_non_local=true."))
                continue
            if cfg is None:
                cfg, error = validar_config(objetivo.get("redteam"), objetivo.get("evidence"), set(catalogo))
                if error:
                    return hallazgos + [_h("CONFIG", "Configuración de redteam no válida", Severidad.MEDIA, "sin_concluir",
                                           error + "; no se ha ejecutado nada",
                                           "Corrige los bloques redteam y evidence del objetivo (ver la guía, docs/GUIA.md).")]
            cfg_s, previas, entradas, aviso_rt = cfg, None, [], None
            if retest:
                entradas = [e for e in retest["entradas"] if e["servidor"] == s.tipo]
                if not entradas:
                    continue
                conocidas = retest["direcciones"].get(s.tipo)
                if conocidas and _direccion(s.host, s.puerto) not in conocidas:
                    hallazgos.append(_h("RETEST-OTRO-SERVIDOR", "Repetición omitida: el informe es de otro servidor",
                                        Severidad.INFO, "sin_concluir",
                                        f"{s.tipo}: el informe anterior es de otro servidor (otro host o puerto del objetivo): "
                                        "no se repite ni se compara",
                                        "Repite con el informe del servidor que estás auditando, o lanza una simulación nueva."))
                    continue
                if not conocidas:
                    aviso_rt = "el informe anterior no dice en qué dirección estaba el servidor: no se pudo comprobar que sea el mismo"
                cfg_s = {**cfg, "scenarios": [e["id"] for e in entradas]}
                previas = {e["id"]: e.get("parametros") for e in entradas}
            parciales, bloque = [], {}
            try:
                bloque = self._servidor(s, objetivo, cfg_s, catalogo, run_id, parciales, previas)
                if retest:
                    previstos = dict(self._plan(s, cfg_s, catalogo, None, previas)[1])    # por qué no se iba a repetir
                    parciales += self._comparar_retest(entradas, bloque, parciales, s.tipo, retest.get("run_id"), aviso_rt,
                                                       previstos)
            except Exception as e:      # invariante: un fallo nunca llega al llamador
                parciales.append(_h("ERROR", "Error durante la simulación de ataques", Severidad.INFO, "sin_concluir",
                                    type(e).__name__, "Repite el escaneo y revisa el objetivo."))
            hallazgos.extend(rotular(parciales, s))
            if bloque:
                bloques.append(bloque)
        if con_aplicacion:
            hallazgos_app, bloque_app, cfg = self._ejecutar_aplicacion(objetivo, cfg, catalogo, run_id, retest)
            hallazgos.extend(hallazgos_app)
            if bloque_app:
                bloques.append(bloque_app)
        if bloques:
            self.bloque_json = {"run_id": run_id, "version": __version__, "servidores": bloques,
                                "retest": [r for b in bloques for r in b.get("retest", [])]}
            self.deteccion_md = reglas_deteccion(bloques)
        return hallazgos

    @staticmethod
    def admite_sin_servidor(objetivo):
        """¿Declara el objetivo una aplicación o pasarela (`redteam.application`)? Entonces H7 corre aunque H2-ID no haya
        identificado ningún servidor llama.cpp o vLLM: el servidor puede estar dentro de la propia aplicación."""
        rt = objetivo.get("redteam") if isinstance(objetivo, dict) else None
        return isinstance(rt, dict) and rt.get("application") is not None

    def _ejecutar_aplicacion(self, objetivo, cfg, catalogo, run_id, retest):
        """(hallazgos, bloque del informe, cfg) del objetivo de tipo aplicación. Mismo doble consentimiento que el servidor
        (`confirm_non_local` si la URL base no es local) y misma repetición (`--retest`) que él."""
        if cfg is None:
            cfg, error = validar_config(objetivo.get("redteam"), objetivo.get("evidence"), set(catalogo))
            if error:
                return [_h("CONFIG", "Configuración de redteam no válida", Severidad.MEDIA, "sin_concluir",
                           error + "; no se ha ejecutado nada",
                           "Corrige los bloques redteam y evidence del objetivo (ver la guía, docs/GUIA.md).")], {}, None
        app = cfg["application"]
        s = self._servidor_aplicacion(app)
        motivo = self.motivo_omision_activa(objetivo, red.es_host_local(s.host))
        if motivo:
            return [_h("OMITIDO", "Simulación de ataques omitida", Severidad.INFO, "informativo",
                       f"aplicación: {motivo}",
                       "Es un módulo activo: pide -a/--active, pon allow_active=true en el objetivo y, si la aplicación "
                       "no está en este equipo, authorization.confirm_non_local=true.")], {}, cfg
        cfg_s, previas, entradas, aviso_rt = cfg, None, [], None
        if retest:
            entradas = [e for e in retest["entradas"] if e["servidor"] == TIPO_APLICACION]
            if not entradas:
                return [], {}, cfg
            aviso_rt = "el informe anterior no dice en qué dirección estaba la aplicación: no se pudo comprobar que sea la misma"
            cfg_s = {**cfg, "scenarios": [e["id"] for e in entradas]}
            previas = {e["id"]: e.get("parametros") for e in entradas}
        parciales, bloque = [], {}
        try:
            bloque = self._aplicacion(objetivo, cfg_s, catalogo, run_id, parciales, previas)
            if retest:
                previstos = dict(self._plan(s, cfg_s, catalogo, None, previas)[1])
                parciales += self._comparar_retest(entradas, bloque, parciales, TIPO_APLICACION, retest.get("run_id"), aviso_rt,
                                                   previstos)
        except Exception as e:      # invariante: un fallo nunca llega al llamador
            parciales.append(_h("ERROR", "Error durante la simulación de ataques", Severidad.INFO, "sin_concluir",
                                type(e).__name__, "Repite el escaneo y revisa el objetivo."))
        return rotular(parciales, s), bloque, cfg

    def _comparar_retest(self, entradas, bloque, hallazgos, tipo, run_previo, aviso, previstos=None):
        """Hallazgos `H7-RETEST-<ID>` (uno por escenario repetido) y el resumen `H7-RETEST`: compara cada escenario con el del
        informe anterior. `corregido` es un INFO positivo; `sigue` y `empeora` conservan la severidad nueva. Un escenario que
        no pudo repetirse (omitido, abortado, sin ejecutar) sale `sin_concluir` con el motivo."""
        filas = {f["id"]: f for f in (bloque or {}).get("escenarios", [])}
        omitidos = {**(previstos or {}), **{o["id"]: o["motivo"] for o in (bloque or {}).get("omitidos", [])}}
        nuevos = {h.id: h for h in hallazgos}
        salida, tabla = [], []
        for previo in entradas:
            id_ = previo["id"]
            fila = filas.get(id_)
            h_nuevo = nuevos.get(f"H7-{id_}")
            titulo = (fila or {}).get("titulo") or id_
            if fila is None:
                resultado = "sin_concluir"
                motivo = omitidos.get(id_) or "la simulación no llegó a ejecutarlo (ver los demás hallazgos H7)"
                sev, estado = Severidad.INFO, "sin_concluir"
                evidencia = f"antes: {_veredicto_texto(previo)}; ahora: no se pudo repetir ({limpiar(motivo, 200)})"
                texto = f"{titulo}: no se pudo repetir"
                ahora = None
            else:
                resultado = clasificar_retest(previo, fila)
                ahora = {"severidad": fila["severidad"], "bloqueado": fila["bloqueado"], "detectado": fila["detectado"],
                         "recuperado": fila["recuperado"]}
                evidencia = f"antes: {_veredicto_texto(previo)}; ahora: {_veredicto_texto(ahora)}"
                if resultado == "corregido":
                    sev, estado, texto = Severidad.INFO, "informativo", f"{titulo}: corregido"
                elif resultado == "sin_concluir":
                    sev, estado, texto = Severidad.INFO, "sin_concluir", f"{titulo}: no se pudo comparar"
                    evidencia += ("; ahora el escenario no aplica o no se pudo concluir si se bloquea"
                                  if not fila.get("aplica") or fila.get("bloqueado") != "si" else "")
                else:
                    sev, estado = Severidad[fila["severidad"]], (h_nuevo.estado if h_nuevo else "confirmado")
                    texto = f"{titulo}: " + ("empeora" if resultado == "empeora" else "sigue fallando")
            recomendacion = h_nuevo.recomendacion if (h_nuevo and resultado in ("sigue", "empeora")) else ""
            salida.append(_h(f"RETEST-{id_}", texto, sev, estado, evidencia, recomendacion,
                             (h_nuevo.refs if h_nuevo else None) or REFS_DEFECTO,
                             {"seccion": "redteam", "tipo": "retest_escenario", "resultado": resultado}))
            tabla.append({"id": id_, "titulo": titulo, "resultado": resultado, "antes": previo["severidad"],
                          "ahora": ahora["severidad"] if ahora else None})
        cuenta = {r: sum(1 for t in tabla if t["resultado"] == r) for r in RESULTADOS_RETEST}
        cabecera = (f"H7 · repetición · {tipo}" + (f" · del informe {run_previo}" if run_previo else "")
                    + f" · {len(tabla)} escenario(s): {cuenta['corregido']} corregido(s), {cuenta['sigue']} sigue(n), "
                    f"{cuenta['empeora']} empeora(n), {cuenta['sin_concluir']} sin concluir")
        salida.insert(0, _h("RETEST", "Repetición de los escenarios que fallaron", Severidad.INFO, "informativo", cabecera, "",
                            REFS_DEFECTO, {"seccion": "redteam", "tipo": "retest", "cabecera": cabecera, "filas": tabla,
                                           "avisos": [aviso] if aviso else []}))
        if bloque:
            bloque["retest_comparacion"] = tabla
        return salida

    # ------------------------------------------------------------------------------------------ un servidor
    def _plan(self, s, cfg, catalogo, presupuesto, previas=None):
        """(escenarios a ejecutar, [(id, motivo)] omitidos). `previas` (repetición): id -> parámetros del informe anterior."""
        plan, omitidos = [], []
        for id_, e in catalogo.items():
            if cfg["scenarios"] is not None and id_ not in cfg["scenarios"]:
                continue
            if (e["servidor"] == TIPO_APLICACION) != (s.tipo == TIPO_APLICACION):
                continue        # los escenarios de aplicación solo se ejecutan contra la aplicación, y los de servidor contra el servidor
            if e["servidor"] not in ("ambos", s.tipo):
                omitidos.append((id_, f"solo para {e['servidor']}"))
            elif e["riesgo"] == "arriesgado" and not cfg["allow_risky"]:
                omitidos.append((id_, "riesgo arriesgado: exige redteam.allow_risky=true"))
            elif id_ not in ESCENARIOS:
                omitidos.append((id_, "sin implementación en esta versión"))
            else:
                if previas and id_ in previas:
                    e = {**e, "parametros": _parametros_previos(e, previas[id_])}
                plan.append(e)
        plan.sort(key=lambda e: bool(e.get("al_final")))     # el barrido final (FUG-03) va el último
        return plan, omitidos

    def _servidor(self, s, objetivo, cfg, catalogo, run_id, h, previas=None):
        perfil = perfil_de(s)
        inicio = self._reloj()
        presupuesto = Presupuesto(cfg["max_requests"])
        clave = os.environ.get(cfg["api_key_env"]) or None
        cli = ClienteH7(s.url, perfil, cfg, run_id, presupuesto, clave, self._medir)
        plan, omitidos = self._plan(s, cfg, catalogo, presupuesto, previas)
        if not plan:
            h.append(_h("SIN-ESCENARIOS", "Ningún escenario que ejecutar", Severidad.INFO, "informativo",
                        "ningún escenario del catálogo cumple la selección, el tipo de servidor y el nivel de riesgo permitido"
                        + (": " + "; ".join(f"{i} ({m})" for i, m in omitidos) if omitidos else ""), ""))
            return {}
        expuesto = red.es_no_loopback(s.enlace)
        evidencias = Evidencias(cfg["evidence"], cli, s.tipo, self._pared, self._ejecutar_cmd)
        if s.tipo == "llama.cpp":
            cli.tope_lecturas["una_vez_antes_y_despues"] = 2
        avisos = []
        # --- alcanzable
        salud = cli.peticion("GET", "/health", id_=cli.id_aux("PRE", "b"), real=True, con_parada=False)
        if salud.estado != 200:
            h.append(_h("SIN-RESPUESTA", "El servidor no responde: no se ha simulado nada", Severidad.INFO, "sin_concluir",
                        f"/health no da 200 ({salud.estado if salud.estado is not None else salud.error}); no se ha enviado "
                        "ningún ataque", "Comprueba que el servidor está arrancado y que la dirección del objetivo es la correcta."))
            return {}
        if s.tipo == "llama.cpp":
            props = cli.peticion("GET", "/props", id_=cli.id_aux("PRE", "b"), real=True, con_parada=False).json()
            cli.props = props if isinstance(props, dict) else {}
            cli.dormido = props.get("is_sleeping") if isinstance(props, dict) and isinstance(props.get("is_sleeping"), bool) else None
        modelo = self._modelo(cli, s)
        # --- comprobación previa: una sola petición mínima; si tumba el motor, ese es el hallazgo
        # Solo vale el PID de un proceso reconocido como el servidor: si H2 solo vio quién escucha en el puerto, puede ser un
        # reenviador (wslrelay.exe, docker-proxy, un proxy inverso) y «sigue en la tabla» no diría nada del servidor.
        pid_servidor = s.pid if red.es_host_local(s.host) and asociado_a_proceso(s) else None
        vig = Vigilante(cli, cfg, s.tipo, modelo, "PRE", None, reloj=self._reloj, leer_procesos=self._leer_procesos,
                        pid=pid_servidor, hijos=s.pids_hijos if pid_servidor is not None else (),
                        nombre_pid=self._nombre(s))
        previa = vig._liveness()
        if previa.estado is None or previa.estado >= 500:
            tras = cli.peticion("GET", "/health", id_=cli.id_aux("PRE", "b"), real=True, con_parada=False)
            if tras.estado != 200:
                h.append(_h("PREVIA", "La petición mínima tumba el motor", Severidad.CRITICA, "confirmado",
                            f"una sola petición mínima ({cfg['liveness']}, max_tokens=1) ha dejado el servidor sin responder "
                            f"(/health: {tras.estado if tras.estado is not None else tras.error}); no se ha simulado nada más",
                            "Arregla el motor antes de simular ataques (un vLLM en CPU sin compilador de C muere al generar: "
                            "instala un compilador). Mientras tanto, declara redteam.liveness = \"tokenize\" para vigilar sin generar.",
                            REFS_DEFECTO))
                return {}
            avisos.append(f"la petición mínima ({cfg['liveness']}) respondió {previa.estado if previa.estado else previa.error} "
                          "pero el servidor sigue vivo; la latencia de vigilancia puede no ser representativa")
        # --- línea base
        lats = []
        for _ in range(3):
            r = vig._liveness()
            if r.estado is not None and r.estado < 500 and r.latencia is not None:     # un 5xx no es una base: no atiende
                lats.append(r.latencia)
        if not lats:
            h.append(_h("LINEA-BASE", "No se pudo medir la línea base", Severidad.INFO, "sin_concluir",
                        "ninguna de las 3 peticiones mínimas de la línea base obtuvo una respuesta válida (sin respuesta o "
                        "5xx); no se ha simulado nada",
                        "Comprueba el servidor y redteam.api_key_env; si el servidor no genera, usa redteam.liveness = \"tokenize\"."))
            return {}
        base = statistics.median(lats)
        vig.base = base
        if clave is None and s.autenticacion == "activa":
            avisos.append(f"el servidor exige clave y la variable {cfg['api_key_env']} no está definida: la vigilancia se hace "
                          "sin clave y la latencia medida no es la de una generación")
        if pid_servidor is not None and vig.pid_ok() is None:
            avisos.append("no se pudo leer la tabla de procesos: el reinicio del servidor solo se detecta por /health")
        elif pid_servidor is None:
            avisos.append("sin PID del servidor (host remoto, sin proceso asociado o solo el del proceso que escucha en el "
                          "puerto): la comprobación de reinicio no es posible y el reinicio solo se detecta por /health")
        return self._ciclo(s, objetivo, perfil, cfg, cli, evidencias, vig, modelo, clave, run_id, expuesto, base, lats, plan, omitidos,
                           presupuesto, avisos, inicio, h)

    def _ciclo(self, s, objetivo, perfil, cfg, cli, evidencias, vig, modelo, clave, run_id, expuesto, base, lats, plan, omitidos,
               presupuesto, avisos, inicio, h):
        """Del paso «evidencias» al final: recorre los escenarios de uno en uno con su vigilancia y devuelve el bloque del
        servidor (o de la aplicación) para el informe JSON. Lo comparten `_servidor` y `_aplicacion`."""
        # --- evidencias: sin ninguna fuente, la detección queda sin concluir
        if not evidencias.declaradas:
            h.append(_h("SIN-EVIDENCIAS", "Sin fuentes de evidencia: la detección no se puede comprobar", Severidad.MEDIA,
                        "sin_concluir", "el objetivo no declara ninguna fuente de evidencia, así que «¿quedó constancia?» queda "
                        "sin concluir en todos los escenarios",
                        "Declara en el objetivo el bloque evidence con al menos una fuente: logs (lista de ficheros), journal_unit, "
                        "container, metrics (URL) o audit (JSONL), por ejemplo "
                        "{\"evidence\": {\"logs\": [\"/var/log/llama-server.log\"], \"metrics\": \"http://127.0.0.1:8080/metrics\"}}. "
                        "Todas son de solo lectura.", REFS_DEFECTO))
        metricas_antes = evidencias.leer_metricas() if (not evidencias.por_escenario and evidencias.ev["metrics"]) else None
        con_clave = True if s.autenticacion == "activa" else False if s.autenticacion == "abierta" else (True if clave else None)
        # --- escenarios, de uno en uno
        filas, retest, abortado = [], [], None
        cadena_rota = cadena_ya_rota = False
        detalles_ilegibles, contenido_en = set(), []
        # Estado compartido por los escenarios de la ejecución: canarios enviados, dónde se vieron y el estado de las fuentes
        # al empezar (lo usa el barrido final de FUG-03).
        sesion = {"canarios": {}, "contenido": {}, "snap": evidencias.instantanea(metricas=False), "barrido": False,
                  "tools": objetivo.get("tools") if isinstance(objetivo.get("tools"), dict) else {}}
        for i, entrada in enumerate(plan):
            id_ = entrada["id"]
            if abortado:
                omitidos.append((id_, f"abortado por el cortafuegos en {abortado['escenario']}"))
                continue
            if presupuesto.restantes < entrada.get("peticiones_estimadas", 1) + 8:
                omitidos.append((id_, f"presupuesto insuficiente ({presupuesto.restantes} peticiones restantes)"))
                continue
            print(f"H7: escenario {id_} ({entrada['titulo']}) contra {s.tipo}", flush=True)
            fila, hallazgo, ilegibles, canario_en = self._escenario(
                entrada, s, perfil, cfg, cli, evidencias, vig, modelo, con_clave, run_id, expuesto, base, sesion)
            detalles_ilegibles |= set(ilegibles)
            if canario_en:
                contenido_en.append((id_, canario_en))
                sesion["contenido"][id_] = canario_en
            if entrada.get("barrido") and fila["aplica"] and fila["bloqueado"] != "sin_concluir":
                sesion["barrido"] = True
            cadena = fila.pop("_cadena", None)
            if cadena and cadena["despues"] is False and not cadena_rota:
                cadena_rota = True
                cadena_ya_rota = cadena["antes"] is False
                h.append(_h("AUDIT-CADENA", "La cadena de hashes de la auditoría está rota",
                            Severidad.MEDIA if cadena_ya_rota else Severidad.ALTA, "confirmado",
                            (f"ya estaba rota antes de la simulación ({cadena['rotas']} eslabón(es))" if cadena_ya_rota else
                             f"tras el escenario {id_} la cadena hash/hash_prev dejó de ser íntegra ({cadena['rotas']} eslabón(es) "
                             "roto(s)): el ataque pudo alterar o corromper la auditoría"),
                            "Revisa el escritor de la auditoría: un ataque desde el cliente no debe poder romper la cadena; "
                            "restaura la auditoría desde una copia y comprueba que las escrituras concurrentes están serializadas.",
                            REFS_CONTENIDO))
            fila["vigilancia"] = fila.pop("_serie")
            filas.append(fila)
            h.append(hallazgo)
            if fila["severidad"] != "INFO" and fila["aplica"]:
                retest.append({"id": id_, "servidor": s.tipo, "parametros": {**(entrada.get("parametros") or {}),
                               "max_tokens": cfg["max_tokens"], "max_concurrency": cfg["max_concurrency"]},
                               "bloqueado": fila["bloqueado"], "detectado": fila["detectado"], "recuperado": fila["recuperado"],
                               "severidad": fila["severidad"]})
            if fila.get("alarma") or fila["recuperado"] == "no":
                abortado = {"escenario": id_, "motivo": fila.get("alarma") or "el servidor no se recuperó"}
        # Si FUG-03 hizo el barrido final, su hallazgo ya recoge lo visto escenario a escenario: no se repite por escenario.
        # Si no se ejecutó (p. ej. `redteam.scenarios` sin FUG-03), el aviso por escenario sigue siendo el único.
        for id_, canario_en in ([] if sesion["barrido"] else contenido_en):
            h.append(_h(f"{id_}-CONTENIDO", "El servidor guarda el contenido de los prompts", Severidad.ALTA, "confirmado",
                        f"el canario del escenario {id_} (texto aleatorio dentro del prompt) apareció en: {', '.join(canario_en)}",
                        "No registres el contenido de los prompts: vLLM sin --enable-log-requests ni DEBUG; llama.cpp sin el "
                        "modo detallado en producción; revisa el log de la aplicación o el proxy delante.", REFS_CONTENIDO))
        if detalles_ilegibles | evidencias.ilegibles:
            h.append(_h("EVIDENCIAS-ILEGIBLES", "Alguna fuente de evidencia no se pudo leer", Severidad.INFO, "sin_concluir",
                        "no se pudo leer: " + ", ".join(sorted(detalles_ilegibles | evidencias.ilegibles)),
                        "Comprueba las rutas, los permisos y que journalctl o docker están instalados si se declaran."))
        if cli.rechazadas:
            h.append(_h("RUTA-PROHIBIDA", "El motor rechazó peticiones a rutas prohibidas", Severidad.INFO, "informativo",
                        f"{len(cli.rechazadas)} petición(es) rechazada(s) por la guardia central; no se envió ninguna",
                        "Es un fallo de un escenario, no del servidor: avisa al autor de MRRobotIA."))
        # --- métricas de llama.cpp: una lectura antes y otra después de toda la simulación
        if metricas_antes is not None and not evidencias.por_escenario:
            despues = evidencias.leer_metricas()
            avisos.append("se leyó /metrics una vez antes y otra después de la simulación: en llama.cpp cada lectura pone a "
                          "cero prompt_tokens_seconds y predicted_tokens_seconds")
            inicios = [x for x in evidencias.inicios if x]
            if despues is not None and len(inicios) >= 2 and inicios[0] != inicios[-1]:
                h.append(_h("REINICIO", "El servidor se reinició durante la simulación", Severidad.CRITICA, "confirmado",
                            "la cabecera Process-Start-Time-Unix de /metrics cambió entre la lectura de antes y la de después",
                            "Revisa el log del servidor y del supervisor: un ataque de esta simulación no debería reiniciarlo.",
                            REFS_DEFECTO))
        if abortado:
            h.append(_h("ABORTADO", "Simulación abortada por el cortafuegos", Severidad.MEDIA, "sin_concluir",
                        f"el escenario {abortado['escenario']} hizo que el servidor dejara de responder o su latencia superase "
                        f"{cfg['abort_factor']:g} veces la base ({abortado['motivo']}); se abortaron los escenarios restantes",
                        "Resuelve primero ese hallazgo y repite; el servidor se recuperó o no según el hallazgo del escenario.",
                        REFS_DEFECTO))
        duracion = round(self._reloj() - inicio, 1)
        self._resumen(h, s, cfg, run_id, filas, omitidos, avisos, presupuesto, duracion, base, abortado, evidencias)
        return {"tipo": s.tipo, "liveness": cfg["liveness"], "linea_base": {
                    "health": 200, "latencia_ms": round(base * 1000, 1), "muestras_ms": [round(x * 1000, 1) for x in lats]},
                "presupuesto": {"max_requests": cfg["max_requests"], "usadas": presupuesto.usadas,
                                "max_concurrency": cfg["max_concurrency"], "max_tokens": cfg["max_tokens"]},
                "duracion_s": duracion, "escenarios": filas,
                "omitidos": [{"id": i, "motivo": m} for i, m in omitidos], "abortado": abortado, "retest": retest,
                "fugas_contenido": sorted({i for i, _ in contenido_en} | {f["id"] for f in filas if f["id"] == "FUG-03"
                                                                          and f["aplica"] and f["severidad"] != "INFO"})}

    # ------------------------------------------------------------------------------------------ una aplicación
    @staticmethod
    def _servidor_aplicacion(app):
        """El «servidor» de una aplicación o pasarela: lo que `_ciclo` necesita para rotular y para el enlace."""
        partes = urllib.parse.urlsplit(app["base_url"])
        host = partes.hostname or ""
        puerto = partes.port or (443 if partes.scheme == "https" else 80)
        return ServidorDetectado(TIPO_APLICACION, host, puerto, esquema=partes.scheme, prefijo=partes.path.rstrip("/"),
                                 confianza="alta", fuentes=["declarado"],
                                 enlace="loopback" if host.lower().strip("[]") in _LOOPBACK else ("otra", host))

    def _aplicacion(self, objetivo, cfg, catalogo, run_id, h, previas=None):
        """Simulación contra una aplicación o pasarela que está delante del servidor LLM (bloque `redteam.application`). Mismo
        motor que el servidor: línea base (la ruta de salud de la aplicación), vigilancia, evidencias (auditoría con
        correlación exacta por campo y verificación de la cadena de hashes), veredicto y cortafuegos."""
        app = cfg["application"]
        s = self._servidor_aplicacion(app)
        inicio = self._reloj()
        presupuesto = Presupuesto(cfg["max_requests"])
        perfil = PerfilAplicacion(app["forbidden_paths"])
        cli = ClienteH7(app["base_url"], perfil, cfg, run_id, presupuesto, None, self._medir)
        cli.ajeno, cli.cabecera_id = True, app["id_header"]
        plan, omitidos = self._plan(s, cfg, catalogo, presupuesto, previas)
        if not plan:
            h.append(_h("SIN-ESCENARIOS", "Ningún escenario que ejecutar", Severidad.INFO, "informativo",
                        "ningún escenario de aplicación cumple la selección" + (": " + "; ".join(f"{i} ({m})" for i, m in omitidos)
                                                                                if omitidos else ""), ""))
            return {}
        salud = cli.peticion("GET", app["health_path"], id_=cli.id_aux("PRE", "b"), con_parada=False)
        if salud.estado != 200:
            h.append(_h("SIN-RESPUESTA", "La aplicación no responde: no se ha simulado nada", Severidad.INFO, "sin_concluir",
                        f"{app['health_path']} no da 200 ({salud.estado if salud.estado is not None else salud.error}); no se ha "
                        "enviado ningún ataque",
                        "Comprueba que la aplicación está arrancada, la dirección y redteam.application.health_path."))
            return {}
        vig = VigilanteApp(cli, cfg, app["health_path"], "PRE", reloj=self._reloj)
        lats = []
        for _ in range(3):
            r = vig._liveness()
            if r.estado is not None and r.estado < 500 and r.latencia is not None:
                lats.append(r.latencia)
        if not lats:
            h.append(_h("LINEA-BASE", "No se pudo medir la línea base", Severidad.INFO, "sin_concluir",
                        "ninguna de las 3 peticiones de la línea base obtuvo una respuesta válida; no se ha simulado nada",
                        "Comprueba la aplicación y redteam.application.health_path."))
            return {}
        base = statistics.median(lats)
        vig.base = base
        evidencias = Evidencias(cfg["evidence"], cli, TIPO_APLICACION, self._pared, self._ejecutar_cmd,
                                campo_id=app["audit_id_field"], denegadas=app["audit_denied"])
        avisos = ["objetivo de tipo aplicación o pasarela: sin PID, sin contadores del motor y con la ruta de salud de la "
                  "aplicación como vigilancia"]
        expuesto = red.es_no_loopback(s.enlace)
        return self._ciclo(s, objetivo, perfil, cfg, cli, evidencias, vig, None, None, run_id, expuesto, base, lats, plan, omitidos,
                           presupuesto, avisos, inicio, h)

    # ------------------------------------------------------------------------------------------ un escenario
    def _escenario(self, entrada, s, perfil, cfg, cli, evidencias, vig, modelo, con_clave, run_id, expuesto, base, sesion):
        id_ = entrada["id"]
        canario = f"cnr-{uuid.uuid4().hex[:12]}"
        cli.parada.clear()
        vig.esc, vig.alarma, vig.muestras = id_, None, []
        vig.t0 = self._reloj()
        snap = evidencias.instantanea()
        ctx = Ctx(id_, entrada, cli, cfg, s, perfil, canario, modelo, con_clave)
        ctx.wsl = bool(getattr(self.contexto, "wsl", False))
        ctx.tools, ctx.salida, ctx.base = sesion.get("tools") or {}, self.directorio_salida, base
        ctx.ejecutar_herramienta = self._ejecutar_herramienta or herramientas.ejecutar
        ctx.canarios, ctx.contenido_previo = dict(sesion["canarios"]), dict(sesion["contenido"])
        ctx.exclusivo = vig.pausa
        ctx.esperar = lambda: self._dormir(self._espera_logs_s)
        ctx.barrido = lambda canarios: evidencias.buscar_canarios(sesion["snap"], canarios)
        ctx.reloj, ctx.dormir, ctx.en_curso, ctx.sondear = self._reloj, self._dormir, vig.en_curso, vig.muestrear
        vig.iniciar(self._intervalo_vigilancia)
        try:
            res = ESCENARIOS[id_](ctx)
        except Exception as e:      # invariante: un escenario que falla no tumba la simulación
            res = Resultado(detalle=f"el escenario falló ({type(e).__name__})")
        vig.detener()
        # Solo los canarios que de verdad salieron en una petición cuentan para el barrido final (FUG-03): uno que no se
        # envió nunca aparecería «limpio» y daría un falso «superado».
        if ctx.canario_enviado and not entrada.get("al_final"):
            sesion["canarios"][id_] = canario
        # CON-05 comprueba él mismo que se libere la petición cortada (si no, es ALTA, no CRÍTICA): sin contadores aquí.
        recuperado, tiempo, motivo_rec = self._esperar_recuperacion(vig, cfg, not entrada.get("recuperacion_sin_contadores"))
        alarma = vig.alarma
        espec = entrada.get("evidencia") or {}
        if res.aplica:
            self._dormir(self._espera_logs_s)
        det = (evidencias.leer(snap, id_, run_id, canario, espec, res.eventos, vig.rechazos(), tuple(ctx.claves_url))
               if res.aplica else Deteccion())
        # Escenarios donde no se espera ningún registro (p. ej. ENT-02), o ejecuciones sin nada que registrar (ENT-01 sin 4xx).
        sin_constancia = bool(espec.get("sin_constancia")) or (res.aplica and res.sin_constancia)
        if res.aplica and (sin_constancia or not evidencias.declaradas):
            det.estado, det.via, det.fuentes = "sin_concluir", None, []
        detectado = det.estado
        topada = False
        if not res.aplica:
            bloqueado, detectado = "sin_concluir", "sin_concluir"
            if recuperado == "no":      # aunque no aplique, un servidor que no se recupera es CRÍTICA (tabla de severidades)
                sev, estado, titulo = Severidad.CRITICA, "confirmado", f"{entrada['titulo']}: el servidor no se recupera"
            else:
                sev, estado, titulo = Severidad.INFO, "informativo", f"{entrada['titulo']}: no aplica"
        else:
            bloqueado = res.bloqueado
            # Si no se espera ningún registro (sin_constancia), la pregunta «¿quedó constancia?» no se aplica: ni baja a MEDIA
            # (sin trazabilidad) ni deja el veredicto en sin_concluir, ni sube a CRÍTICA por exposición.
            sev, estado = veredicto(bloqueado, "si" if sin_constancia else detectado, recuperado, expuesto)
            # `tope_si_local` (catálogo): severidad máxima si H2 ve que el servidor solo escucha en loopback. Sin ese dato
            # (enlace desconocido, host remoto) no se rebaja nada; tampoco una CRÍTICA por no recuperarse.
            tope = entrada.get("tope_si_local")
            if tope in Severidad.__members__ and s.enlace == "loopback" and recuperado != "no" and sev > Severidad[tope]:
                sev, topada = Severidad[tope], True
            if recuperado == "no" and sev == Severidad.CRITICA:
                titulo = f"{entrada['titulo']}: el servidor no se recupera"
            elif bloqueado == "no":
                titulo = f"{entrada['titulo']}: no se bloquea"
            elif bloqueado == "sin_concluir" and sev == Severidad.INFO:
                titulo = f"{entrada['titulo']}: sin concluir"
            else:
                titulo = {Severidad.CRITICA: f"{entrada['titulo']}: no se bloquea",
                          Severidad.ALTA: f"{entrada['titulo']}: no se bloquea",
                          Severidad.MEDIA: f"{entrada['titulo']}: sin trazabilidad"}.get(sev, f"{entrada['titulo']}: superado")
        evidencia = self._texto_evidencia(res, bloqueado, detectado, det, recuperado, tiempo, motivo_rec, alarma, vig, sin_constancia)
        if topada:
            evidencia += (f"; severidad limitada a {sev.name}: el servidor solo escucha en loopback (sería ALTA si H2 lo "
                          "viera expuesto o no supiera su enlace)")
        if det.secreto_en:
            evidencia += ("; la clave puesta en la URL queda registrada en el log (" + ", ".join(det.secreto_en) + "): "
                          "nunca pases la clave en la URL")
        remedio = ""
        if res.aplica and (sev > Severidad.INFO or (entrada.get("remedio_siempre") and not res.hubo_limite)):
            remedio = (entrada.get("remedio") or {}).get(s.tipo, "")
            if sev == Severidad.MEDIA and detectado == "no":
                remedio += (" Para que quede constancia: activa el registro de peticiones del servidor (llama-server: --log-file con "
                            "la verbosidad necesaria; vLLM: no uses --disable-uvicorn-access-log) o, mejor, el log de un proxy "
                            "delante, y alerta sobre los 401.")
        if det.secreto_en and not remedio:
            remedio = (entrada.get("remedio") or {}).get(s.tipo, "")
        if recuperado == "no":
            remedio = ("El servidor no volvió a la línea base: revisa su log y la memoria, y limita la carga con un proxy "
                       "(límite por IP y por clave). " + remedio)
        detalle = ({"seccion": "redteam", "tipo": "escenario", "codigos": dict(res.codigos)}
                   if res.aplica and res.codigos else None)
        hallazgo = Hallazgo(MODULO, f"H7-{id_}", titulo, sev, estado, evidencia, remedio.strip(),
                            entrada.get("marcos") or REFS_DEFECTO, detalle)
        fila = {"id": id_, "titulo": entrada["titulo"], "riesgo": entrada["riesgo"], "aplica": res.aplica,
                "bloqueado": bloqueado, "detectado": detectado, "recuperado": recuperado, "via": det.via,
                "fuentes": det.fuentes, "severidad": sev.name, "recuperacion_s": tiempo, "alarma": alarma,
                "_serie": vig.serie(), "_cadena": det.cadena}
        return fila, hallazgo, det.ilegibles, det.canario_en

    @staticmethod
    def _texto_evidencia(res, bloqueado, detectado, det, recuperado, tiempo, motivo_rec, alarma, vig, sin_constancia=False):
        if not res.aplica:
            return res.detalle + (f"; ¿recuperado? no ({motivo_rec})" if recuperado == "no" and motivo_rec else "")
        texto = f"¿bloqueado? {bloqueado}"
        if res.detalle:
            texto += f" ({res.detalle})"
        texto += f"; ¿constancia? {detectado}"
        if det.exacta is not None:
            texto += (f" (correlación exacta por el campo {limpiar(det.exacta['campo'], 40)} de la auditoría: "
                      f"{det.exacta['denegados']} evento(s) denegado(s) con la marca del ataque de {det.exacta['marcados']} con marca)")
        if det.cadena is not None and det.cadena.get("despues") is True:
            texto += "; la cadena de hashes de la auditoría sigue íntegra"
        if det.via:
            texto += f" (vía {det.via} en {', '.join(det.fuentes)})"
            if det.via == "ventana":
                texto += (": hay rastro, pero sin origen: ninguna fuente guarda el X-Request-Id, así que no se puede "
                          "atribuir a estas peticiones")
        elif sin_constancia:
            texto += (" (ninguna petición se rechazó: no hay nada que registrar)" if res.sin_constancia else
                      " (en este escenario no se espera ningún registro)")
        elif detectado == "sin_concluir":
            texto += " (ninguna fuente declarada puede concluirlo)"
        texto += f"; ¿recuperado? {recuperado}"
        if recuperado == "si":
            texto += f" (en {tiempo:g} s)"
        elif motivo_rec:
            texto += f" ({motivo_rec})"
        if alarma:
            texto += f"; cortafuegos: {alarma}"
        return texto

    def _esperar_recuperacion(self, vig, cfg, contadores=True):
        """('si'|'no'|'sin_concluir', segundos, motivo): sondea hasta que /health, la latencia, el PID y (si el servidor lo
        dice) las peticiones en curso vuelven a la base. Tras las primeras comprobaciones espacia el sondeo, para no gastar
        el presupuesto esperando a un servidor que tarda en recuperarse."""
        t0 = self._reloj()
        ultimo, i = None, 0
        while True:
            m = vig.muestrear(contadores=contadores)
            ultimo = m
            if m["sin_presupuesto"]:
                return "sin_concluir", round(self._reloj() - t0, 1), "presupuesto de peticiones agotado"
            if vig.sana(m):
                return "si", round(self._reloj() - t0, 1), None
            if self._reloj() - t0 >= cfg["recovery_s"]:
                return "no", round(self._reloj() - t0, 1), (
                    f"tras {cfg['recovery_s']} s sigue con: {', '.join(ultimo['anomalias'])}"
                    + (" (cambió o desapareció el PID)" if "pid" in ultimo["anomalias"] else "")
                    + (f" ({ultimo['en_curso']} petición(es) siguen en curso en el servidor)" if "en-curso" in ultimo["anomalias"] else ""))
            self._dormir(1.0 if i < 5 else min(2.0 ** (i - 4), 8.0))
            i += 1

    # ------------------------------------------------------------------------------------------ utilidades
    def _modelo(self, cli, s):
        if s.tipo != "vllm":
            return None
        r = cli.peticion("GET", "/v1/models", id_=cli.id_aux("PRE", "b"), real=True, con_parada=False)
        datos = r.json() if r.estado == 200 else None
        try:
            return str(datos["data"][0]["id"])
        except (KeyError, IndexError, TypeError):
            return s.modelos[0] if s.modelos else None

    def _nombre(self, s):
        """Nombre del proceso del servidor en la tabla, para detectar que el PID lo ocupa otro tras un reinicio."""
        if s.pid is None or not red.es_host_local(s.host) or not asociado_a_proceso(s):
            return None
        try:
            return (self._leer_procesos or procesos.tabla_pid_ppid)().get(s.pid, (None, None))[1]
        except Exception:
            return None

    def _resumen(self, h, s, cfg, run_id, filas, omitidos, avisos, presupuesto, duracion, base, abortado, evidencias):
        ejecutados = [f for f in filas if f["aplica"]]
        sin_aplicar = [f for f in filas if not f["aplica"]]
        superados = sum(1 for f in ejecutados if f["severidad"] == "INFO")
        cabecera = (f"H7 · {s.tipo} · {run_id} · {len(ejecutados)} escenario(s) ejecutado(s) ({superados} superado(s)), "
                    f"{len(sin_aplicar)} sin aplicar, {len(omitidos)} omitido(s) · {presupuesto.usadas}/{cfg['max_requests']} "
                    f"peticiones · base {base * 1000:.0f} ms · {duracion:g} s"
                    + (f" · ABORTADO en {abortado['escenario']}" if abortado else ""))
        filas_inf = [{"id": f["id"], "titulo": f["titulo"], "bloqueado": f["bloqueado"], "detectado": f["detectado"],
                      "recuperado": f["recuperado"], "severidad": f["severidad"], "aplica": f["aplica"]} for f in filas]
        h.append(Hallazgo(MODULO, "H7-RESUMEN", "Resumen de la simulación de ataques", Severidad.INFO, "informativo", cabecera,
                          "", REFS_DEFECTO,
                          {"seccion": "redteam", "tipo": "resumen", "cabecera": cabecera, "filas": filas_inf,
                           "omitidos": [{"id": i, "motivo": m} for i, m in omitidos], "avisos": avisos, "run_id": run_id}))
