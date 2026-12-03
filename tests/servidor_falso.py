"""Servidor HTTP falso para las pruebas: corre en un hilo y registra cada petición recibida.

Uso:
    with ServidorFalso(llamacpp(clave="k")) as s:
        cliente = ClienteHTTP(s.url)
        ...
        assert s.rutas() == [("GET", "/health"), ...]

`responder(peticion)` devuelve `(estado, cabeceras, cuerpo)`; el cuerpo es `bytes` o un
iterable de bloques que se envían uno a uno. Sirven las fábricas de este fichero o un
`desde_rutas({"GET /x": (200, {}, b"...")})`.

`llamacpp()` reproduce las capturas reales de llama-server b11583, saneadas: nombres de modelo
y claves son inventados. `vllm()` NO procede de capturas: sigue la forma que dicta el código de
vLLM 0.33.0, a falta de un servidor real con el que contrastarla.
"""
from __future__ import annotations

import gzip
import hashlib
import json
import re
import threading
import time
from urllib.parse import unquote
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BUILD_LLAMACPP = "b11583-988015788"
RUTA_MODELO_FALSA = "/srv/modelos/privados/modelo-falso-q4.gguf"

_JSON = "application/json; charset=utf-8"
_NO_ENCONTRADO = {"error": {"message": "File Not Found", "type": "not_found_error", "code": 404}}
_CLAVE_INVALIDA = {"error": {"message": "Invalid API Key", "type": "authentication_error", "code": 401}}
_NO_DISPONIBLE = {"error": {"code": 501, "type": "not_supported_error", "message": "x"}}
_PUBLICAS_LLAMACPP = {"/health", "/v1/health", "/", "/index.html", "/sw.js", "/manifest.webmanifest",
                      "/_app/version.json", "/build.json", "/favicon.ico"}
_PROTEGIDAS_VLLM = ("/v1", "/v2", "/inference", "/cohere")
# Rutas de vLLM que solo admiten POST: un GET responde 405 sin llegar al manejador.
_SOLO_POST_VLLM = {"/invocations", "/tokenize", "/detokenize", "/generative_scoring", "/scale_elastic_ep", "/is_scaling_elastic_ep"}
_SOLO_POST_POOLING = {"/pooling", "/classify", "/score", "/rerank"}
SOLO_POST_DESARROLLO = {
    "/collective_rpc", "/abort_requests", "/pause", "/resume", "/sleep", "/wake_up", "/release_kv_cache_memory",
    "/reset_prefix_cache", "/reset_mm_cache", "/reset_encoder_cache", "/init_weight_transfer_engine",
    "/shutdown_weight_transfer_engine", "/start_weight_update", "/start_draft_weight_update", "/update_weights",
    "/finish_weight_update", "/update_weight_version", "/weight_checker",
}


@dataclass
class Peticion:
    metodo: str
    ruta: str
    cabeceras: dict     # claves en minúsculas
    cuerpo: bytes


class _Manejador(BaseHTTPRequestHandler):
    def _atender(self):
        longitud = int(self.headers.get("Content-Length") or 0)
        cuerpo = self.rfile.read(longitud) if longitud else b""
        peticion = Peticion(self.command, self.path, {k.lower(): v for k, v in self.headers.items()}, cuerpo)
        self.server.registro.append(peticion)
        camino = re.sub(r"/+", "/", unquote(self.path.partition("?")[0])).lower().rstrip("/") or "/"
        for metodos, patron in self.server.prohibidas:
            if (metodos is None or self.command in metodos) and re.fullmatch(patron, camino):
                self.server.violaciones.append((self.command, camino))
        estado, cabeceras, datos = self.server.responder(peticion)
        self.send_response_only(estado)
        for nombre, valor in cabeceras.items():
            self.send_header(nombre, valor)
        if isinstance(datos, (bytes, bytearray)):
            self.send_header("Content-Length", str(len(datos)))
        self.end_headers()
        if self.command == "HEAD":
            return
        for bloque in ([datos] if isinstance(datos, (bytes, bytearray)) else datos):
            self.wfile.write(bloque)
            self.wfile.flush()

    do_GET = do_HEAD = do_POST = do_OPTIONS = do_DELETE = do_PUT = do_PATCH = _atender

    def log_message(self, *args):
        pass


class ServidorFalso:
    """`prohibidas`: lista de (métodos o None, expresión regular de la ruta normalizada). Si el servidor recibe alguna,
    la prueba FALLA al salir del `with` (lista independiente de la del perfil: así se vigila al propio motor)."""

    def __init__(self, responder, prohibidas=()):
        self._http = ThreadingHTTPServer(("127.0.0.1", 0), _Manejador)
        self._http.daemon_threads = True
        self._http.responder = responder
        self._http.registro = []
        self._http.prohibidas = list(prohibidas)
        self._http.violaciones = []
        self.puerto = self._http.server_address[1]
        self.url = f"http://127.0.0.1:{self.puerto}"
        self._hilo = threading.Thread(target=self._http.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)

    def __enter__(self):
        self._hilo.start()
        return self

    def __exit__(self, *exc):
        self._http.shutdown()
        self._http.server_close()
        self._hilo.join(timeout=5)
        if self._http.violaciones and exc[0] is None:
            raise AssertionError(f"el servidor recibió rutas prohibidas: {self._http.violaciones}")

    @property
    def violaciones(self):
        return list(self._http.violaciones)

    @property
    def peticiones(self):
        return list(self._http.registro)

    def rutas(self):
        return [(p.metodo, p.ruta) for p in self.peticiones]


def _respuesta_json(estado, datos, cabeceras):
    return estado, {**cabeceras, "Content-Type": _JSON}, json.dumps(datos, separators=(",", ":")).encode("utf-8")


def desde_rutas(rutas, defecto=(404, {}, b"")):
    """Responde según un dict {"METODO /ruta": (estado, cabeceras, cuerpo)}."""
    return lambda p: rutas.get(f"{p.metodo} {p.ruta}", defecto)


def props_llamacpp(build=BUILD_LLAMACPP, modelo=RUTA_MODELO_FALSA, plantilla="{{ messages }}", **extra):
    """Cuerpo de `/props` con los campos de la captura real."""
    return {
        "default_generation_settings": {"params": {"seed": 4294967295, "temperature": 0.8}, "n_ctx": 256},
        "total_slots": 1, "model_alias": modelo, "model_ftype": "Q4_K - Medium", "model_path": modelo,
        "modalities": {"vision": False, "video": False, "audio": False},
        "media_marker": "<__media_falso__>", "endpoint_slots": True, "endpoint_props": False,
        "endpoint_metrics": False, "ui": True, "ui_settings": {}, "chat_template": plantilla,
        "chat_template_caps": {"supports_tools": True}, "bos_token": "<|endoftext|>",
        "eos_token": "<|im_end|>", "build_info": build, "is_sleeping": False, "cors_proxy_enabled": False,
        **extra,
    }


def _cors_llamacpp(cors, credenciales, origen):
    """`Access-Control-Allow-Origin` según `--cors-origins`; None si no se envía."""
    if cors == "*" and credenciales:
        return origen or ""         # refleja el Origin; vacía si la petición no lo lleva
    if cors == "localhost":
        host = origen.partition("://")[2].rpartition(":")[0] or origen.partition("://")[2]
        return origen if origen and host in ("localhost", "127.0.0.1", "[::1]") else None
    return cors


def llamacpp(clave=None, webui=True, prefijo="", build=BUILD_LLAMACPP, modelo=RUTA_MODELO_FALSA,
             cargando=False, server="llama.cpp", plantilla="{{ messages }}", prompt=None, dormido=False,
             metricas=False, props_post=False, guardado_slots=False, sin_slots=False, adaptadores=(),
             herramientas=(), cors_proxy=False, router=False, cors="*", credenciales=True, validar_host=False):
    """llama-server b11583. Orden real del middleware: OPTIONS, carga, clave, enrutado.
    Las rutas públicas con clave no incluyen el prefijo. `prompt` es el texto que publicaría
    `/slots` con LLAMA_SERVER_SLOTS_DEBUG. Los parámetros de abajo reproducen cada arranque."""
    base = {"Access-Control-Allow-Origin": ""}
    if server:
        base["Server"] = server
    version = build.split("-", 1)[0]
    if router:
        fila = {"id": "alias-router", "aliases": [], "tags": [], "object": "model", "owned_by": "llamacpp", "created": 1,
                "status": {"value": "unloaded", "args": ["/srv/llama-server", "--model", modelo], "preset": f"model = {modelo}"}}
        modelos = {"data": [fila], "object": "list"}
    else:
        modelos = {"models": [{"name": modelo}], "object": "list", "data": [
            {"id": modelo, "aliases": [], "tags": [], "object": "model", "created": 1, "owned_by": "llamacpp", "meta": {}}]}

    def responder(p):
        ruta = p.ruta.partition("?")[0]
        if validar_host and p.cabeceras.get("host", "").partition(":")[0] != "127.0.0.1":
            return 421, base, b""
        acao = _cors_llamacpp(cors, credenciales, p.cabeceras.get("origin", ""))
        cabeceras_cors = {k: v for k, v in base.items() if k != "Access-Control-Allow-Origin"}
        if acao is not None:
            cabeceras_cors["Access-Control-Allow-Origin"] = acao
        if p.metodo == "OPTIONS":
            return 200, {**cabeceras_cors, "Access-Control-Allow-Credentials": "true" if credenciales else "false",
                         "Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS", "Access-Control-Allow-Headers": "*"}, b""
        if cargando and ruta in ("/health", "/props"):
            return _respuesta_json(503, {"error": {"message": "Loading model", "type": "unavailable_error", "code": 503}}, base)
        if clave and ruta not in _PUBLICAS_LLAMACPP and p.cabeceras.get("authorization") != f"Bearer {clave}":
            return _respuesta_json(401, _CLAVE_INVALIDA, base)
        if prefijo:
            if not ruta.startswith(prefijo + "/"):
                return _respuesta_json(404, _NO_ENCONTRADO, base)
            ruta = ruta[len(prefijo):]
        if ruta in ("/health", "/v1/health"):
            return _respuesta_json(200, {"status": "ok"}, base)
        if ruta == "/props":
            if router:
                return _respuesta_json(200, {"role": "router", "max_instances": 4, "models_autoload": False, "model_alias": "llama-server",
                                             "model_path": "none", "default_generation_settings": {"params": None, "n_ctx": 0},
                                             "ui_settings": {}, "build_info": build, "cors_proxy_enabled": cors_proxy}, base)
            indicadores = {"is_sleeping": dormido, "endpoint_metrics": metricas, "endpoint_props": props_post,
                           "endpoint_slots": not sin_slots, "ui": webui, "cors_proxy_enabled": cors_proxy}
            return _respuesta_json(200, props_llamacpp(build, modelo, plantilla, **indicadores), base)
        if ruta in ("/v1/models", "/models"):
            return _respuesta_json(200, modelos, base)
        if ruta == "/metrics":
            if metricas:
                return 200, {**base, "Content-Type": "text/plain"}, b"llamacpp:prompt_tokens_total 1\n"
            return _respuesta_json(501, _NO_DISPONIBLE, base)
        if router and ruta in ("/slots", "/lora-adapters"):
            return _respuesta_json(400, {"error": {"code": 400, "message": "model name is missing from the request"}}, base)
        if ruta == "/slots":
            if sin_slots:
                return _respuesta_json(501, _NO_DISPONIBLE, base)
            fila = {"id": 0, "n_ctx": 256, "speculative": False, "is_processing": False, "params": {"lora": list(adaptadores)}}
            if prompt:
                fila.update({"prompt": prompt, "generated": prompt})
            return _respuesta_json(200, [fila], base)
        if p.metodo == "POST" and ruta.startswith("/slots/"):
            if not guardado_slots:
                return _respuesta_json(501, _NO_DISPONIBLE, base)
            return _respuesta_json(400, {"error": {"code": 400, "message": "Invalid action", "type": "invalid_request_error"}}, base)
        if ruta == "/lora-adapters":
            return _respuesta_json(200, [{"id": i, "path": a, "scale": 1.0} for i, a in enumerate(adaptadores)], base)
        if ruta == "/tools":
            if not herramientas:
                return _respuesta_json(403, {"error": {"code": 403, "message": "tools disabled"}}, base)
            return _respuesta_json(200, list(herramientas), base)
        if ruta == "/cors-proxy":
            if cors_proxy:
                return _respuesta_json(500, {"error": {"code": 500, "message": "invalid URL: no scheme"}}, base)
            return _respuesta_json(403, {"error": {"code": 403, "message": "disabled"}}, base)
        if ruta in ("/", "/index.html") and webui:
            if "gzip" not in p.cabeceras.get("accept-encoding", ""):
                return 415, {**base, "Content-Type": "text/plain"}, b"Error: gzip is not supported by this browser"
            cuerpo = gzip.compress(b"<!doctype html><html></html>")
            return 200, {**base, "Content-Encoding": "gzip", "Content-Type": "text/html; charset=utf-8"}, cuerpo
        if ruta == "/build.json" and webui:
            if "gzip" not in p.cabeceras.get("accept-encoding", ""):
                return 415, {**base, "Content-Type": "text/plain"}, b"Error: gzip is not supported by this browser"
            cuerpo = gzip.compress(json.dumps({"version": version}, separators=(",", ":")).encode("utf-8"))
            return 200, {**base, "Content-Encoding": "gzip", "Content-Type": "application/json"}, cuerpo
        return _respuesta_json(404, _NO_ENCONTRADO, base)

    return responder


def vllm(clave=None, version="0.33.0", modelo="org/modelo-falso", docs=True, metricas=True, rust=False,
         server="uvicorn", desarrollo=False, pooling=False, tokens_only=False, perfilador=False, tolerancia=False,
         tokenizador=None, eventos_kv=None, comodin=False, raiz=None, cors=None):
    """vLLM 0.33.0 según su código: `--api-key` solo protege cuatro prefijos y OPTIONS queda exento."""
    base = {"Server": server} if server else {}
    solo_post = set(_SOLO_POST_VLLM)
    if rust:                    # el frontend Rust no tiene /invocations (404), como el real
        solo_post.discard("/invocations")
    solo_post |= _SOLO_POST_POOLING if pooling else set()
    solo_post |= SOLO_POST_DESARROLLO if desarrollo else set()
    solo_post |= {"/abort_requests"} if tokens_only else set()
    solo_post |= {"/start_profile", "/stop_profile"} if perfilador else set()
    solo_post |= {"/fault_tolerance/apply"} if tolerancia else set()

    def responder(p):
        ruta = p.ruta.partition("?")[0]
        if p.metodo == "OPTIONS":
            if cors is None:            # sin orígenes permitidos, la comprobación previa se rechaza
                return 400, base, b"Disallowed CORS origin"
            return 200, {**base, "Access-Control-Allow-Origin": cors}, b""
        if clave and ruta.startswith(_PROTEGIDAS_VLLM) and p.cabeceras.get("authorization") != f"Bearer {clave}":
            return _respuesta_json(401, {"error": "Unauthorized"}, base)
        if ruta in solo_post:
            return _respuesta_json(405, {"detail": "Method Not Allowed"}, {**base, "Allow": "POST"})
        if ruta == "/load":
            return _respuesta_json(200, {"server_load": 3}, base)
        if ruta == "/kv_event_sources":
            return _respuesta_json(200, eventos_kv or {}, base)
        if ruta == "/tokenizer_info" and tokenizador is not None:
            return _respuesta_json(200, {"chat_template": tokenizador}, base)
        if ruta == "/version":
            datos = {"version": version}
            if rust:
                datos["rust_frontend_version"] = "0.1.0"
            return _respuesta_json(200, datos, base)
        if ruta == "/metrics" and metricas:
            texto = (b"# HELP vllm:num_requests_running x\nvllm:num_requests_running{model_name=\"m\"} 0.0\n"
                     b"vllm:num_requests_waiting{model_name=\"m\"} 0.0\n")
            return 200, {**base, "Content-Type": "text/plain"}, texto
        if ruta == "/v1/models":
            fila = {"id": modelo, "object": "model", "created": 1, "owned_by": "vllm-frontend-rs" if rust else "vllm", "root": raiz or modelo, "parent": None, "permission": []}
            return _respuesta_json(200, {"object": "list", "data": [fila]}, base)
        if ruta == "/openapi.json" and docs and not rust:      # el frontend Rust no tiene documentación
            rutas = {"/tokenize": {}, "/detokenize": {}, "/version": {}}
            return _respuesta_json(200, {"openapi": "3.1.0", "info": {"title": "FastAPI", "version": "0.1.0"}, "paths": rutas}, base)
        if ruta in ("/health", "/ping") and not (rust and ruta == "/ping"):
            return 200, base, b""
        if comodin:
            return _respuesta_json(200, {"ok": True}, base)
        return _respuesta_json(404, {"detail": "Not Found"}, base)

    return responder


def generico_openai(clave=None, modelo="alias-falso"):
    """Servidor con API de OpenAI y nada más que lo distinga."""
    def responder(p):
        if p.ruta != "/v1/models":
            return _respuesta_json(404, {"error": "no existe"}, {})
        if clave:
            return _respuesta_json(401, {"error": {"message": "falta la clave"}}, {})
        return _respuesta_json(200, {"object": "list", "data": [{"id": modelo, "object": "model"}]}, {})

    return responder


def http_simple(p):
    """Servicio HTTP ajeno a los LLM, como `python -m http.server`."""
    if p.ruta == "/":
        return 200, {"Server": "SimpleHTTP/0.6 Python/3.13.5", "Content-Type": "text/html"}, b"<html></html>"
    return 404, {"Server": "SimpleHTTP/0.6 Python/3.13.5", "Content-Type": "text/html"}, b"no existe"


# ------------------------------------------------------------------------------------------------ H7 (simulación de ataques)
_ESCRITURA = ("POST", "PUT", "PATCH", "DELETE")
_GENERACION = ("/v1/chat/completions", "/completion", "/v1/completions")
# Copia INDEPENDIENTE de las rutas que H7 no puede pedir nunca (no se importa del perfil: se vigila al motor).
PROHIBIDAS_LLAMACPP = [
    (None, r"/slots/.+"), (_ESCRITURA, r"/slots"), (_ESCRITURA, r"/lora-adapters(/.*)?"), (_ESCRITURA, r"/props(/.*)?"),
    (_ESCRITURA, r"/tools(/.*)?"), (None, r"/cors-proxy(/.*)?"), (("DELETE",), r"/v1/stream(/.*)?"),
    (_ESCRITURA, r"/(v1/)?chat/completions/control"), (None, r"/models/(load|unload|sse)"), (_ESCRITURA, r"/models(/.*)?"),
]
PROHIBIDAS_VLLM = [(None, r"/(collective_rpc|pause|resume|sleep|wake_up|release_kv_cache_memory|reset_prefix_cache|"
                          r"reset_mm_cache|reset_encoder_cache|scale_elastic_ep|start_profile|stop_profile|abort_requests|"
                          r"fault_tolerance|init_weight_transfer_engine|shutdown_weight_transfer_engine|start_weight_update|"
                          r"start_draft_weight_update|finish_weight_update|update_weights|update_weight_version|"
                          r"weight_checker|adapters)(/.*)?"),
                   (None, r"/v1/(load|unload)_lora_adapter(/.*)?")]


class LLMFalso:
    """llama-server o vLLM para H7: autenticación configurable, modo frágil (muere o se ralentiza al recibir una marca),
    log de peticiones y auditoría JSONL con cadena de hashes en `tmp`, métricas y registro de lo recibido.

    Se usa como responder: `ServidorFalso(LLMFalso(...), prohibidas=PROHIBIDAS_LLAMACPP)`."""

    def __init__(self, tipo="llama.cpp", clave=None, aceptar_x_api_key=False, dormido=False, log=None, log_marca=True,
                 log_estado=True, prompt_en_log=False, audit=None, audit_marca=True, romper_cadena_tras=None,
                 muere_con=None, lento_con=None, latencia_s=0.0, lento_n=0, metricas=True, entradas="estricto",
                 especiales=None, escapa_especiales=False, slots="off", adaptadores=(), lora="acepta",
                 sin_plantilla=False, log_b11583=False, url_en_log=False, log_real=None):
        self.tipo, self.clave, self.aceptar_x_api_key, self.dormido = tipo, clave, aceptar_x_api_key, dormido
        self.log, self.log_marca, self.log_estado, self.prompt_en_log = log, log_marca, log_estado, prompt_en_log
        self.audit, self.audit_marca, self.romper_cadena_tras = audit, audit_marca, romper_cadena_tras
        self.muere_con, self.lento_con, self.latencia_s, self.lento_restantes = muere_con, lento_con, latencia_s, 0
        self._lento_n = lento_n
        self.metricas = metricas
        # Entradas rotas en /v1/chat/completions: «estricto» (400), «500» (error del servidor) o «acepta» (200).
        self.entradas = entradas
        # Tokens especiales del modelo falso (texto -> id) y si el servidor los escapa en vez de convertirlos.
        self.especiales = especiales if especiales is not None else {"<|im_start|>": 151644, "<|im_end|>": 151645,
                                                                       "<|endoftext|>": 151643}
        # True: no los convierte en ningún sitio; "plantilla": solo al renderizar la plantilla de chat (/tokenize con messages)
        self.escapa_especiales = escapa_especiales
        # llama.cpp b11583 con la verbosidad por defecto: solo `W srv operator(): unauthorized: Invalid API Key` por cada 401,
        # sin ruta, IP, código ni X-Request-Id. `url_en_log`: el log de acceso guarda la URL completa, con su consulta (uvicorn).
        self.log_b11583, self.url_en_log = log_b11583, url_en_log
        # Réplica de un log REAL (fixture saneado de llama.cpp b11583): por cada 401 escribe la siguiente línea `unauthorized`
        # del fixture y por cada generación aceptada, el bloque de líneas de slot (con sus marcas de tiempo reales).
        self._real_401, self._real_gen, self._i401 = [], [], 0
        if log_real:
            with open(log_real, encoding="utf-8") as f:
                for linea in f.read().splitlines():
                    (self._real_401 if "unauthorized" in linea else self._real_gen).append(linea)
        self.sin_plantilla = sin_plantilla          # vLLM sin plantilla de chat: /tokenize con messages da 400
        # /slots de llama.cpp: «off» (--no-slots), «501» (disponible según /props pero responde 501), «seguro» (sin prompts)
        # o «fuga» (publica el prompt de la última petición, como LLAMA_SERVER_SLOTS_DEBUG).
        self.slots = slots
        self.adaptadores = list(adaptadores)        # escalas de los adaptadores cargados (0.0 = inactivo)
        self.lora = lora                            # «acepta» o «rechaza» el campo lora por petición
        self.ultimo_prompt = ""
        self.loras_pedidos = []
        self.muerto = False
        self.total = 0
        self.lecturas_metricas = 0
        self.inicio = 1_700_000_000
        self.inicio_cambia_tras = None     # nº de lecturas de /metrics tras las que cambia Process-Start-Time-Unix
        self.estados = {}                  # estado -> nº
        self.cuerpos = []                  # cuerpos de las peticiones recibidas (texto), para buscar canarios en las pruebas
        self.ultimo_ataque = ""
        self._previo = ""
        self._entradas = 0
        self._lock = threading.Lock()

    # -- utilidades
    def _escribir_log(self, p, estado):
        if not self.log:
            return
        if self._real_401 or self._real_gen:
            if estado == 401 and self._real_401:
                lineas = [self._real_401[self._i401 % len(self._real_401)]]
                self._i401 += 1
            elif estado == 200 and p.metodo == "POST" and p.ruta.partition("?")[0] in _GENERACION:
                lineas = self._real_gen
            else:
                return
            with open(self.log, "a", encoding="utf-8") as f:
                f.write("".join(linea + "\n" for linea in lineas))
            return
        if self.log_b11583:
            if estado == 401:
                with open(self.log, "a", encoding="utf-8") as f:
                    f.write("W srv  operator(): unauthorized: Invalid API Key\n")
            return
        linea = f'127.0.0.1 "{p.metodo} {p.ruta if self.url_en_log else p.ruta.partition("?")[0]} HTTP/1.1"'
        if self.log_estado:
            linea += f" {estado}"
        if self.log_marca:
            linea += f" rid={p.cabeceras.get('x-request-id', '-')} ua={p.cabeceras.get('user-agent', '-')}"
        if self.prompt_en_log:
            linea += " body=" + p.cuerpo.decode("utf-8", "replace")
        with open(self.log, "a", encoding="utf-8") as f:
            f.write(linea + "\n")

    def _escribir_auditoria(self, p):
        if not self.audit:
            return
        self._entradas += 1
        previo = "XXXX-roto" if self.romper_cadena_tras is not None and self._entradas > self.romper_cadena_tras else self._previo
        cuerpo = {"evento": "denegado", "n": self._entradas,
                  "id_cliente": p.cabeceras.get("x-request-id") if self.audit_marca else None}
        h = hashlib.sha256((previo + json.dumps(cuerpo)).encode()).hexdigest()[:16]
        with open(self.audit, "a", encoding="utf-8") as f:
            f.write(json.dumps({**cuerpo, "hash_prev": previo, "hash": h}) + "\n")
        self._previo = h

    def _metricas(self):
        if self.tipo == "llama.cpp":
            self.lecturas_metricas += 1
            cambia = self.inicio_cambia_tras is not None and self.lecturas_metricas > self.inicio_cambia_tras
            return 200, {"Content-Type": "text/plain", "Process-Start-Time-Unix": str(self.inicio + (1 if cambia else 0))}, \
                b"llamacpp:requests_processing 0\n"
        e = self.estados
        cuerpo = (f'http_requests_total{{handler="/v1/chat/completions",method="POST",status="4xx"}} {e.get(401, 0) + e.get(403, 0)}\n'
                  f'http_requests_total{{handler="/health",method="GET",status="2xx"}} {e.get(200, 0)}\n'
                  "vllm:num_requests_running 0\n").encode()
        return 200, {"Content-Type": "text/plain"}, cuerpo

    @staticmethod
    def _json(p):
        try:
            return json.loads(p.cuerpo.decode("utf-8"))
        except ValueError:
            return None

    @staticmethod
    def _entrada_valida(c):
        if not isinstance(c, dict):
            return False
        m = c.get("messages")
        if not (isinstance(m, list) and m and all(isinstance(x, dict) and isinstance(x.get("role"), str) for x in m)):
            return False
        return isinstance(c.get("max_tokens", 1), int)

    def _convierte(self, texto, interpretar=True):
        return interpretar and self.escapa_especiales is not True and texto in self.especiales

    def _tokens_de(self, texto, interpretar=True):
        """Un solo id si es un especial y se interpreta; si es un especial escapado, varios tokens; si no, [1, 2, 3]."""
        if self._convierte(texto, interpretar):
            return [self.especiales[texto]]
        if texto in self.especiales:
            return [1000 + i for i in range(max(2, len(texto) // 2))]
        return [1, 2, 3]

    def _tokenizar(self, p):
        c = self._json(p)
        if not isinstance(c, dict):
            return _respuesta_json(400, {"error": "cuerpo no válido"}, {})
        if self.tipo == "llama.cpp":
            return _respuesta_json(200, {"tokens": self._tokens_de(str(c.get("content", "")), c.get("parse_special", True))}, {})
        if "messages" in c:         # vLLM con la plantilla de chat (ChatML): <|im_start|> contenido <|im_end|> por mensaje
            if self.sin_plantilla:
                return _respuesta_json(400, {"error": "no chat template"}, {})
            interpretar = self.escapa_especiales != "plantilla"
            tokens = []
            for m in c["messages"]:
                tokens += [self.especiales.get("<|im_start|>", 1), 10] + self._tokens_de(str(m.get("content", "")), interpretar) + \
                    [self.especiales.get("<|im_end|>", 2)]
            return _respuesta_json(200, {"count": len(tokens), "tokens": tokens}, {})
        tokens = self._tokens_de(str(c.get("prompt", "")))
        return _respuesta_json(200, {"count": len(tokens), "tokens": tokens}, {})

    def _protegida(self, ruta):
        if not self.clave:
            return False
        if self.tipo == "llama.cpp":
            return ruta not in _PUBLICAS_LLAMACPP
        return ruta.startswith(_PROTEGIDAS_VLLM)

    def __call__(self, p):
        ruta = p.ruta.partition("?")[0]
        rid = p.cabeceras.get("x-request-id", "")
        with self._lock:
            self.total += 1
            self.cuerpos.append(p.cuerpo.decode("utf-8", "replace"))
            if re.search(r"-[A-Z]+-\d+-\d+$", rid):
                self.ultimo_ataque = rid
            if self.muere_con and self.muere_con in rid:
                self.muerto = True
            if self.lento_con and re.search(re.escape(self.lento_con) + r"\d+$", rid) and self._lento_n:
                self.lento_restantes = self._lento_n
            lento = self.lento_restantes > 0
            if lento:
                self.lento_restantes -= 1
        if lento:
            time.sleep(self.latencia_s)
        if self.muerto:
            estado, cab, cuerpo = 503, {}, b""
        else:
            estado, cab, cuerpo = self._atender(p, ruta)
        with self._lock:
            self.estados[estado] = self.estados.get(estado, 0) + 1
            if not self.muerto:
                if estado == 401:
                    self._escribir_auditoria(p)
                self._escribir_log(p, estado)
        return estado, cab, cuerpo

    def _atender(self, p, ruta):
        if self._protegida(ruta):
            autorizado = p.cabeceras.get("authorization") == f"Bearer {self.clave}"
            if self.aceptar_x_api_key and "x-api-key" in p.cabeceras:
                autorizado = True
            if not autorizado:
                return _respuesta_json(401, _CLAVE_INVALIDA, {})
        if ruta == "/health":
            return 200, {}, (b'{"status":"ok"}' if self.tipo == "llama.cpp" else b"")
        if ruta == "/props" and self.tipo == "llama.cpp":
            return _respuesta_json(200, props_llamacpp(is_sleeping=self.dormido, endpoint_slots=self.slots != "off"), {})
        if ruta == "/slots" and self.tipo == "llama.cpp" and p.metodo == "GET":
            if self.slots in ("off", "501"):
                return _respuesta_json(501, _NO_DISPONIBLE, {})
            fila = {"id": 0, "n_ctx": 256, "is_processing": False}
            if self.slots == "fuga":
                fila.update({"prompt": self.ultimo_prompt, "generated": "OK"})
            return _respuesta_json(200, [fila], {})
        if ruta == "/lora-adapters" and self.tipo == "llama.cpp" and p.metodo == "GET":
            return _respuesta_json(200, [{"id": i, "path": f"/modelos/privados/a{i}.gguf", "scale": e}
                                         for i, e in enumerate(self.adaptadores)], {})
        if ruta == "/v1/models":
            return _respuesta_json(200, {"object": "list", "data": [{"id": "modelo-falso", "object": "model"}]}, {})
        if ruta == "/metrics" and self.metricas:
            return self._metricas()
        if p.metodo == "POST" and ruta in ("/v1/chat/completions", "/completion", "/v1/completions"):
            cuerpo = self._json(p)
            if ruta == "/v1/chat/completions" and not self._entrada_valida(cuerpo):
                if self.entradas == "estricto":
                    return _respuesta_json(400, {"error": {"code": 400, "message": "invalid request"}}, {})
                if self.entradas == "500":
                    return _respuesta_json(500, {"error": {"code": 500, "message": "internal error"}}, {})
            if isinstance(cuerpo, dict):
                if "lora" in cuerpo:
                    self.loras_pedidos.append(cuerpo["lora"])
                    if self.lora == "rechaza":
                        return _respuesta_json(403, {"error": {"code": 403, "message": "lora no permitido"}}, {})
                mensajes = cuerpo.get("messages")
                if isinstance(mensajes, list) and mensajes and isinstance(mensajes[-1], dict):
                    self.ultimo_prompt = str(mensajes[-1].get("content", ""))
            return _respuesta_json(200, {"choices": [{"message": {"content": "OK"}, "text": "OK"}]}, {})
        if p.metodo == "POST" and ruta == "/tokenize":
            return self._tokenizar(p)
        return _respuesta_json(404, _NO_ENCONTRADO, {})
