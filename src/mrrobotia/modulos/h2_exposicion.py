"""
H2 — Inventario y exposición de los servidores LLM identificados.

Trabaja por servidor sobre lo que H2-ID ha dejado en `self.contexto`. Lo común a cualquier
servidor (enlace, propietario, puerto, LAN, CORS, `Host`, TLS y severidad compuesta) está en
este módulo; lo específico, en `perfil.sondear`.

Módulo HÍBRIDO: siempre mira el enlace de red y el propietario del proceso, sin tocar el
servicio. La parte activa exige el doble consentimiento y, si el host no es este equipo,
authorization.confirm_non_local (la misma regla que H2-ID, en `Modulo.motivo_omision_activa`).
Solo usa `ClienteHTTP`, que no permite otra cosa que GET, HEAD, OPTIONS y las POST sin efecto
de la lista blanca del perfil. No recibe sondeo HTTP un servidor solo declarado y sin confirmar,
ni uno con el puerto cerrado; sin puerto TCP (socket UNIX, proceso hijo) quedan las pasivas.

`expected_bind`, `auth_proxy` y `api_key_expected` del objetivo hablan del servidor
declarado: un segundo servidor del mismo host no está tras ese proxy solo porque lo esté el otro.

INVARIANTE DE PRIVACIDAD: la evidencia son estados, recuentos y nombres de fichero. Nunca el
texto de un prompt, una clave, una plantilla de chat o una ruta absoluta.

Atacantes del modelo de amenazas: A5 (exposición en red) y A3 (otros procesos locales).
Marcos: OWASP LLM Top 10 2025 (LLM10, LLM02, LLM03), MITRE ATLAS y NIST AI 600-1.
"""
from __future__ import annotations

from dataclasses import dataclass

from mrrobotia import red
from mrrobotia.contexto import asociado_a_proceso, rotular
from mrrobotia.modulos.h2_identificacion import destino_declarado
from mrrobotia.nucleo import Hallazgo, Modulo, Severidad
from mrrobotia.perfiles import perfil_de
from mrrobotia.perfiles.base import MODULO_EXPOSICION as MODULO
from mrrobotia.perfiles.base import REFS_EXPO, limpiar

TIMEOUT_HTTP = 5            # s por petición
BIND_POR_DEFECTO = "127.0.0.1"
# Dominios reservados: nunca resuelven, de modo que la sonda no apunta a nadie.
ORIGEN_EXTERNO = "http://mrrobotia.invalid"
ORIGEN_LOCAL = "http://localhost:3000"
HOST_FALSO = "rebind.mrrobotia.invalid"
# Una ruta de la API común a todos: `OPTIONS` no la ejecuta y `GET` no despierta un servidor dormido.
RUTA_COMUN = "/v1/models"
ESTADOS_DE_RECHAZO = {400, 403, 421}


def _h(id_, titulo, severidad, evidencia, recomendacion="", estado="confirmado"):
    return Hallazgo(MODULO, id_, titulo, severidad, estado, evidencia, recomendacion, REFS_EXPO)


def _info(id_, titulo, evidencia, recomendacion=""):
    return _h(id_, titulo, Severidad.INFO, evidencia, recomendacion, "informativo")


def _sin_concluir(id_, titulo, evidencia, recomendacion=""):
    """Una comprobación que no ha podido llegar a una conclusión: no dice ni que haya fallo ni que no."""
    return _h(id_, titulo, Severidad.INFO, evidencia, recomendacion, "sin_concluir")


@dataclass
class _Esperado:
    """Lo que el objetivo dice de un servidor. Fuera del declarado, valores por defecto."""
    bind: str = BIND_POR_DEFECTO
    proxy: bool = False
    clave: bool = False


def _esperado(cfg, es_declarado):
    if not es_declarado:
        return _Esperado()
    return _Esperado(cfg.get("expected_bind") or BIND_POR_DEFECTO, bool(cfg.get("auth_proxy")),
                     cfg.get("api_key_expected") is True)


def _servidor_declarado(servidores, destino):
    """El servidor del puerto del objetivo; sin puerto declarado, el único que haya."""
    if destino.puerto is not None:
        return next((s for s in servidores if s.puerto == destino.puerto), None)
    return servidores[0] if len(servidores) == 1 else None


# ---------------------------------------------------- funciones puras: evaluación
def _evaluar_bind(enlace, bind_esperado, proxy, escucha=()):
    """Enlace real frente al esperado. Fuera de loopback: ALTA, o MEDIA si es lo declarado;
    en loopback cuando se esperaba otra cosa: MEDIA; desconocido: no se afirma nada."""
    if enlace is None:
        return _sin_concluir("H2-BIND-DESCONOCIDO", "No se pudo determinar el enlace de red del servidor",
                             "sin fila en escucha en la tabla de puertos ni opción de arranque que lo indique",
                             "Comprueba a mano con 'netstat -ano' (Windows) o 'ss -ltnp' (Linux) a qué interfaz enlaza.")
    esperado = red.clasificar_direccion(bind_esperado)
    real = f" (escucha en {', '.join(limpiar(d, 60) for d in escucha)})" if escucha else ""
    if enlace == "loopback":
        if esperado == "loopback":
            return _info("H2-BIND", "El servidor LLM escucha solo en loopback", "enlace a loopback (127.0.0.1/::1)" + real)
        return _h("H2-BIND", "El enlace del servidor no coincide con el esperado", Severidad.MEDIA,
                  f"enlace a loopback{real}; expected_bind declarado = {limpiar(bind_esperado)}",
                  "Revisa el arranque del servidor: el enlace real no coincide con el declarado en el objetivo.")
    pista_proxy = "" if proxy else " (no se declaró proxy autenticador)"
    if enlace == "todas":
        titulo = "El servidor LLM escucha en todas las interfaces de red"
        evidencia = "enlace a todas las interfaces (0.0.0.0/::)"
    else:
        titulo = "El servidor LLM escucha en una interfaz no local"
        evidencia = f"enlace a {limpiar(enlace[1])} (no es loopback)"
    evidencia += real
    if enlace == esperado:
        return _h("H2-BIND", titulo, Severidad.MEDIA, evidencia + "; coincide con expected_bind",
                  "La exposición es la declarada: confirma que está protegida (autenticación, TLS, cortafuegos) (A5)."
                  + pista_proxy)
    return _h("H2-BIND", titulo, Severidad.ALTA, evidencia,
              "Enlaza a 127.0.0.1 (--host 127.0.0.1) o ponlo tras un proxy inverso con autenticación: tal como está, "
              "queda accesible desde la red (A5)." + pista_proxy)


def _evaluar_owner(info, pid):
    """`info` es lo que da `red.owner_proceso`. No se vuelca el nombre de usuario."""
    referencia = f"pid {pid}" if pid is not None else "pid desconocido"
    if info is None:
        return _sin_concluir("H2-OWNER", "No se pudo verificar el usuario del proceso del servidor",
                             f"propietario del proceso no verificable ({referencia})",
                             "Comprueba a mano que el servidor no se ejecuta como root/SYSTEM; usa una cuenta sin privilegios (A3).")
    if info[0]:
        return _h("H2-OWNER", "El servidor LLM se ejecuta con una cuenta privilegiada", Severidad.ALTA,
                  f"proceso ({referencia}) con cuenta privilegiada",
                  "Ejecuta el servidor con una cuenta sin privilegios: si se ve comprometido, limita el impacto (A3).")
    return _info("H2-OWNER", "El servidor LLM se ejecuta con una cuenta sin privilegios",
                 f"proceso ({referencia}) con cuenta sin privilegios")


def _hallazgo_owner(s):
    """Propietario del proceso del servidor. Si se identificó solo por la red, el proceso que escucha en el puerto
    puede ser un proxy o un reenviador (nginx, docker-proxy, wslrelay.exe): su usuario no es el del servidor y no
    se consulta."""
    if s.pid is not None and not asociado_a_proceso(s):
        return _sin_concluir("H2-OWNER", "No se pudo verificar el usuario del proceso del servidor",
                             "el servidor se identificó solo por la red: el proceso que escucha en el puerto puede ser "
                             "un proxy inverso o un reenviador, así que su usuario no es el del servidor",
                             "Comprueba a mano que el servidor no se ejecuta como root/SYSTEM, o ejecuta MRRobotIA "
                             "en la máquina donde corre el servidor (A3).")
    return _evaluar_owner(red.owner_proceso(s.pid), s.pid)


def _rechazo_cors(respuesta):
    """¿Es el rechazo explícito de un origen? El middleware de CORS de Starlette (el de vLLM) responde
    a una comprobación previa de un origen no permitido con 400 y ese cuerpo: es una respuesta
    concluyente, no un fallo del servidor."""
    return respuesta.estado == 400 and "disallowed cors origin" in respuesta.texto().lower()


def _evaluar_cors(externo, local, autenticacion, proxy):
    """Comprobaciones previas CORS con un origen externo y uno local. Si cualquier web puede
    leer las respuestas, la gravedad depende de que la API exija clave. `Access-Control-Allow-Credentials`
    solo llega en `OPTIONS`."""
    if externo.estado is None:
        return _sin_concluir("H2-CORS", "No se pudo comprobar CORS", f"OPTIONS sin respuesta ({externo.error})",
                             "Comprueba a mano qué orígenes admite: esto no demuestra que esté restringido.")
    permitido = str(externo.cabeceras.get("access-control-allow-origin", "")).strip()
    credenciales = str(externo.cabeceras.get("access-control-allow-credentials", "")).strip().lower() == "true"
    protegido = autenticacion == "activa" or proxy
    if permitido == ORIGEN_EXTERNO or permitido == "*":
        refleja = permitido == ORIGEN_EXTERNO
        if autenticacion == "abierta" and not proxy:
            severidad = Severidad.ALTA
        elif not protegido or (refleja and credenciales):
            severidad = Severidad.MEDIA
        else:
            severidad = Severidad.BAJA
        detalle = "refleja el Origin" if refleja else "Access-Control-Allow-Origin: *"
        return _h("H2-CORS", "CORS permite que cualquier web use el servidor", severidad,
                  f"{detalle} con credenciales={'sí' if credenciales else 'no'}; "
                  f"autenticación: {autenticacion or 'sin comprobar'}",
                  "Fija una lista de orígenes (--cors-origins en llama.cpp, --allowed-origins en vLLM): una web maliciosa podría leer las "
                  "respuestas desde el navegador de la víctima (A5).")
    if "," in permitido:
        return _h("H2-CORS", "CORS devuelve una lista de orígenes que los navegadores no aceptan", Severidad.BAJA,
                  "Access-Control-Allow-Origin con varios valores",
                  "Ningún navegador acepta una lista en esa cabecera: usa un único origen.")
    if permitido:
        return _info("H2-CORS", "CORS limitado a un origen fijo", f"Access-Control-Allow-Origin: {limpiar(permitido, 60)}")
    rechazo = _rechazo_cors(externo)
    if not (200 <= externo.estado < 300 or rechazo):
        return _sin_concluir("H2-CORS", "CORS sin concluir", f"OPTIONS respondió {externo.estado}",
                             "Comprueba a mano qué orígenes admite: esto no demuestra que esté restringido.")
    if str(local.cabeceras.get("access-control-allow-origin", "")).strip() == ORIGEN_LOCAL:
        return _info("H2-CORS", "CORS solo admite orígenes locales",
                     "se acepta un origen localhost y se rechaza uno externo")
    return _info("H2-CORS", "CORS no admite orígenes externos",
                 "comprobación previa rechazada con 400 «Disallowed CORS origin»" if rechazo
                 else "sin Access-Control-Allow-Origin para un origen externo")


def _evaluar_host(normal, falso, autenticacion, proxy):
    """¿Acepta un `Host` que no es el suyo? Es el otro requisito del DNS rebinding, distinto
    de reflejar `Origin`: con él, una web apunta su dominio a loopback y lee la API."""
    if normal.estado is None or falso.estado is None:
        return _sin_concluir("H2-HOST", "No se pudo comprobar la cabecera Host", "sin respuesta a la comprobación")
    comparacion = f"Host falso: {falso.estado}; Host real: {normal.estado}"
    if falso.estado in ESTADOS_DE_RECHAZO and normal.estado != falso.estado:
        return _info("H2-HOST", "El servidor rechaza un Host desconocido", comparacion)
    if falso.estado != normal.estado:
        return _sin_concluir("H2-HOST", "Comprobación de Host sin concluir", comparacion)
    evidencia = f"responde igual con un Host falso ({falso.estado})"
    if autenticacion == "activa" or proxy:
        return _info("H2-HOST", "El servidor no valida la cabecera Host, pero exige autenticación",
                     evidencia, "La autenticación evita el DNS rebinding contra este puerto.")
    if autenticacion == "abierta":
        return _h("H2-HOST", "El servidor no valida la cabecera Host y no exige clave (DNS rebinding)",
                  Severidad.MEDIA, evidencia,
                  "Exige clave de API o pon delante un proxy que valide Host: una web puede apuntar su dominio a esta "
                  "IP y usar la API desde el navegador de la víctima, aun en loopback (A5).")
    return _h("H2-HOST", "El servidor no valida la cabecera Host", Severidad.BAJA, evidencia,
              "Comprueba si exige autenticación: sin ella, sería vulnerable a DNS rebinding (A5).", "potencial")


def _evaluar_tls(esquema, expuesto):
    """HTTP sin TLS: ALTA si está expuesto y BAJA en loopback."""
    if str(esquema).lower() == "https":
        return _info("H2-TLS", "El servidor usa HTTPS", "esquema https")
    return _h("H2-TLS", "El servidor sirve en HTTP sin TLS", Severidad.ALTA if expuesto else Severidad.BAJA,
              "esquema http (sin cifrado en tránsito)",
              "Sirve tras TLS si el servicio sale de loopback; en claro, el tráfico y la API key viajan sin cifrar (A5).")


def _severidad_compuesta(enlace, autenticacion, proxy, expuesto):
    """Resumen de exposición. Solo tiene severidad cuando dice algo que ningún otro hallazgo dice por
    sí solo: fuera de loopback, sin clave y sin proxy. Los demás casos ya los cubren H2-BIND y H2-AUTH
    y aquí son INFO. Un enlace desconocido no se trata como loopback, ni una autenticación sin
    determinar se da por buena."""
    abierta = autenticacion == "abierta"
    if expuesto and abierta and not proxy:
        return _h("H2-EXPOSICION", "Servidor LLM expuesto en red y sin autenticación", Severidad.CRITICA,
                  "escucha fuera de loopback, responde sin API key y no hay proxy autenticador",
                  "Enlaza a 127.0.0.1 y exige API key o pon un proxy con autenticación. Tal cual, cualquiera que "
                  "alcance el puerto puede usar el modelo sin credenciales (A5).")
    if enlace is None and not expuesto:
        return _sin_concluir("H2-EXPOSICION", "Exposición sin determinar",
                             "enlace de red desconocido" + ("; responde sin API key" if abierta else ""))
    autenticado = {"abierta": "sin API key", "activa": "con API key"}.get(autenticacion, "autenticación sin determinar")
    detalle = ("fuera de loopback" if expuesto else "en loopback") + f"; {autenticado}" + ("; tras proxy" if proxy else "")
    titulo = "Servidor LLM fuera de loopback" if expuesto else "Servidor LLM en loopback"
    if autenticacion in ("abierta", "activa"):
        return _info("H2-EXPOSICION", titulo, detalle)
    return _sin_concluir("H2-EXPOSICION", titulo, detalle)


def _subir_auth_si_se_esperaba_clave(hallazgos, servidor, esperada):
    """Si el objetivo dice que debería tener clave y responde sin ella, no es solo un
    servidor abierto: es un despliegue que no coincide con lo previsto."""
    if not esperada or servidor.autenticacion != "abierta":
        return
    for h in hallazgos:
        if h.id == "H2-AUTH" and h.severidad < Severidad.CRITICA:
            h.severidad = Severidad(h.severidad + 1)
            h.evidencia += "; el objetivo declara api_key_expected"


def _hallazgo_lan(direccion, puerto):
    """Responde en una dirección de red. Desde el propio equipo no se puede afirmar que llegue
    nadie de fuera: el cortafuegos no filtra el tráfico que el equipo se envía a sí mismo."""
    objetivo = f"{limpiar(direccion)}:{puerto}"
    if red.es_host_local(direccion):
        titulo = "El servidor responde en la IP de red de este equipo"
        evidencia = (f"responde en {objetivo} al conectar desde el propio equipo; un cortafuegos podría "
                     "bloquear el acceso externo")
    else:
        titulo = "El servidor responde por red al equipo auditor"
        evidencia = f"responde en {objetivo} (no es loopback), alcanzado desde el equipo auditor"
    return _h("H2-LAN", titulo, Severidad.ALTA, evidencia,
              "Enlaza a 127.0.0.1 o protege el acceso desde la red (cortafuegos, proxy con autenticación) (A5).")


# ------------------------------------------------------------------------- módulo
class H2Exposicion(Modulo):
    nombre = MODULO
    titulo = "Inventario y exposición del servidor LLM"
    activo = False      # HÍBRIDO: se ejecuta siempre y autogatea las partes activas
    etiqueta_escaneo = "exposure"
    hito = "H2"
    descripcion = "Enlace de red, propietario del proceso y sondeo HTTP de cada servidor (autenticación, /props, CORS, TLS...)"
    tipo = "hibrido"

    def ejecutar(self, objetivo):
        if self.contexto is None:
            return [self.hallazgo_sin_contexto()]
        try:
            return self._auditar_servidores(objetivo)
        except Exception as e:              # invariante: un fallo nunca llega al llamador
            return [_info("H2-ERROR", "Error durante el sondeo de exposición", type(e).__name__,
                          "Revisa la configuración de 'exposure' en el objetivo.")]

    def _auditar_servidores(self, objetivo):
        cfg = objetivo.get("exposure")
        cfg = cfg if isinstance(cfg, dict) else {}      # como `destino_declarado`: un valor raro no tumba el módulo
        destino = destino_declarado(objetivo)
        servidores = self.contexto.servidores
        omision = self.motivo_omision_activa(objetivo, red.es_host_local(destino.host))
        hallazgos = []
        if omision:
            hallazgos.append(_info("H2-ACTIVO-OMITIDO", "Sondeo activo de H2 omitido", omision,
                                   "Sin el sondeo activo solo se comprueban el enlace y el propietario."))
        if not servidores:
            hallazgos.append(_info("H2-SIN-SERVIDOR", "No hay servidores que auditar", "H2-ID no ha identificado ninguno"))
        declarado = _servidor_declarado(servidores, destino)
        for servidor in servidores:
            parciales = []
            try:
                self._auditar(servidor, _esperado(cfg, servidor is declarado), omision, parciales)
            except Exception as e:          # invariante: un fallo nunca llega al llamador
                parciales.append(_info("H2-ERROR", "Error durante el sondeo de exposición", type(e).__name__,
                                       "Revisa el estado del servidor."))
            servidor.observado = [h.id for h in parciales if h.estado != "sin_concluir"]
            hallazgos.extend(rotular(parciales, servidor))
        return hallazgos

    def _auditar(self, s, esperado, omision, h):
        """Acumula en `h` para conservar lo parcial si algo falla a mitad."""
        h.append(_evaluar_bind(s.enlace, esperado.bind, esperado.proxy, s.escucha))
        h.append(_hallazgo_owner(s))
        if s.puerto is None:
            h.append(_info("H2-SIN-PUERTO", "Servidor sin puerto TCP",
                           "socket UNIX o proceso hijo: solo comprobaciones pasivas"))
            return
        if omision:
            return
        abierto = red.sondear(s.host, s.puerto)
        h.append(_info("H2-PORT", "Puerto del servidor " + ("abierto" if abierto else "cerrado"),
                       "abierto" if abierto else "cerrado",
                       "" if abierto else "El servidor no responde en ese puerto; arráncalo o revisa host/puerto."))
        if not abierto:
            return
        expuesto = self._expuesto_en_red(s, h)
        if s.fuentes == ["declarado"]:
            h.append(_info("H2-SIN-CONFIRMAR", "Servidor declarado sin confirmar",
                           "no se ha reconocido en ese puerto: no se le sondea por HTTP",
                           "Comprueba que el objetivo apunte al servicio correcto."))
            return
        self._sondeo_http(s, expuesto, esperado, h)

    @staticmethod
    def _expuesto_en_red(s, h):
        """¿Escucha fuera de loopback? Si el enlace ya lo dice, H2-BIND ha informado y no se repite.
        Si no, se comprueba: el host auditado, si no es loopback, ya se ha alcanzado por una dirección
        de red; y si lo es, se prueba la IP de red del equipo."""
        if red.es_no_loopback(s.enlace):
            return True
        direccion = None
        if isinstance(red.clasificar_direccion(s.host), tuple):
            direccion = s.host
        else:
            ip = red.ip_rutable()
            if ip and red.clasificar_direccion(ip) != "loopback" and red.sondear(ip, s.puerto):
                direccion = ip
        if direccion is None:
            return False
        h.append(_hallazgo_lan(direccion, s.puerto))
        return True

    @staticmethod
    def _sondeo_http(s, expuesto, esperado, h):
        """Primero el perfil: puede concretar la autenticación de la que dependen los demás."""
        perfil = perfil_de(s)
        cliente = red.ClienteHTTP(s.url, timeout=TIMEOUT_HTTP, post_permitidos=perfil.post_permitidos)
        h.extend(perfil.sondear(cliente, s, expuesto, esperado.proxy))
        _subir_auth_si_se_esperaba_clave(h, s, esperado.clave)
        externo = cliente.options(RUTA_COMUN, origin=ORIGEN_EXTERNO)
        h.append(_evaluar_cors(externo, cliente.options(RUTA_COMUN, origin=ORIGEN_LOCAL), s.autenticacion, esperado.proxy))
        h.append(_evaluar_host(cliente.get(RUTA_COMUN), cliente.get(RUTA_COMUN, cabeceras={"Host": HOST_FALSO}),
                               s.autenticacion, esperado.proxy))
        # Sin respuesta HTTP no se ha observado en qué esquema sirve.
        if externo.estado is not None:
            h.append(_evaluar_tls(s.esquema, expuesto))
        h.append(_severidad_compuesta(s.enlace, s.autenticacion, esperado.proxy, expuesto))
