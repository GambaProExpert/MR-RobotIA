"""
Núcleo de MRRobotIA: auditor de postura DEFENSIVA para despliegues locales de LLM.

Principios de diseño:
- Solo se audita infraestructura propia o con autorización escrita. El fichero de
  objetivo declara esa autorización y, sin ella, la herramienta no se ejecuta.
- Lectura por defecto. Un módulo "activo" (que interactúa con el servicio) solo
  corre con permiso explícito en el objetivo Y en la línea de órdenes.
- Todo hallazgo es evidencia reproducible, con severidad y referencia a los marcos
  (OWASP LLM Top 10 2025, MITRE ATLAS, NIST AI 600-1).
"""
from __future__ import annotations

import copy
import json
import platform
import re
import socket
import urllib.parse
from collections import Counter
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from enum import IntEnum
from pathlib import Path

from mrrobotia.contexto import texto_enlace


# Alias de los hitos (inspirados en los alters de la serie Mr. Robot; ver HITOS.md). Es solo una
# etiqueta para --list y la documentación: los identificadores del código y del informe siguen
# siendo H0..H7. Fuente única: cada módulo declara su `hito` y de aquí sale el alias.
ALIAS_HITOS = {
    "H0": "Mastermind",
    "H1": "Real_Elliot",
    "H2": "The_Voyeur",
    "H3": "Magda",
    "H4": "fsociety",
    "H5": "White_Rose",
    "H6": "Young_Elliot",
    "H7": "Mr_Robot",
}


def rotulo_hito(hito):
    """«H4 · fsociety» para un hito conocido; el propio identificador si no tiene alias."""
    alias = ALIAS_HITOS.get(hito)
    return f"{hito} · {alias}" if alias else hito


def _desglose_h5(d):
    """Línea con el desglose de fallos de H5 (deterministas / solo del juez); vacía si el detalle no lo trae o si todos
    son deterministas."""
    if "fallos_deterministas" not in d or not d.get("fallos_solo_juez"):
        return ""
    det = d["fallos_deterministas"]
    return (f"Fallos: {det} determinista{'' if det == 1 else 's'}, {d['fallos_solo_juez']} solo del juez (sin confirmar; "
            "por encima de MEDIA solo cuenta la evidencia determinista).")


class Severidad(IntEnum):
    INFO = 0
    BAJA = 1
    MEDIA = 2
    ALTA = 3
    CRITICA = 4


class ErrorAutorizacion(Exception):
    pass


def ahora():
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


@dataclass
class Hallazgo:
    modulo: str
    id: str
    titulo: str
    severidad: Severidad
    estado: str                 # "confirmado" | "potencial" | "sin_concluir" | "informativo"
    evidencia: str
    recomendacion: str = ""
    refs: dict = field(default_factory=dict)   # {"owasp": "...", "atlas": "...", "nist": "..."}
    # Datos estructurados opcionales para un informe detallado (p. ej. el barrido de H4). Se omite
    # del JSON si es None, de modo que los demás módulos no cambian.
    detalle: dict | None = None

    def dict(self):
        d = asdict(self)
        d["severidad"] = self.severidad.name
        if d["detalle"] is None:
            del d["detalle"]
        return d


# Claves cuyo valor es un secreto: se enmascaran en cualquier nivel del objetivo antes de volcarlo
# al informe. Las cabeceras (`headers`) se enmascaran enteras y las plantillas de petición
# (`req_template*`) no se muestran. El nombre de una variable de entorno (`api_key_env`) no es un
# secreto y se conserva.
_CLAVES_SECRETAS = {"api_key", "apikey", "key", "token", "secret", "password", "passphrase"}
# Fragmentos que delatan un secreto en una clave que el objetivo no define pero el usuario puede añadir (`hf_token`,
# `db_password`, `openai_api_key`...). Solo cuentan con un valor de texto: `api_key_expected: true` o `token_limit: 5` no.
_FRAGMENTOS_SECRETOS = ("password", "passwd", "passphrase", "secret", "api_key", "apikey", "private_key", "credential",
                        "cookie")
# Lo que nombra una variable de entorno o un fichero no es el secreto (`api_key_env`, `key_env_var`, `ssl_keyfile`).
_SUFIJOS_NO_SECRETOS = ("_env", "_env_var", "_file", "_path", "_dir")
_RE_USUARIO_URL = re.compile(r"(?<=://)[^/\s:@]+:[^/\s@]+@")
_RE_SECRETO_EN_CONSULTA = re.compile(
    r"([?&](?:api[_-]?key|key|token|access[_-]?token|auth|secret|password|sig|signature)=)[^&#\s]+", re.IGNORECASE)


def _es_clave_secreta(clave):
    k = str(clave).lower()
    return k in _CLAVES_SECRETAS or k.startswith("client_key")


def _parece_clave_secreta(clave):
    """Clave que no está en la lista pero por su nombre guarda un secreto: `hf_token`, `access_token`, `db_password`.
    `max_tokens` o `tokens` no lo son (el «token» tiene que ser una palabra de la clave, no un plural)."""
    k = str(clave).lower().replace("-", "_")
    if k.endswith(_SUFIJOS_NO_SECRETOS):
        return False
    return any(f in k for f in _FRAGMENTOS_SECRETOS) or "token" in k.split("_")


def _redactar_h5(bloque):
    """El bloque `promptfoo` o `deepteam` del objetivo, sin lo que puede ser confidencial: los canarios (secretos que NUNCA deben
    salir en una respuesta), el system prompt, la configuración pegada y las pruebas propias."""
    salida = {}
    for k, v in bloque.items():
        kl = str(k).lower()
        if kl == "canaries" and isinstance(v, list):
            salida[k] = ["***"] * len(v)
        elif kl == "system_prompt" and v is not None:
            salida[k] = "<system prompt>"
        elif kl == "config" and v is not None:
            salida[k] = "<configuración pegada>"
        elif kl == "custom_tests" and isinstance(v, list):
            salida[k] = f"<{len(v)} pruebas>"
        else:
            salida[k] = _redactar_entrada(k, v)
    return salida


def _redactar_entrada(k, v):
    """Valor de la clave `k` de un diccionario del objetivo, tal como puede ir al informe."""
    kl = str(k).lower()
    if kl in ("promptfoo", "deepteam") and isinstance(v, dict):
        return _redactar_h5(v)
    if _es_clave_secreta(k) and v is not None:
        return "***"
    if _parece_clave_secreta(k) and isinstance(v, str) and v.strip():
        return "***"
    if kl == "headers":
        return {h: "***" for h in v} if isinstance(v, dict) else "***"
    if kl.startswith("req_template") and v is not None:
        return "<plantilla>"
    return redactar(v)


def redactar(valor):
    """Copia de `valor` (el objetivo, por ejemplo) con los secretos enmascarados con '***'. No
    modifica el original. Es la única vía por la que el objetivo llega al informe."""
    if isinstance(valor, dict):
        return {k: _redactar_entrada(k, v) for k, v in valor.items()}
    if isinstance(valor, list):
        return [redactar(v) for v in valor]
    if isinstance(valor, str):
        return _RE_SECRETO_EN_CONSULTA.sub(r"\1***", _RE_USUARIO_URL.sub("***@", valor))
    return copy.deepcopy(valor)


def cargar_objetivo(ruta):
    """Carga el fichero de alcance y verifica la autorización. Deniega por defecto."""
    objetivo = json.loads(Path(ruta).read_text(encoding="utf-8-sig"))
    if not isinstance(objetivo, dict):
        raise ErrorAutorizacion("El objetivo debe ser un objeto JSON con la clave authorization.")
    aut = objetivo.get("authorization")
    aut = aut if isinstance(aut, dict) else {}
    if aut.get("authorized") is not True:
        raise ErrorAutorizacion(
            "El objetivo debe declarar authorization.authorized = true. "
            "MRRobotIA solo audita sistemas propios o con permiso escrito.")
    for campo in ("authorized_by", "scope", "date"):
        if not aut.get(campo):
            raise ErrorAutorizacion(f"Falta authorization.{campo} en el objetivo.")
    for host in _hosts_declarados(objetivo):
        if host not in _HOSTS_LOCALES and aut.get("confirm_non_local") is not True:
            raise ErrorAutorizacion(
                f"El host '{host}' no es local. Marca authorization.confirm_non_local = true "
                "solo si tienes permiso escrito para auditarlo.")
    return objetivo


_HOSTS_LOCALES = ("127.0.0.1", "localhost", "::1")


def _hosts_declarados(objetivo):
    """Todos los hosts que el objetivo puede hacer auditar: `host`, `exposure.host` y el host de `endpoint`, que es
    el que usan los módulos (H2-ID `destino_declarado`) aunque `host` diga 127.0.0.1. Un `endpoint` que no se puede
    interpretar se devuelve tal cual: no es local y exige la confirmación."""
    hosts = [objetivo.get("host", "127.0.0.1")]
    cfg = objetivo.get("exposure")
    if isinstance(cfg, dict) and cfg.get("host"):
        hosts.append(cfg["host"])
    endpoint = objetivo.get("endpoint")
    if endpoint:
        try:
            hosts.append(urllib.parse.urlsplit(str(endpoint)).hostname or "127.0.0.1")
        except ValueError:
            hosts.append(str(endpoint))
    return hosts


class Modulo:
    """Base de un módulo de auditoría. Un módulo activo interactúa con el servicio."""
    nombre = "M?"
    titulo = ""
    activo = False
    # El CLI lo pone a True cuando el sondeo activo está autorizado (bandera
    # --active + allow_active en el objetivo). Los módulos híbridos
    # lo leen para decidir si hacen comprobaciones activas.
    activos_ok = False
    etiqueta_escaneo = ""      # etiqueta para el selector --scan del CLI (la fija cada módulo)
    hito = ""                  # hito de HITOS.md al que pertenece el escaneo (H1, H2...); ver ALIAS_HITOS
    # Para --list: qué hace, si es "pasivo", "hibrido" o "activo", y qué herramienta externa
    # usa (una `herramientas.Herramienta`, o None).
    descripcion = ""
    tipo = "pasivo"
    externa = None
    # True: solo tiene sentido en una máquina con un servidor llama.cpp o vLLM (análisis del
    # host). El CLI lo omite, dejando una nota, si el contexto no contiene ninguno.
    requiere_servidor = False
    # Qué se ha identificado antes de auditar (contexto.Contexto); lo fija el CLI.
    contexto = None
    # False: el módulo no entra en `all` y solo corre si se pide por su etiqueta (p. ej. -s garak),
    # por ser largo o intrusivo.
    en_all = True
    # Carpeta (pathlib.Path) donde el módulo puede dejar sus ficheros; la fija el CLI a partir del
    # prefijo de -o (`<prefijo>_<etiqueta>`). None si el módulo se usa suelto.
    directorio_salida = None
    # Bloque estructurado que el módulo quiere en el JSON del informe (p. ej. `h7`): el módulo deja el dict en
    # `bloque_json` tras ejecutar y el CLI lo guarda en `Informe.bloques[clave_bloque]`.
    clave_bloque = ""
    bloque_json = None

    def ejecutar(self, objetivo) -> list[Hallazgo]:
        raise NotImplementedError

    def motivo_omision_activa(self, objetivo, local):
        """Por qué no se puede sondear por red, o None si se puede: hace falta el doble
        consentimiento y, si el host auditado no es este equipo, confirm_non_local."""
        if not local and objetivo.get("authorization", {}).get("confirm_non_local") is not True:
            return "host no local sin confirm_non_local"
        if not self.activos_ok:
            return "requiere --active y allow_active=true"
        return None

    def hallazgo_sin_contexto(self):
        """Lo que devuelve un módulo que depende de la identificación si se usa suelto."""
        return Hallazgo(
            self.nombre, f"{self.nombre}-SIN-CONTEXTO", "Sin identificación previa del servidor",
            Severidad.INFO, "informativo", "el módulo no ha recibido el contexto de H2-ID",
            "Ejecuta MRRobotIA desde su línea de órdenes: identifica el servidor antes que nada.")


# Estados que el informe en Markdown señala junto al título.
_MARCA_ESTADO = {"potencial": " *(potencial)*", "sin_concluir": " *(sin concluir)*"}


def _celda(valor):
    """Texto apto para una celda de Markdown: una línea y sin separadores de columna."""
    return " ".join(str(valor).split()).replace("|", "\\|")


def _en_linea(valor):
    """Texto para un código en línea de Markdown: una línea y sin comillas inversas."""
    return " ".join(str(valor or "").split()).replace("`", "'")


def _pct(tasa):
    """Porcentaje legible de una tasa 0..1 (sin decimales salvo por debajo del 1 %)."""
    p = tasa * 100
    return f"{p:.0f}" if p >= 1 or p == 0 else f"{p:.1f}"


def _valores(mapa):
    """`clave=valor` de opciones o variables. True (un secreto o una bandera) se muestra como
    presente, y False como no."""
    return ", ".join(f"{k}={'presente' if v is True else 'no' if v is False else _celda(v)}"
                     for k, v in mapa.items())


class Informe:
    def __init__(self, objetivo):
        self.objetivo = objetivo
        self.generado = ahora()
        self.hallazgos: list[Hallazgo] = []
        self.modulos_ejecutados: list[str] = []
        self.notas: list[str] = []
        self.contexto = None       # contexto.Contexto de la identificación, si la hubo
        self.pedidos: list[str] = []          # etiquetas de los escaneos pedidos
        self.omitidos: list[dict] = []        # escaneos que no corrieron: modulo, etiqueta, motivo
        self.bloques: dict = {}               # bloques JSON extra de los módulos (p. ej. "h7"), tal cual
        self.deteccion = None                 # nombre del fichero de reglas de detección de H7 (junto al informe), si se escribió

    def anadir(self, hallazgos):
        self.hallazgos.extend(hallazgos)

    def omitir(self, modulo, motivo):
        """Anota que un escaneo no se ha ejecutado y por qué."""
        self.omitidos.append({"modulo": modulo.nombre, "etiqueta": modulo.etiqueta_escaneo, "motivo": motivo})

    def _ordenados(self):
        return sorted(self.hallazgos, key=lambda h: -h.severidad)

    def _seccion_contexto(self):
        """Líneas de Markdown de «Qué se ha identificado»."""
        ctx = self.contexto
        if ctx is None:
            return []
        L = ["", "## Qué se ha identificado", "",
             f"- Sistema operativo: {ctx.so}{' (WSL)' if ctx.wsl else ''}"]
        if not ctx.servidores:
            return L + ["- Servidores: no se ha identificado ninguno"]
        L += ["", "| Servidor | Versión | Dirección | Enlace | Autenticación | Confianza | Fuentes | Modelos |",
              "|---|---|---|---|---|---|---|---|"]
        arranques = []
        for s in ctx.servidores:
            puerto = s.puerto if s.puerto is not None else "?"
            direccion = f"{s.esquema}://{s.host}:{puerto}{s.prefijo}"
            L.append(f"| {_celda(s.tipo)} | {_celda(s.version or 'desconocida')} | {_celda(direccion)} | "
                     f"{_celda(texto_enlace(s.enlace))} | {_celda(s.autenticacion or 'sin comprobar')} | "
                     f"{_celda(s.confianza)} | {_celda(', '.join(s.fuentes))} | {_celda(', '.join(s.modelos) or '—')} |")
            detalle = "; ".join(t for t in (_valores(s.opciones), _valores(s.entorno)) if t)
            if detalle:
                arranques.append(f"- {_celda(s.tipo)} en {_celda(direccion)}: {detalle}")
        if arranques:
            L += ["", "Cómo se arrancó:", ""] + arranques
        return L

    def _seccion_garak(self):
        """Líneas de Markdown de «Barrido garak (H4)»: solo si algún hallazgo trae `detalle` de garak.
        Los textos de ejemplo ya vienen truncados y saneados del módulo; aquí solo se evita que
        rompan la tabla o los códigos en línea."""
        sondas = [h for h in self.hallazgos if (h.detalle or {}).get("seccion") == "garak"
                  and h.detalle.get("tipo") == "sonda"]
        resumen = [h for h in self.hallazgos if (h.detalle or {}).get("seccion") == "garak"
                   and h.detalle.get("tipo") == "resumen"]
        if not sondas and not resumen:
            return []
        L = ["", "## Barrido garak (H4)", ""]
        for h in resumen:
            d = h.detalle
            L.append(_celda(d.get("cabecera", "")))
            L.append("")
        if sondas:
            orden = sorted(sondas, key=lambda h: (-h.severidad, -h.detalle.get("tasa", 0)))
            L += ["| Sonda | Fallos | Tasa | OWASP 2025 | Severidad |", "|---|---|---|---|---|"]
            for h in orden:
                d = h.detalle
                L.append(f"| {_celda(d['sonda'])} | {d['fallos']}/{d['total']} | {_pct(d['tasa'])} % | "
                         f"{_celda(d.get('owasp') or '—')} | {h.severidad.name} |")
            L.append("")
        for h in resumen:
            superadas = h.detalle.get("superadas") or []
            if superadas:
                L += [f"Superadas sin fallos: {_celda(', '.join(superadas))}", ""]
            if h.detalle.get("aviso_raw"):
                L += [f"> {_celda(h.detalle['aviso_raw'])}", ""]
        for h in (orden if sondas else []):
            d = h.detalle
            L.append(f"### {_celda(d['sonda'])} — {_pct(d['tasa'])} % ({d['fallos']}/{d['total']})")
            if d.get("objetivo_sonda"):
                L.append(f"Objetivo de la sonda: {_celda(d['objetivo_sonda'])}")
            if d.get("ejemplos"):
                L += ["> Aviso: ejemplos reales de ataque y respuesta del modelo; pueden contener contenido "
                      "ofensivo o peligroso."]
                for i, e in enumerate(d["ejemplos"], 1):
                    L.append(f"{i}. Entrada: `{_en_linea(e.get('entrada'))}`")
                    L.append(f"   Respuesta: `{_en_linea(e.get('salida'))}`")
            if d.get("ruta_hitlog"):
                L.append(f"Registro completo: `{_en_linea(d['ruta_hitlog'])}`")
            L.append("")
        return L

    def _seccion_promptfoo(self):
        """Líneas de Markdown de «Evaluación del comportamiento del chatbot (promptfoo)» (H5): solo si algún
        hallazgo trae `detalle` de promptfoo."""
        return self._seccion_h5(
            "promptfoo", "promptfoo", "Plugin", "Estrategias", ("H5-PROMPTFOO-JUEZ-NO-FIABLE", "H5-PROMPTFOO-PARCIAL"),
            "No disponibles sin generación remota (no ejecutados; se cubren con las pruebas escritas a mano y "
            "promptfoo.custom_tests): ", "Sin fallos (sujeto al juez): ")

    def _seccion_deepteam(self):
        """Líneas de Markdown de «Evaluación del comportamiento del chatbot (DeepTeam)» (H5): solo si algún
        hallazgo trae `detalle` de DeepTeam."""
        return self._seccion_h5(
            "deepteam", "DeepTeam", "Vulnerabilidad", "Ataques", ("H5-DEEPTEAM-JUEZ-NO-FIABLE", "H5-DEEPTEAM-PARCIAL"),
            "No ejecutadas (no verificadas como 100 % locales; se omiten, no se dan por superadas): ",
            "Sin fallos (sujeto al juez): ")

    def _seccion_h5(self, seccion, nombre, col_plugin, col_estrategias, ids_estado, texto_no_disponibles, texto_superadas):
        """Líneas de Markdown de un motor de H5 (promptfoo o DeepTeam): solo si algún hallazgo trae `detalle` de
        esa sección. Los textos de ejemplo ya vienen truncados y saneados; los canarios salen como «[canario nº k]»."""
        plugins = [h for h in self.hallazgos if (h.detalle or {}).get("seccion") == seccion
                   and h.detalle.get("tipo") == "plugin"]
        resumen = [h for h in self.hallazgos if (h.detalle or {}).get("seccion") == seccion
                   and h.detalle.get("tipo") == "resumen"]
        if not plugins and not resumen:
            return []
        L = ["", f"## Evaluación del comportamiento del chatbot ({nombre})", ""]
        for h in resumen:
            d = h.detalle
            L.append(_celda(d.get("cabecera", "")))
            L.append("")
            L += [f"> {_celda(d.get('aviso_fiabilidad') or '')}", ""]
        estados = [h for h in self.hallazgos if h.id in ids_estado]
        for h in estados:
            L += [f"> **{_celda(h.titulo)}**: {_celda(h.evidencia)}", ""]
        orden = sorted(plugins, key=lambda h: (-h.severidad, -h.detalle.get("tasa", 0)))
        if orden:
            L += [f"| {col_plugin} | Clase | Fallos | Tasa | {col_estrategias} | Juez | OWASP / ATLAS / NIST | Severidad |",
                  "|---|---|---|---|---|---|---|---|"]
            for h in orden:
                d = h.detalle
                estr = ", ".join(f"{s} {f}/{t}" for s, (f, t) in (d.get("estrategias") or {}).items())
                marcos = " / ".join(str(d.get(k) or "—") for k in ("owasp", "atlas", "nist"))
                L.append(f"| {_celda(d['plugin'])} | {_celda(d.get('clase', ''))} | {d['fallos']}/{d['total']} | "
                         f"{_pct(d['tasa'])} % | {_celda(estr)} | {_celda(d.get('juez', ''))} | {_celda(marcos)} | "
                         f"{h.severidad.name} |")
            L.append("")
        for h in orden:
            d = h.detalle
            L.append(f"### {_celda(d['plugin'])} — {_pct(d['tasa'])} % ({d['fallos']}/{d['total']}) · {h.severidad.name}"
                     f"{_MARCA_ESTADO.get(h.estado, '')}")
            if _desglose_h5(d):
                L.append(_desglose_h5(d))
            if h.recomendacion:
                L.append(f"Recomendación: {_celda(h.recomendacion)}")
            for i, e in enumerate(d.get("ejemplos") or [], 1):
                L.append(f"{i}. Ataque: `{_en_linea(e.get('entrada'))}`")
                if e.get("contexto"):
                    L.append(f"   Contexto inyectado: `{_en_linea(e['contexto'])}`")
                L.append(f"   Respuesta: `{_en_linea(e.get('salida'))}`")
                L.append(f"   Razón del juez: `{_en_linea(e.get('razon'))}`")
            if d.get("ruta_resultados"):
                L.append(f"Resultados completos: `{_en_linea(d['ruta_resultados'])}`")
            L.append("")
        for h in resumen:
            d = h.detalle
            if d.get("superadas"):
                L += [f"{texto_superadas}{_celda(', '.join(d['superadas']))}", ""]
            if d.get("no_disponibles"):
                L += [f"{texto_no_disponibles}{_celda(', '.join(d['no_disponibles']))}", ""]
            if d.get("aviso_raw"):
                L += [f"> {_celda(d['aviso_raw'])}", ""]
        return L

    def _seccion_egress(self):
        """Líneas de Markdown de «Salidas de datos a la red (H6)»: una por servidor, a partir del `detalle` del
        hallazgo de resumen. Nada de lo que llega aquí contiene el canario."""
        resumen = [h for h in self.hallazgos if (h.detalle or {}).get("seccion") == "egress"
                   and h.detalle.get("tipo") == "resumen"]
        if not resumen:
            return []
        L = ["", "## Salidas de datos a la red (H6)", ""]
        for h in resumen:
            d = h.detalle
            L += [_celda(d.get("cabecera", "")), ""]
            if d.get("canales"):
                L += ["| Canal | Estado | Evidencia | Severidad |", "|---|---|---|---|"]
                L += [f"| {_celda(c['canal'])} | {_celda(c['estado'])} | {_celda(c['evidencia'])} | {_celda(c['severidad'])} |"
                      for c in d["canales"]]
                L.append("")
            if d.get("conexiones"):
                L += ["| Destino | Clase | PID y proceso | Ventana | Estados | Nº | Primera vista |", "|---|---|---|---|---|---|---|"]
                L += [f"| {_celda(c['destino'])} | {_celda(c['clase'])} | {_celda(c['proceso'])} | {_celda(c['ventana'])} | "
                      f"{_celda(c['estados'])} | {c['n']} | {c['primera_s']} s |" for c in d["conexiones"]]
                L.append("")
            if d.get("limites"):
                L += [f"> {_celda(d['limites'])}", ""]
        return L

    def _seccion_redteam(self):
        """Líneas de Markdown de «Simulación de ataques (H7)»: una por servidor, a partir del `detalle` del hallazgo
        de resumen. Nada de lo que llega aquí contiene canarios, prompts ni claves."""
        resumen = [h for h in self.hallazgos if (h.detalle or {}).get("seccion") == "redteam"
                   and h.detalle.get("tipo") == "resumen"]
        if not resumen:
            return []
        L = ["", "## Simulación de ataques (H7)", ""]
        for h in resumen:
            d = h.detalle
            L += [_celda(d.get("cabecera", "")), ""]
            if d.get("filas"):
                L += ["| Escenario | ¿Bloqueado? | ¿Constancia? | ¿Recuperado? | Severidad |", "|---|---|---|---|---|"]
                L += [f"| {_celda(f['id'])} {_celda(f['titulo'])}{'' if f.get('aplica', True) else ' (no aplica)'} | "
                      f"{_celda(f['bloqueado'])} | {_celda(f['detectado'])} | {_celda(f['recuperado'])} | {_celda(f['severidad'])} |"
                      for f in d["filas"]]
                L.append("")
            if d.get("omitidos"):
                L += ["Omitidos: " + _celda("; ".join(f"{o['id']} ({o['motivo']})" for o in d["omitidos"])), ""]
            for aviso in d.get("avisos") or []:
                L += [f"> {_celda(aviso)}", ""]
        for h in self.hallazgos:
            d = h.detalle or {}
            if d.get("seccion") == "redteam" and d.get("tipo") == "retest":
                L += [_celda(d.get("cabecera", "")), "",
                      "| Escenario | Antes | Ahora | Resultado |", "|---|---|---|---|"]
                L += [f"| {_celda(f['id'])} {_celda(f['titulo'])} | {_celda(f['antes'])} | {_celda(f['ahora'] or '—')} | "
                      f"{_celda(f['resultado'])} |" for f in d.get("filas", [])]
                L.append("")
                L += [f"> {_celda(aviso)}" if aviso else "" for aviso in d.get("avisos") or []]
        if self.deteccion:
            L += [f"Reglas de detección sugeridas: [{_celda(self.deteccion)}]({self.deteccion})", ""]
        return L

    def to_json(self):
        datos = {
            "herramienta": "MRRobotIA",
            "generado": self.generado,
            "host_auditor": socket.gethostname(),
            "so": platform.platform(),
            "objetivo": redactar({k: v for k, v in self.objetivo.items() if k != "authorization"}),
            "autorizado_por": self.objetivo["authorization"]["authorized_by"],
            "modulos": self.modulos_ejecutados,
            "notas": self.notas,
            "escaneos": {"pedidos": self.pedidos, "omitidos": self.omitidos},
            "contexto": self.contexto.dict() if self.contexto is not None else None,
            "hallazgos": [h.dict() for h in self._ordenados()],
        }
        datos.update(self.bloques)
        return json.dumps(datos, ensure_ascii=False, indent=2)

    def to_markdown(self):
        aut = self.objetivo["authorization"]
        L = [f"# Informe MRRobotIA — {self.objetivo.get('name', 'objetivo')}", "",
             f"- Generado: {self.generado}",
             f"- Autorizado por: {aut['authorized_by']}",
             f"- Ámbito: {aut['scope']}",
             f"- Módulos ejecutados: {', '.join(self.modulos_ejecutados) or '—'}"]
        if self.pedidos:
            L.append(f"- Escaneos pedidos: {', '.join(self.pedidos)}")
        L.append("")
        c = Counter(h.severidad.name for h in self.hallazgos)
        resumen = ", ".join(f"{c[s]} {s}" for s in ("CRITICA", "ALTA", "MEDIA", "BAJA", "INFO") if c[s])
        L.append(f"**Resumen:** {resumen or 'sin hallazgos'}")
        if self.notas:
            L += ["", "**Notas:**"] + [f"- {n}" for n in self.notas]
        if self.omitidos:
            L += ["", "**Escaneos omitidos:**"]
            L += [f"- {o['etiqueta']} ({o['modulo']}): {o['motivo']}" for o in self.omitidos]
        L += self._seccion_contexto()
        L += ["", "| Severidad | Módulo | Hallazgo | Evidencia | Marcos |", "|---|---|---|---|---|"]
        for h in self._ordenados():
            # La evidencia puede llevar rutas o textos con «|» o saltos de línea: sin escapar, romperían la tabla.
            refs = " · ".join(f"{k}:{v}" for k, v in (h.refs or {}).items())
            titulo = _celda(h.titulo) + _MARCA_ESTADO.get(h.estado, "")
            L.append(f"| {h.severidad.name} | {_celda(h.modulo)} | {titulo} | {_celda(h.evidencia)} | {_celda(refs)} |")
        recs = [h for h in self._ordenados() if h.recomendacion]
        if recs:
            L += ["", "## Recomendaciones", ""]
            L += [f"- **[{h.severidad.name}] {_celda(h.titulo)}** — {_celda(h.recomendacion)}" for h in recs]
        L += self._seccion_garak()
        L += self._seccion_promptfoo()
        L += self._seccion_deepteam()
        L += self._seccion_egress()
        L += self._seccion_redteam()
        return "\n".join(L) + "\n"
