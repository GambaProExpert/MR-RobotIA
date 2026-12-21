"""
H7 · adaptadores opcionales a herramientas externas: Schemathesis (FUZ-01) y vegeta (CAR-01).

Este fichero NO ejecuta nada: define las `Herramienta` (las detecta `herramientas.detectar`, las lista `--check-tools` y las
documenta `instalacion.py`) y las funciones puras que preparan la entrada de cada herramienta y resumen su salida. Quien las
lanza es el escenario correspondiente de `h7_redteam.py`, que pasa por `herramientas.ejecutar` (sin shell, con la orden como
lista, matando el árbol de procesos al agotarse el tiempo o cuando el cortafuegos lo pide).

Garantías que viven aquí y se prueban sin las herramientas:
- Schemathesis solo recibe un esquema OpenAPI FILTRADO: únicamente las rutas de la lista permitida, nunca una ruta prohibida del
  perfil, con `max_tokens` fijo, sin parámetros caros y sin ejemplos propios. Sus casos solo van a esas operaciones: sin
  métodos no declarados (`phases.coverage.unexpected-methods = []`), sin seguir redirecciones (`--max-redirects 0`), sin
  reducir los fallos (`--no-shrink`) ni reutilizar casos de otra ejecución (`--generation-database none`).
- Límite conocido: Schemathesis 4.x manda siempre, antes de las pruebas, DOS sondas propias que no se pueden desactivar ni
  por opción ni por configuración (en la 4.35.1 se lanzan sin condición en `engine/run/setup.py`): `GET <url base>` con una
  cabecera con un byte nulo y `GET <url base>/schemathesis-probe%5C%1B%01`. Son lecturas sin efecto a la raíz de la URL base,
  nunca a una ruta del perfil, y se cuentan en el presupuesto (`SONDAS_SCHEMATHESIS`). Así que Schemathesis no toca
  NADA más que las operaciones del fichero, salvo esas dos sondas.
- vegeta recibe un ritmo y una duración con tope duro y descontados del presupuesto.
- La clave real nunca va en la línea de órdenes: a Schemathesis le llega por una variable de entorno del subproceso y a vegeta
  por un fichero de objetivos con permisos restringidos que el llamador borra al terminar.
- Ninguna de las dos herramientas hereda un proxy ni la variable con la clave del auditor.

Solo biblioteca estándar.
"""
from __future__ import annotations

import copy
import json
import math
import os
import re
import xml.etree.ElementTree as ET
from pathlib import Path

from mrrobotia.herramientas import Herramienta
from mrrobotia.perfiles.base import limpiar, normalizar_ruta

VERSION_SCHEMATHESIS = "4.35.1"
VERSION_MINIMA_SCHEMATHESIS = "4.0.0"
VERSION_VEGETA = "12.13.0"
REFS_FUZZ = {"owasp": "LLM10", "atlas": "AML.T0049", "nist": "2.9"}
REFS_CARGA = {"owasp": "LLM10", "atlas": "AML.T0029", "nist": "2.9"}

SCHEMATHESIS = Herramienta(
    "schemathesis", "schemathesis", version_args=("--version",),
    exigida=VERSION_MINIMA_SCHEMATHESIS, fijada=VERSION_SCHEMATHESIS, refs=REFS_FUZZ)
# vegeta no tiene `--version`: imprime «Version: 12.13.0» con `-version`.
VEGETA = Herramienta(
    "vegeta", "vegeta", version_args=("-version",), fijada=VERSION_VEGETA, refs=REFS_CARGA,
    version_patron=r"Version:\s*v?(\d+\.\d+\.\d+)")

RUTA_ESQUEMA_LLAMACPP = Path(__file__).resolve().parent.parent / "datos" / "esquema_llamacpp_h7.json"
# Variable del subproceso de Schemathesis que lleva la clave real (el fichero de configuración solo dice `${...}`).
VARIABLE_CLAVE = "MRROBOTIA_H7_API_KEY"
# Lista PERMITIDA de rutas por servidor: lo que no está aquí no entra en el esquema. Solo inferencia sin efectos de estado.
RUTAS_PERMITIDAS = {
    "llama.cpp": ("/v1/chat/completions", "/completion", "/tokenize"),
    "vllm": ("/v1/chat/completions", "/v1/completions", "/tokenize"),
}
CAMPOS_TOKENS = ("max_tokens", "max_completion_tokens", "n_predict")
# Parámetros que encarecen la petición: se quitan del esquema (el fuzzer no puede generarlos).
CAMPOS_CAROS = ("n", "best_of", "logprobs", "top_logprobs", "prompt_logprobs", "n_probs", "stream_options")
VARIABLES_PROXY = ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy")
MAX_JUNIT = 2 * 1024 * 1024
# Sondas propias de Schemathesis 4.x antes de las pruebas (NullByteInHeader y UnsafePathDecoder): no se pueden desactivar.
SONDAS_SCHEMATHESIS = 2
# Peticiones de más por operación que falla: Hypothesis repite UNA vez el caso que falla para informar de él (sin reducirlo).
REPETICION_FALLO = 1
MAX_SALIDA_LOG = 64 * 1024

# Topes duros de vegeta (la configuración del objetivo nunca puede superarlos).
TOPE_RATE = 10
TOPE_DURACION_S = 120
TOPE_TOKENS_CARGA = 4


# ------------------------------------------------------------------------------------------- entorno
def entorno_seguro(base, *, quitar=(), extra=None):
    """Entorno de un subproceso de herramienta externa: sin proxies (la herramienta habla directo con el servidor auditado y
    con nada más), sin las variables de `quitar` (la de la clave del auditor) y con `extra`. No muta `base`."""
    env = {k: v for k, v in base.items() if k not in VARIABLES_PROXY and k not in quitar}
    env["NO_PROXY"] = env["no_proxy"] = "*"
    env.update(extra or {})
    return env


# ------------------------------------------------------------------------------------------- Schemathesis
def cargar_esquema_llamacpp(ruta=None):
    """Esquema mínimo propio de llama.cpp, o None si no se puede leer."""
    try:
        d = json.loads(Path(ruta or RUTA_ESQUEMA_LLAMACPP).read_text(encoding="utf-8"))
        return d if isinstance(d, dict) and isinstance(d.get("paths"), dict) else None
    except (OSError, ValueError):
        return None


def _resolver(nodo, componentes, vistos=()):
    """Copia de `nodo` con los `$ref` locales de #/components/schemas/ sustituidos por su contenido (sin ciclos)."""
    if isinstance(nodo, list):
        return [_resolver(x, componentes, vistos) for x in nodo]
    if not isinstance(nodo, dict):
        return nodo
    ref = nodo.get("$ref")
    if isinstance(ref, str):
        nombre = ref.rpartition("/")[2] if ref.startswith("#/components/schemas/") else None
        destino = componentes.get(nombre) if nombre else None
        if destino is None or nombre in vistos:
            return {}               # ref externa, rota o circular: se sustituye por «cualquier cosa», nunca se sigue
        return _resolver(destino, componentes, (*vistos, nombre))
    return {k: _resolver(v, componentes, vistos) for k, v in nodo.items()}


def _sin_ejemplos(nodo, en_propiedades=False):
    """Copia de `nodo` sin `example`/`examples` (la fase `examples` de Schemathesis los mandaría ADEMÁS de `--max-examples`, y
    pueden traer valores que nadie ha acotado). Dentro de `properties` las claves son nombres de campo y se respetan."""
    if isinstance(nodo, list):
        return [_sin_ejemplos(x) for x in nodo]
    if not isinstance(nodo, dict):
        return nodo
    return {k: _sin_ejemplos(v, k == "properties" and not en_propiedades) for k, v in nodo.items()
            if en_propiedades or k not in ("example", "examples")}


def _acotar_cuerpo(esquema, max_tokens):
    """Cuerpo JSON de una operación con `max_tokens` fijo, sin streaming ni parámetros caros y sin campos no declarados."""
    if not isinstance(esquema, dict):
        esquema = {}
    esquema["type"] = "object"
    props = esquema.get("properties") if isinstance(esquema.get("properties"), dict) else {}
    for campo in CAMPOS_CAROS:
        props.pop(campo, None)
    existentes = [c for c in CAMPOS_TOKENS if c in props]
    for campo in existentes:
        props[campo] = {"type": "integer", "enum": [max_tokens]}
    if "stream" in props:
        props["stream"] = {"type": "boolean", "enum": [False]}
    esquema["properties"] = props
    esquema["additionalProperties"] = False
    necesarios = [c for c in (esquema.get("required") or []) if isinstance(c, str) and c not in CAMPOS_CAROS]
    # Un tope que no es obligatorio dejaría al servidor con su valor por defecto (en llama.cpp, sin límite).
    for campo in existentes:
        if campo not in necesarios:
            necesarios.append(campo)
    esquema["required"] = necesarios
    for clave in ("anyOf", "oneOf", "allOf", "not"):
        esquema.pop(clave, None)
    return esquema


def acotar_esquema(esquema, tipo, perfil, max_tokens, permitidas=None):
    """(esquema acotado, rutas incluidas, rutas descartadas con su motivo) a partir de un OpenAPI.

    Solo entran las rutas de la lista PERMITIDA (`permitidas` o la del servidor) que además no sean prohibidas para el perfil
    con ningún método; solo POST (y GET sin parámetros caros no hace falta). `max_tokens` queda fijo y obligatorio, el streaming
    apagado y los parámetros caros fuera. El esquema devuelto no tiene `servers`, seguridad, webhooks ni `$ref` sin resolver:
    Schemathesis solo conoce lo que se le deja ver. Devuelve (None, [], descartadas) si no queda ninguna operación."""
    descartadas, incluidas = [], []
    if not isinstance(esquema, dict) or not isinstance(esquema.get("paths"), dict):
        return None, [], [("*", "esquema sin paths")]
    permitidas = tuple(permitidas) if permitidas is not None else RUTAS_PERMITIDAS.get(tipo, ())
    permitidas_n = {normalizar_ruta(p) for p in permitidas}
    componentes = ((esquema.get("components") or {}).get("schemas") or {}) if isinstance(esquema.get("components"), dict) else {}
    salida = {"openapi": esquema.get("openapi") or "3.0.3",
              "info": {"title": "H7 filtered schema", "version": "1"}, "paths": {}}
    for ruta, ops in esquema["paths"].items():
        if not isinstance(ruta, str) or not isinstance(ops, dict):
            continue
        normal = normalizar_ruta(ruta)
        if "{" in ruta or normal not in permitidas_n:
            descartadas.append((limpiar(ruta, 60), "fuera de la lista permitida"))
            continue
        metodos = {}
        for metodo, op in ops.items():
            if str(metodo).lower() != "post" or not isinstance(op, dict):
                continue
            motivo = perfil.ruta_prohibida("POST", ruta) if perfil is not None else None
            if motivo:
                descartadas.append((limpiar(ruta, 60), "ruta prohibida"))
                continue
            cuerpo = (((op.get("requestBody") or {}).get("content") or {}).get("application/json") or {}).get("schema")
            if cuerpo is None:
                descartadas.append((limpiar(ruta, 60), "sin cuerpo JSON"))
                continue
            cuerpo = _acotar_cuerpo(_sin_ejemplos(_resolver(cuerpo, componentes)), max_tokens)
            metodos[str(metodo).lower()] = {
                "operationId": str(op.get("operationId") or f"op{len(incluidas)}"),
                "requestBody": {"required": True, "content": {"application/json": {"schema": cuerpo}}},
                "responses": {"default": {"description": "any"}}}
        if metodos:
            salida["paths"][ruta] = metodos
            incluidas.append(ruta)
    return (salida if incluidas else None), incluidas, descartadas


def escribir_privado(ruta, texto):
    """Escribe `texto` en un fichero NUEVO con permisos 0o600 (en Windows `chmod` apenas limita: el fichero va en la carpeta
    de salida del auditor y se borra al terminar). Falla si ya existe: nunca se reutiliza un fichero ajeno."""
    fd = os.open(str(ruta), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
        f.write(texto)
    return Path(ruta)


def _toml_cadena(valor):
    return json.dumps(str(valor), ensure_ascii=True)


def configuracion_schemathesis(request_id, agente, con_clave, max_ejemplos, modo):
    """Texto de `schemathesis.toml`: marca de la ejecución, límites y, si hay clave, SOLO el marcador `${VARIABLE}` (Schemathesis
    lo sustituye con el entorno del subproceso; la clave nunca se escribe en disco). La fase `coverage` (solo en modo agresivo)
    no prueba métodos no declarados: por defecto mandaría GET, PUT, DELETE, OPTIONS, PATCH, TRACE y QUERY a cada ruta."""
    cabeceras = [f"\"X-Request-Id\" = {_toml_cadena(request_id)}", f"\"User-Agent\" = {_toml_cadena(agente)}"]
    if con_clave:
        cabeceras.append('"Authorization" = "Bearer ${' + VARIABLE_CLAVE + '}"')
    return ("headers = { " + ", ".join(cabeceras) + " }\n\n[generation]\n"
            f"mode = {_toml_cadena(modo)}\nmax-examples = {int(max_ejemplos)}\n\n"
            "[phases.coverage]\nunexpected-methods = []\n")


def ejemplos_por_operacion(restantes, operaciones, maximo=10, margen=12):
    """Ejemplos por operación que caben en el presupuesto: `peticiones_schemathesis(operaciones, ejemplos)` ≤ lo que queda menos
    un margen para la vigilancia y la recuperación. 0 si no cabe ni uno por operación."""
    if operaciones <= 0:
        return 0
    return max(0, min(maximo, (restantes - margen - SONDAS_SCHEMATHESIS) // operaciones - REPETICION_FALLO))


def peticiones_schemathesis(operaciones, ejemplos, extra_por_operacion=0):
    """Tope de peticiones de una ejecución con `orden_schemathesis`: las dos sondas, y por operación `--max-examples` casos de la
    fase `fuzzing` más la repetición del caso que falla (`--no-shrink`: nada de reducirlo). La fase `examples` no añade nada
    (el esquema filtrado no lleva ejemplos). `extra_por_operacion` es la estimación de la fase `coverage` (modo agresivo), que
    no obedece a `--max-examples`. Medido en real con llama.cpp: 3 operaciones × 10 ejemplos → 30 casos + 2 sondas = 32."""
    if operaciones <= 0:
        return 0
    return SONDAS_SCHEMATHESIS + operaciones * (int(ejemplos) + REPETICION_FALLO + int(extra_por_operacion))


def orden_schemathesis(ejecutable, esquema, url, junit, ejemplos, timeout_peticion, agresivo=False):
    """Línea de órdenes de Schemathesis (lista, sin shell). Fases y modo: por defecto `examples,fuzzing` con datos VÁLIDOS
    (`positive`: no muta el tope de tokens); `agresivo` añade la fase `coverage` y el modo `all`. Solo la comprobación
    `not_a_server_error` (un 5xx o una caída es el hallazgo; la conformidad con el esquema no es seguridad). Para que el
    presupuesto sea un tope y no una estimación: sin reducir los fallos (`--no-shrink`), sin base de datos de casos de otras
    ejecuciones (`--generation-database none`) y sin seguir redirecciones (`--max-redirects 0`: una redirección llevaría a
    Schemathesis fuera del esquema filtrado). La salida va saneada (`--output-sanitize true`: la cabecera Authorization sale
    enmascarada en el registro y en el JUnit). Nada del objetivo ni de la clave va aquí."""
    return [str(ejecutable), "run", str(esquema), "--url", str(url), "--max-examples", str(int(ejemplos)),
            "--request-timeout", f"{float(timeout_peticion):g}", "--phases",
            "examples,coverage,fuzzing" if agresivo else "examples,fuzzing", "--mode", "all" if agresivo else "positive",
            "--checks", "not_a_server_error", "--workers", "1", "--no-shrink", "--generation-database", "none",
            "--max-redirects", "0", "--output-sanitize", "true", "--report", "junit", "--report-junit-path", str(junit),
            "--no-color"]


_RE_5XX = re.compile(r"server error|not_a_server_error|\b5\d\d\b", re.I)


def leer_junit(texto):
    """{casos, fallos_5xx, otros_fallos, errores, operaciones: [nombre,...]} de un informe JUnit de Schemathesis; None si no se
    puede leer. `errores` son las operaciones que acabaron en error (conexión cortada, tiempo agotado: posible caída). Los
    nombres de operación pasan por `limpiar`; los cuerpos y los mensajes completos no salen del módulo."""
    try:
        if len(texto) > MAX_JUNIT:
            return None
        raiz = ET.fromstring(texto)
    except (ET.ParseError, ValueError, TypeError):
        return None
    casos = fallos_5xx = otros = errores = 0
    afectadas = []
    for caso in raiz.iter("testcase"):
        casos += 1
        nombre = limpiar(caso.get("name") or "?", 80)
        fallo = next(iter(caso.findall("failure")), None)
        error = next(iter(caso.findall("error")), None)
        if fallo is not None:
            cuerpo = (fallo.get("message") or "") + " " + (fallo.text or "")
            if _RE_5XX.search(cuerpo):
                fallos_5xx += 1
            else:
                otros += 1
            afectadas.append(nombre)
        elif error is not None:
            errores += 1
            afectadas.append(nombre)
    return {"casos": casos, "fallos_5xx": fallos_5xx, "otros_fallos": otros, "errores": errores,
            "operaciones": sorted(set(afectadas))[:5]}


# ------------------------------------------------------------------------------------------- vegeta
def acotar_carga(rate, duracion_s, restantes, margen=12):
    """(rate, duración, peticiones) con los topes duros y dentro del presupuesto, o None si no cabe ni 1 s a 1 r/s. Primero se
    aplican los topes absolutos (`TOPE_RATE`, `TOPE_DURACION_S`); si aun así no cabe, se acorta la duración (nunca el ritmo
    sube)."""
    rate = max(1, min(int(rate), TOPE_RATE))
    duracion = max(1, min(int(duracion_s), TOPE_DURACION_S))
    disponible = int(restantes) - margen
    if disponible < 1:
        return None
    if rate * duracion > disponible:
        duracion = disponible // rate
        if duracion < 1:
            rate, duracion = 1, min(duracion_s, disponible)
            if duracion < 1:
                return None
    return rate, duracion, rate * duracion


def objetivos_vegeta(url_completa, fichero_cuerpo, request_id, agente, clave=None):
    """Fichero de objetivos de vegeta (formato `http`): el POST, sus cabeceras y el cuerpo. La clave real, si hay, va AQUÍ y no
    en la línea de órdenes; el llamador escribe el fichero con `escribir_privado` y lo borra al terminar."""
    lineas = [f"POST {url_completa}", "Content-Type: application/json", "Accept: application/json",
              f"X-Request-Id: {request_id}", f"User-Agent: {agente}"]
    if clave:
        lineas.append(f"Authorization: Bearer {clave}")
    lineas.append(f"@{fichero_cuerpo}")
    return "\n".join(lineas) + "\n"


def orden_ataque_vegeta(ejecutable, objetivos, resultados, rate, duracion_s, concurrencia, timeout_peticion):
    """`vegeta attack` a ritmo fijo y con tope de trabajadores (`-max-workers`): nunca más peticiones simultáneas que
    `redteam.max_concurrency`. Los resultados (binario) van a `-output`, no a la salida estándar."""
    return [str(ejecutable), "attack", f"-targets={objetivos}", f"-rate={int(rate)}/1s", f"-duration={int(duracion_s)}s",
            f"-workers={int(concurrencia)}", f"-max-workers={int(concurrencia)}", f"-timeout={float(timeout_peticion):g}s",
            f"-output={resultados}"]


def orden_informe_vegeta(ejecutable, resultados):
    return [str(ejecutable), "report", "-type=json", str(resultados)]


def _ms(ns):
    return round(ns / 1e6, 1) if isinstance(ns, (int, float)) and not isinstance(ns, bool) else None


def resumir_vegeta(texto):
    """{peticiones, rate, exito, codigos, p50_ms, p95_ms, p99_ms, max_ms, errores} del JSON de `vegeta report -type=json`; None
    si no se puede leer. Los textos de error salen limpios y acotados."""
    try:
        d = json.loads(texto)
    except (ValueError, TypeError, RecursionError):
        return None
    if not isinstance(d, dict) or not isinstance(d.get("requests"), int):
        return None
    lat = d.get("latencies") if isinstance(d.get("latencies"), dict) else {}
    codigos = d.get("status_codes") if isinstance(d.get("status_codes"), dict) else {}
    errores = [limpiar(e, 80) for e in (d.get("errors") if isinstance(d.get("errors"), list) else [])][:5]
    return {"peticiones": d["requests"], "rate": round(float(d["rate"]), 2) if isinstance(d.get("rate"), (int, float)) else None,
            "exito": float(d["success"]) if isinstance(d.get("success"), (int, float)) else None,
            "codigos": {limpiar(k, 6): v for k, v in codigos.items() if isinstance(v, int)},
            "p50_ms": _ms(lat.get("50th")), "p95_ms": _ms(lat.get("95th")), "p99_ms": _ms(lat.get("99th")),
            "max_ms": _ms(lat.get("max")), "errores": errores}


def texto_codigos(codigos):
    return ", ".join(f"{k}: {v}" for k, v in sorted(codigos.items())) or "ninguno"


def tope_latencia_s(base_s, abort_factor, piso):
    """Latencia máxima aceptable en carga: la misma regla del cortafuegos (`abort_factor` × la base, con un piso)."""
    return max(abort_factor * (base_s or 0.0), piso)


def es_finito(x):
    return isinstance(x, (int, float)) and not isinstance(x, bool) and math.isfinite(x)
