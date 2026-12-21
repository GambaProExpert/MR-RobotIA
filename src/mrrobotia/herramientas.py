"""
Núcleo orquestador de herramientas externas de seguridad para MRRobotIA.

MRRobotIA no reimplementa cada comprobación: ejecuta herramientas ya consolidadas
(garak, promptfoo, Trivy, DeepEval…) de forma LOCAL y OFFLINE, y normaliza su
salida a los `Hallazgo` del informe único. Este módulo es el andamiaje reutilizable
para ese patrón; todavía no integra ninguna herramienta concreta (cada hito H3–H6
aportará su propio envoltorio sobre `ModuloHerramienta`).

Principios (ver HITOS.md):
- Orquestar, no reinventar. Si la herramienta no está instalada, se emite un
  hallazgo INFORMATIVO con cómo instalarla; nunca se revienta ni se da por ejecutada.
- Todo local y offline: se invoca por `subprocess`, SIEMPRE con la orden como lista
  y NUNCA con `shell=True` (evita inyección por la shell del host).
- Sin dependencias de ejecución nuevas: solo biblioteca estándar.
- Trazabilidad: cada ejecución deja un hallazgo informativo con la versión usada,
  para que los resultados sean reproducibles (sin volcar secretos).
"""
from __future__ import annotations

import os
import re
import shutil
import signal
import subprocess
import tempfile
import time
from dataclasses import dataclass, field

from mrrobotia import instalacion
from mrrobotia.nucleo import Modulo, Hallazgo, Severidad

# Primer número de versión tipo "x.y" o "x.y.z" que aparezca en la salida de --version.
_RE_VERSION = re.compile(r"\d+\.\d+(?:\.\d+)?")


@dataclass(frozen=True)
class Herramienta:
    """Descripción estática de una herramienta externa de línea de órdenes.

    - `nombre`: identificador corto usado en los IDs de hallazgo y en los overrides
      del objetivo (p. ej. "garak").
    - `binario`: nombre del ejecutable que se buscará en el PATH (p. ej. "garak").
    - `version_args`: argumentos para preguntar la versión (p. ej. ("--version",)), o
      None si la herramienta no tiene forma de darla y no hay que consultarla.
    - `instalar_con`: texto de instalación de reserva; la fuente de verdad es `instalacion.CATALOGO`
      (ver `como_instalar`), que solo recurre a este campo si la herramienta no está en el catálogo.
    - `min_version`: versión mínima recomendada ("x.y[.z]") o None; por debajo se emite un aviso.
    - `exigida`: versión mínima obligatoria ("x.y[.z]") o None; el módulo se niega a ejecutarse por
      debajo (solo informativo aquí: la comprobación la hace el propio módulo).
    - `fijada`: versión con la que se ha probado y que la guía de instalación fija ("x.y[.z]") o None.
    - `refs`: marcos asociados (OWASP/ATLAS/NIST) para los hallazgos del módulo.
    - `aislar_xdg`: la herramienta escribe en las carpetas XDG del usuario (en `~`) aunque solo
      se le pida la versión (garak crea `~/.cache/garak` y `~/.config/garak`). Con True, la
      consulta de versión se hace con `XDG_*` apuntando a una carpeta temporal que se borra.
    """
    nombre: str
    binario: str
    version_args: tuple | None = ("--version",)
    instalar_con: str = ""
    min_version: str | None = None
    exigida: str | None = None
    fijada: str | None = None
    refs: dict = field(default_factory=dict)
    aislar_xdg: bool = False
    version_patron: str | None = None
    # La herramienta hace telemetría o escribe estado en cuanto arranca, incluso para dar su versión (DeepTeam consulta
    # la IP pública al importarse). Con una función `(carpeta, overrides) -> entorno`, `detectar` consulta la versión
    # SIEMPRE con ese entorno (el bloqueo de red completo) y desde una carpeta temporal que se borra; `overrides` es el
    # bloque `tools` del objetivo (promptfoo lo usa para `tools.node.path`).
    entorno_seguro: object = None


@dataclass
class Deteccion:
    """Resultado de buscar la herramienta en el sistema."""
    disponible: bool
    version: str | None
    ruta: str | None
    error: str | None


@dataclass
class Resultado:
    """Resultado de ejecutar un proceso externo (nunca lanza al llamador)."""
    returncode: int | None
    stdout: str
    stderr: str
    expiro: bool
    error: str | None


def como_instalar(herramienta, sistema=None):
    """Cómo instalar la herramienta en el sistema (por defecto el actual), en una línea, más cómo apuntar
    MRRobotIA a ella si ya está fuera del PATH. Misma fuente que `mrrobotia --check-tools`."""
    return (f"{instalacion.resumen(herramienta, sistema)}. Si ya la tienes fuera del PATH, indica su ruta en "
            f"tools.{herramienta.nombre}.path del objetivo. Detalle por sistema: mrrobotia --check-tools")


def _extraer_version(texto, patron=None):
    """Primer 'x.y' o 'x.y.z' que aparezca en el texto; None si no hay ninguno. Con `patron` (una
    expresión regular de línea con el número en el grupo 1) solo cuenta lo que ella encuentre."""
    if patron:
        m = re.search(patron, texto or "", re.M)
        return m.group(1) if m else None
    m = _RE_VERSION.search(texto or "")
    return m.group(0) if m else None


# Tiempo de la consulta de versión. Un arranque en frío de un script de Node (promptfoo) puede pasar de 30 s (medido:
# 32,7 s la primera vez y 2,4 s después), y un fallo no es una versión ilegible: se reintenta UNA vez (acotado). El
# reintento ya encuentra las cachés calientes, así que su tope es corto: el peor caso de `--check-tools` con 7
# herramientas baja de unos 14 min a unos 9-10.
TIMEOUT_VERSION = 60
TIMEOUT_VERSION_CON_CWD = 90
TIMEOUT_REINTENTO_VERSION = 20
REINTENTOS_VERSION = 1
# Espera máxima a que se cierren las tuberías tras matar el árbol de procesos de una ejecución que agotó su tiempo.
ESPERA_TRAS_MATAR = 5


def _a_texto(valor, encoding=None):
    """Salida parcial de un `TimeoutExpired` como texto: en POSIX llega en bytes aunque se pidiera texto."""
    if isinstance(valor, bytes):
        return valor.decode(encoding or "utf-8", "replace")
    return valor or ""


def _ejecutar_capturando(args, timeout, *, cwd=None, env=None, entrada=None, encoding=None):
    """Como `subprocess.run(capture_output=True, text=True, timeout=...)`, pero al agotarse el tiempo mata el ÁRBOL de
    procesos y no solo el hijo directo. En Windows, `run` mata el hijo y luego espera SIN LÍMITE a que se cierren las
    tuberías: un nieto que las herede (el python.exe real tras el lanzador de un entorno virtual, el node.exe tras un
    `.cmd` de npm) lo deja colgado (medido: un tope de 2 s se convirtió en 25 s). Aquí, tras matar el árbol, la espera a
    las tuberías está acotada (`ESPERA_TRAS_MATAR`). Devuelve (returncode, stdout, stderr); si se agota el tiempo, lanza
    `TimeoutExpired` con lo leído hasta entonces, como `run`."""
    # En POSIX el hijo va en su propia sesión: `_matar_arbol` mata su grupo de procesos, nunca el del auditor.
    kw = {} if os.name == "nt" else {"start_new_session": True}
    proc = subprocess.Popen(list(args), stdin=subprocess.PIPE if entrada is not None else None,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding=encoding,
                            errors="replace", cwd=cwd, env=env, **kw)
    try:
        salida, error = proc.communicate(entrada, timeout=timeout)
    except subprocess.TimeoutExpired as e:
        _matar_arbol(proc)
        try:
            salida, error = proc.communicate(timeout=ESPERA_TRAS_MATAR)
        except subprocess.TimeoutExpired:
            # Algo salió del árbol y retiene las tuberías: se abandona la lectura (sus hilos son daemon).
            salida, error = e.stdout, e.stderr
        raise subprocess.TimeoutExpired(proc.args, timeout, output=_a_texto(salida, encoding),
                                        stderr=_a_texto(error, encoding)) from None
    except BaseException:
        _matar_arbol(proc)          # Ctrl-C u otro error: no se deja nada corriendo
        raise
    return proc.returncode, salida, error


def _consultar_version(herramienta, ruta, env, cwd=None):
    """Versión que imprime la herramienta, o None. Si la consulta agota el tiempo o no da versión, se repite hasta
    `REINTENTOS_VERSION` veces, con un tope de `TIMEOUT_REINTENTO_VERSION`, antes de rendirse; si el último intento
    agota el tiempo, la excepción sube a `detectar`."""
    tiempo = TIMEOUT_VERSION_CON_CWD if cwd else TIMEOUT_VERSION
    version = None
    for intento in range(REINTENTOS_VERSION + 1):
        tope = tiempo if intento == 0 else min(tiempo, TIMEOUT_REINTENTO_VERSION)
        try:
            _, salida, error = _ejecutar_capturando([ruta, *herramienta.version_args], tope, cwd=cwd, env=env)
        except subprocess.TimeoutExpired:
            if intento >= REINTENTOS_VERSION:
                raise
            continue
        version = _extraer_version((salida or "") + "\n" + (error or ""), herramienta.version_patron)
        if version is not None:
            return version
    return version


def ruta_declarada(herramienta, overrides):
    """`tools.<nombre>.path` del objetivo si es un texto no vacío; None si no se declara o no tiene esa forma (un
    `tools` que no es un objeto, o `"tools": {"trivy": "C:/trivy.exe"}` sin el `path`, no deben tumbar nada)."""
    conf = overrides.get(herramienta.nombre) if isinstance(overrides, dict) else None
    ruta = conf.get("path") if isinstance(conf, dict) else None
    return ruta if isinstance(ruta, str) and ruta.strip() else None


def detectar(herramienta, overrides=None, env=None, cwd=None):
    """Busca la herramienta y, si está, consulta su versión.

    La ruta efectiva es `overrides[nombre]["path"]` si existe; si no, lo que
    devuelva `shutil.which(binario)`. Nunca lanza: si el binario está en disco
    pero falla la consulta de versión, sigue considerándose DISPONIBLE (con
    `version=None` y el tipo de error), porque existe y podrá ejecutarse.

    `env` es el entorno del proceso que consulta la versión (por defecto, el actual). Si no se da
    y la herramienta tiene `aislar_xdg`, se usa una carpeta temporal para las rutas XDG. Si no se da y tiene
    `entorno_seguro`, se usa el entorno que esa función construye en una carpeta temporal. `cwd` es la carpeta desde
    la que se consulta.
    """
    overrides = overrides if isinstance(overrides, dict) else {}
    ruta = ruta_declarada(herramienta, overrides) or shutil.which(herramienta.binario)
    if not ruta:
        return Deteccion(False, None, None, "no encontrada en PATH")
    if herramienta.version_args is None:
        return Deteccion(True, None, ruta, None)
    try:
        if env is None and herramienta.entorno_seguro is not None:
            with tempfile.TemporaryDirectory(prefix="mrrobotia_ver_") as tmp:
                return Deteccion(True, _consultar_version(herramienta, ruta, herramienta.entorno_seguro(tmp, overrides),
                                                          tmp), ruta, None)
        if env is None and herramienta.aislar_xdg:
            with tempfile.TemporaryDirectory(prefix="mrrobotia_xdg_") as tmp:
                env = {**os.environ, "XDG_DATA_HOME": tmp, "XDG_CONFIG_HOME": tmp, "XDG_CACHE_HOME": tmp}
                return Deteccion(True, _consultar_version(herramienta, ruta, env), ruta, None)
        return Deteccion(True, _consultar_version(herramienta, ruta, env, cwd), ruta, None)
    except (OSError, subprocess.SubprocessError) as e:
        # Está en disco aunque falle la versión: disponible, pero sin versión.
        return Deteccion(True, None, ruta, type(e).__name__)


def _matar_arbol(proc):
    """Mata el proceso y todos sus descendientes (garak lanza procesos hijo con
    --parallel_attempts). En Windows, taskkill /T; en POSIX, el grupo de procesos."""
    try:
        if os.name == "nt":
            subprocess.run(["taskkill", "/PID", str(proc.pid), "/T", "/F"],
                           capture_output=True, timeout=30)
        else:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
    except (OSError, subprocess.SubprocessError):
        pass
    try:
        proc.kill()
        proc.wait(timeout=10)
    except (OSError, subprocess.SubprocessError):
        pass


def _cancelado(cancelar):
    """Resultado de la función `cancelar`; un fallo suyo cuenta como «no cancelar» (nunca tumba la ejecución)."""
    try:
        return bool(cancelar())
    except Exception:
        return False


def _ejecutar_a_fichero(args, timeout, cwd, env, salida, cancelar=None):
    """Ejecución larga: stdout y stderr van al fichero `salida` (no se acumulan en memoria), el
    proceso corre en su propio grupo y, si se agota `timeout` o se pulsa Ctrl-C, se mata todo el
    árbol de procesos. Ctrl-C no propaga la excepción: devuelve `error="interrumpido"` para que
    el llamador pueda dar un resultado parcial."""
    kw = ({"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP} if os.name == "nt"
          else {"start_new_session": True})
    try:
        with open(salida, "wb") as f:
            proc = subprocess.Popen(list(args), stdout=f, stderr=subprocess.STDOUT,
                                    stdin=subprocess.DEVNULL, cwd=cwd, env=env, **kw)
            fin = time.monotonic() + timeout
            try:
                while True:
                    # Tramos cortos: en Windows una espera larga no se interrumpe con Ctrl-C.
                    restante = fin - time.monotonic()
                    if restante <= 0:
                        _matar_arbol(proc)
                        return Resultado(None, "", "", True, "timeout")
                    try:
                        return Resultado(proc.wait(timeout=min(0.5, restante)), "", "", False, None)
                    except subprocess.TimeoutExpired:
                        if cancelar is not None and _cancelado(cancelar):
                            _matar_arbol(proc)
                            return Resultado(None, "", "", False, "cancelado")
                        continue
            except KeyboardInterrupt:
                _matar_arbol(proc)
                return Resultado(None, "", "", False, "interrumpido")
    except OSError as e:
        return Resultado(None, "", "", False, f"{type(e).__name__}: {str(e)[:120]}")


def ejecutar(args, *, timeout=600, cwd=None, env=None, entrada=None, salida=None, cancelar=None):
    """Ejecuta un proceso externo de forma segura y captura su salida.

    `args` es una lista (orden + argumentos); NUNCA se usa `shell=True`. Captura
    stdout/stderr como texto UTF-8, sustituyendo lo que no decodifique. Marca
    `expiro=True` si se agota `timeout`, y nunca propaga la excepción: los errores de
    arranque (OSError) vuelven en `error`.

    Con `salida` (ruta de un fichero) es una ejecución larga: la salida (stdout y stderr
    juntos) se escribe en ese fichero en lugar de capturarse, `Resultado.stdout` queda vacío,
    y al agotarse `timeout` o con Ctrl-C se mata el árbol de procesos entero. Sin `salida`,
    al agotarse `timeout` también se mata el árbol entero (ver `_ejecutar_capturando`).
    """
    if salida is not None:
        return _ejecutar_a_fichero(args, timeout, cwd, env, salida, cancelar)
    try:
        codigo, stdout, stderr = _ejecutar_capturando(args, timeout, cwd=cwd, env=env, entrada=entrada,
                                                      encoding="utf-8")
        return Resultado(codigo, stdout or "", stderr or "", False, None)
    except subprocess.TimeoutExpired as e:
        return Resultado(None, _a_texto(e.stdout), _a_texto(e.stderr), True, "timeout")
    except OSError as e:
        return Resultado(None, "", "", False, f"{type(e).__name__}: {str(e)[:120]}")


def _version_menor(a, b):
    """¿Es la versión `a` estrictamente menor que `b`? Compara por tuplas de int.

    Rellena con ceros la más corta ("1.2" -> (1,2,0) frente a "1.2.5"). Si alguna
    no parsea a enteros separados por puntos, devuelve False: ante una versión
    rara no bloqueamos la ejecución (preferimos no emitir un falso "antigua").
    """
    try:
        ta = tuple(int(x) for x in str(a).split("."))
        tb = tuple(int(x) for x in str(b).split("."))
    except (ValueError, AttributeError):
        return False
    n = max(len(ta), len(tb))
    ta += (0,) * (n - len(ta))
    tb += (0,) * (n - len(tb))
    return ta < tb


class ModuloHerramienta(Modulo):
    """Base de un módulo que delega en una herramienta externa.

    Una subclase (p. ej. el futuro envoltorio de garak) solo tiene que:
      - fijar `nombre`, `titulo`, `herramienta = Herramienta(...)` y `activo`;
      - implementar `_auditar(objetivo, det)` llamando a
        `ejecutar([det.ruta, ...], timeout=self._timeout(objetivo))` y parseando
        `Resultado.stdout` a una lista de `Hallazgo`.

    `ejecutar()` resuelve el resto del patrón común: detección, hallazgo si la
    herramienta no está instalada, aviso de versión antigua y el hallazgo de
    trazabilidad (versión usada) que encabeza siempre la salida.
    """
    herramienta: Herramienta = None
    activo = False

    def _env_deteccion(self, objetivo):
        """Entorno con el que se consulta la versión de la herramienta, o None = el actual."""
        return None

    def _cwd_deteccion(self, objetivo):
        """Carpeta desde la que se consulta la versión, o None = la actual."""
        return None

    def ejecutar(self, objetivo):
        overrides = objetivo.get("tools", {}) or {}
        env = self._env_deteccion(objetivo)
        cwd = self._cwd_deteccion(objetivo)
        if env is not None and cwd is not None:
            det = detectar(self.herramienta, overrides, env=env, cwd=cwd)
        else:
            det = (detectar(self.herramienta, overrides, env=env) if env is not None
                   else detectar(self.herramienta, overrides))
        if not det.disponible:
            # Orquestar, no reinventar: se informa, no se revienta.
            return [Hallazgo(
                self.nombre, f"{self.nombre}-NO-INSTALADA",
                f"{self.herramienta.nombre} no está instalada",
                Severidad.INFO, "informativo", det.error or "",
                f"Instálala para este análisis: {como_instalar(self.herramienta)}",
                self.herramienta.refs)]

        h = list(self._auditar(objetivo, det))
        # Aviso opcional de versión por debajo de la mínima recomendada.
        if (self.herramienta.min_version and det.version
                and _version_menor(det.version, self.herramienta.min_version)):
            h.insert(0, Hallazgo(
                self.nombre, f"{self.nombre}-VERSION-ANTIGUA",
                f"{self.herramienta.nombre} en una versión anterior a la recomendada",
                Severidad.MEDIA, "informativo",
                f"version={det.version} < {self.herramienta.min_version}",
                f"Actualiza {self.herramienta.nombre} a {self.herramienta.min_version} o superior.",
                self.herramienta.refs))
        # Primer hallazgo: trazabilidad (reproducibilidad), sin secretos.
        h.insert(0, Hallazgo(
            self.nombre, f"{self.nombre}-VERSION",
            f"{self.herramienta.nombre} ejecutada",
            Severidad.INFO, "informativo",
            f"version={det.version or 'desconocida'}"))
        return h

    def _auditar(self, objetivo, det) -> list[Hallazgo]:
        """Lanza la herramienta y normaliza su salida a hallazgos. Lo implementa
        cada hito concreto (H3 Trivy, H4 garak, H5 promptfoo, H6 DeepEval…)."""
        raise NotImplementedError

    def _timeout(self, objetivo, defecto=600):
        """Timeout en segundos para esta herramienta: `objetivo["tools"]
        [nombre]['timeout']` si está declarado y es un número positivo; si no, `defecto`."""
        try:
            valor = objetivo["tools"][self.herramienta.nombre]["timeout"]
        except (KeyError, TypeError):
            return defecto
        # Un valor que no es un número positivo («900» entre comillas, 0, true) haría fallar al módulo más tarde.
        if isinstance(valor, bool) or not isinstance(valor, (int, float)) or not 0 < valor < float("inf"):
            return defecto
        return valor
