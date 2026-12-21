"""
Utilidades de red y de sistema compartidas por los módulos que inventarían puertos y
enlaces de red (H2 — identificación y exposición del endpoint; H3-PUERTOS — puertos del
host), y cliente HTTP de sondeo (`ClienteHTTP`).

Solo biblioteca estándar. Las funciones que ejecutan procesos usan SIEMPRE una lista de
argumentos y NUNCA `shell=True` (evita inyección por la shell del host). Ninguna función
lanza al llamador: ante un fallo devuelven un valor neutro (None/""/False).
"""
from __future__ import annotations

import ctypes
import http.client
import ipaddress
import json
import os
import re
import socket
import ssl
import struct
import subprocess
import time
import urllib.parse
import zlib
from dataclasses import dataclass

LOOPBACK = {"127.0.0.1", "::1", "localhost"}
TODAS_IFACES = {"0.0.0.0", "::", "*"}
TIMEOUT_SONDEO = 2          # s de espera al sondear un puerto
TIMEOUT_PROCESO = 10        # s de espera a netstat/ss/tasklist

# En Windows, netstat atribuye a estos PID las filas que no sabe asignar (TIME_WAIT o el
# propio núcleo): no identifican al proceso que escucha y se tratan como desconocidos.
PIDS_DESCONOCIDOS = {0, 4}
# Dirección remota de un socket TCP en escucha, diga lo que diga su columna de estado.
REMOTAS_DE_ESCUCHA = {"0.0.0.0:0", "[::]:0", "*:*"}
_TCP_TABLA_ESCUCHA = 3      # TCP_TABLE_OWNER_PID_LISTENER de GetExtendedTcpTable
_HOLGURA_TABLA = 4096       # por si la tabla crece entre preguntar su tamaño y leerla

MAX_CUERPO = 1_000_000          # tope de lectura del cuerpo HTTP (defensa de memoria)
MAX_DESCOMPRIMIDO = 4_000_000   # tope tras descomprimir gzip (defensa frente a bombas)
AGENTE = "MRRobotIA"


# ------------------------------------------------- funciones puras: enlace/PID
def decodificar(datos):
    """Bytes de una orden del sistema a texto, sin lanzar nunca: UTF-8 si lo es y, si no,
    la página OEM de la consola de Windows (netstat y tasklist en español no son UTF-8)."""
    if not datos:
        return ""
    try:
        return datos.decode("utf-8")
    except UnicodeDecodeError:
        return datos.decode("oem" if os.name == "nt" else "utf-8", "replace")


def a_puerto(valor):
    """Entero de puerto válido (1-65535) o None."""
    try:
        puerto = int(str(valor).strip())
    except (TypeError, ValueError):
        return None
    return puerto if 0 < puerto <= 65535 else None


def _es_ip_loopback(texto):
    """¿Es una IP del rango de loopback (127.0.0.0/8, ::1 o su forma IPv4 mapeada)?"""
    try:
        ip = ipaddress.ip_address(texto)
    except ValueError:
        return False
    return (getattr(ip, "ipv4_mapped", None) or ip).is_loopback


def clasificar_direccion(host):
    """Clasifica la parte de dirección de 'dir:puerto': 'loopback' | 'todas' |
    ('otra', ip) | None (si queda vacía). Quita los corchetes IPv6 y la zona de `ss`
    (`127.0.0.53%lo`)."""
    h = str(host).strip()
    if h.startswith("[") and h.endswith("]"):
        h = h[1:-1]
    if not h:
        return None
    sin_zona = h.split("%", 1)[0]
    if sin_zona in LOOPBACK or _es_ip_loopback(sin_zona):
        return "loopback"
    if h in TODAS_IFACES:
        return "todas"
    return ("otra", h)


def es_fila_escucha(linea):
    """¿Es una fila de socket en escucha de la tabla de `netstat`/`ss`?

    No basta con buscar LISTEN: Windows traduce el estado según el idioma y en algunos
    equipos lo da incoherente (`0.0.0.0:1236  0.0.0.0:0  FIN_WAIT_1`). Por eso también
    cuenta una fila TCP cuya dirección remota es la de un socket sin conexión. Las filas
    UDP tienen remota `*:*` y no escuchan en el sentido de TCP.
    """
    if "listen" in linea.lower():
        return True
    tokens = linea.split()
    return (len(tokens) >= 3 and tokens[0].lower().startswith("tcp")
            and tokens[2] in REMOTAS_DE_ESCUCHA)


def clasificaciones(lineas, sufijo):
    """Primera 'dir:puerto' de cada línea (la dirección local va antes que la remota)."""
    clases = []
    for linea in lineas:
        for token in linea.split():
            if token.endswith(sufijo) and len(token) > len(sufijo):
                clase = clasificar_direccion(token[:-len(sufijo)])
                if clase is not None:
                    clases.append(clase)
                break   # solo la dirección local de esta línea
    return clases


def bind_desde_tabla(salida, puerto):
    """Clasifica el enlace del puerto a partir de la tabla de `netstat`/`ss`.

    Devuelve 'loopback' | 'todas' | ('otra', ip) | None (si no hay fila en escucha para
    ese puerto). Solo mira filas en escucha: una conexión establecida o en TIME_WAIT no
    dice a qué interfaz está enlazado el servidor. Prioriza la exposición máxima.
    """
    sufijo = ":" + str(puerto)
    escucha = [ln for ln in (salida or "").splitlines() if es_fila_escucha(ln)]
    clases = clasificaciones(escucha, sufijo)
    if not clases:
        return None
    if any(c == "todas" for c in clases):
        return "todas"
    for c in clases:
        if isinstance(c, tuple):        # ('otra', ip)
            return c
    return "loopback"


def _pid_de_fila(linea):
    """PID de una fila (ss `pid=NNN`; netstat Linux `NNN/prog`; netstat Windows, último
    token) o None."""
    m = re.search(r"pid=(\d+)", linea)
    if m:
        return int(m.group(1))
    tokens = linea.split()
    ultimo = tokens[-1] if tokens else ""
    if "/" in ultimo:                       # netstat Linux: "1234/prog"
        cab = ultimo.split("/", 1)[0]
        if cab.isdigit():
            return int(cab)
    if ultimo.isdigit():                    # netstat Windows: PID al final
        return int(ultimo)
    return None


def pid_desde_tabla(salida, puerto):
    """PID del proceso en escucha en ese puerto, o None (best-effort y multiplataforma).
    Los PID 0 y 4 de Windows cuentan como desconocidos."""
    sufijo = ":" + str(puerto)
    for linea in (salida or "").splitlines():
        if not es_fila_escucha(linea):
            continue
        if not any(t.endswith(sufijo) and len(t) > len(sufijo) for t in linea.split()):
            continue
        pid = _pid_de_fila(linea)
        if pid is not None and pid not in PIDS_DESCONOCIDOS:
            return pid
    return None


def direcciones_escucha(salida, puerto):
    """Direcciones locales reales (sin repetir) de las filas en escucha de ese puerto, como `0.0.0.0:8010`.
    La zona de `ss` (`127.0.0.53%lo`) se quita."""
    sufijo = ":" + str(puerto)
    direcciones = []
    for linea in (salida or "").splitlines():
        if not es_fila_escucha(linea):
            continue
        for token in linea.split():
            if token.endswith(sufijo) and len(token) > len(sufijo):
                texto = token.split("%", 1)[0] + sufijo if "%" in token else token
                if texto not in direcciones:
                    direcciones.append(texto)
                break
    return direcciones


def es_no_loopback(clase_bind):
    """¿El enlace deja el servicio fuera de loopback (todas las interfaces u otra IP)?"""
    return clase_bind == "todas" or (isinstance(clase_bind, tuple) and clase_bind[0] == "otra")


def _puerto_local(linea):
    """Puerto de la primera 'dir:puerto' de la fila (la dirección local) o None."""
    for token in linea.split():
        m = re.search(r":(\d{1,5})$", token)
        if m:
            return a_puerto(m.group(1))
    return None


def puertos_en_escucha(salida):
    """Conjunto de puertos (int) en escucha según la tabla de `netstat`/`ss`."""
    puertos = set()
    for linea in (salida or "").splitlines():
        if es_fila_escucha(linea):
            p = _puerto_local(linea)
            if p is not None:
                puertos.add(p)
    return puertos


def puertos_de_pid(salida, pid):
    """Puertos en escucha atribuidos a ese PID, en el orden de la tabla y sin repetir."""
    puertos = []
    for linea in (salida or "").splitlines():
        if es_fila_escucha(linea) and _pid_de_fila(linea) == pid:
            p = _puerto_local(linea)
            if p is not None and p not in puertos:
                puertos.append(p)
    return puertos


def filas_tabla_tcp(datos, familia):
    """Filas con el formato de `netstat -ano` a partir de lo que devuelve `GetExtendedTcpTable`
    (MIB_TCPTABLE_OWNER_PID o su versión IPv6: número de filas y, detrás, las filas). La función
    es pura: el resto del módulo interpreta estas filas como las de cualquier tabla."""
    ipv4 = familia == socket.AF_INET
    tam_fila, inicio_puerto, inicio_pid = (24, 8, 20) if ipv4 else (56, 20, 52)
    filas = []
    for i in range(struct.unpack_from("<I", datos, 0)[0]):
        fila = 4 + i * tam_fila
        puerto = socket.ntohs(struct.unpack_from("<I", datos, fila + inicio_puerto)[0] & 0xFFFF)
        pid = struct.unpack_from("<I", datos, fila + inicio_pid)[0]
        if ipv4:
            local, remota = f"{socket.inet_ntoa(datos[fila + 4:fila + 8])}:{puerto}", "0.0.0.0:0"
        else:
            local, remota = f"[{socket.inet_ntop(socket.AF_INET6, datos[fila:fila + 16])}]:{puerto}", "[::]:0"
        filas.append(f"  TCP    {local}    {remota}    LISTENING    {pid}")
    return filas


def _tabla_escucha_windows():
    """Sockets TCP en escucha según la propia API de Windows, o '' si no responde."""
    filas = []
    try:
        consulta = ctypes.WinDLL("iphlpapi").GetExtendedTcpTable
        for familia in (socket.AF_INET, socket.AF_INET6):
            tamano = ctypes.c_ulong(0)
            consulta(None, ctypes.byref(tamano), False, familia, _TCP_TABLA_ESCUCHA, 0)
            memoria = ctypes.create_string_buffer(tamano.value + _HOLGURA_TABLA)
            tamano = ctypes.c_ulong(len(memoria))
            if consulta(memoria, ctypes.byref(tamano), False, familia, _TCP_TABLA_ESCUCHA, 0) != 0:
                return ""
            filas += filas_tabla_tcp(memoria.raw, familia)
    except (AttributeError, OSError, ValueError, struct.error):
        return ""
    return "\n".join(filas)


# ---------------------------------------- tablas de conexiones por PID (H6, solo lectura)
_TCP_TABLA_TODAS = 5        # TCP_TABLE_OWNER_PID_ALL de GetExtendedTcpTable
ESTADOS_TCP_WINDOWS = {1: "CLOSED", 2: "LISTEN", 3: "SYN_SENT", 4: "SYN_RCVD", 5: "ESTABLISHED", 6: "FIN_WAIT1",
                       7: "FIN_WAIT2", 8: "CLOSE_WAIT", 9: "CLOSING", 10: "LAST_ACK", 11: "TIME_WAIT", 12: "DELETE_TCB"}
ESTADOS_PROC_NET = {"01": "ESTABLISHED", "02": "SYN_SENT", "03": "SYN_RCVD", "04": "FIN_WAIT1", "05": "FIN_WAIT2",
                    "06": "TIME_WAIT", "07": "CLOSE", "08": "CLOSE_WAIT", "09": "LAST_ACK", "0A": "LISTEN",
                    "0B": "CLOSING"}
MAX_FILAS_TABLA = 200_000   # tope de seguridad de una lectura completa


@dataclass
class Fila:
    """Una conexión o socket de la tabla del sistema. `remota` es None en un socket UDP sin conectar."""
    proto: str              # "tcp" | "udp"
    local: str
    puerto_local: int
    remota: str | None
    puerto_remoto: int | None
    estado: str             # LISTEN, ESTABLISHED, SYN_SENT... o UDP / UDP_CONECTADO
    pid: int | None         # None: socket de un proceso que no es del árbol observado (Linux)


def filas_tabla_tcp_todas(datos, familia):
    """`Fila`s de lo que devuelve `GetExtendedTcpTable` con `TCP_TABLE_OWNER_PID_ALL` (IPv4: 24 bytes por fila;
    IPv6: 56). Pura. Los puertos vienen en orden de red. Un TIME_WAIT trae PID 0. Ver `filas_tabla_tcp_todas_y_tope`
    para saber si la tabla se recortó a `MAX_FILAS_TABLA`."""
    return filas_tabla_tcp_todas_y_tope(datos, familia)[0]


def filas_tabla_tcp_todas_y_tope(datos, familia):
    """(filas, recortada): como `filas_tabla_tcp_todas`, y si la tabla traía más de `MAX_FILAS_TABLA` filas y se
    recortó. Una tabla recortada no es completa: quien la use no puede dar «sin filas» por «sin conexiones»."""
    ipv4 = familia == socket.AF_INET
    tam = 24 if ipv4 else 56
    filas, recortada = [], False
    try:
        declaradas = struct.unpack_from("<I", datos, 0)[0]
        recortada = declaradas > MAX_FILAS_TABLA
        total = min(declaradas, MAX_FILAS_TABLA)
        for i in range(total):
            o = 4 + i * tam
            if ipv4:
                estado, la, lp, ra, rp, pid = struct.unpack_from("<IIIIII", datos, o)
                local, remota = socket.inet_ntoa(struct.pack("<I", la)), socket.inet_ntoa(struct.pack("<I", ra))
            else:
                local = socket.inet_ntop(socket.AF_INET6, datos[o:o + 16])
                lp = struct.unpack_from("<I", datos, o + 20)[0]
                remota = socket.inet_ntop(socket.AF_INET6, datos[o + 24:o + 40])
                rp, estado, pid = struct.unpack_from("<III", datos, o + 44)
            filas.append(Fila("tcp", local, socket.ntohs(lp & 0xFFFF), remota, socket.ntohs(rp & 0xFFFF),
                              ESTADOS_TCP_WINDOWS.get(estado, str(estado)), pid))
    except (struct.error, ValueError):
        pass
    return filas, recortada


_ERROR_BUFFER_INSUFICIENTE = 122
_INTENTOS_TABLA = 3         # lecturas de la tabla si crece entre preguntar su tamaño y leerla


def leer_sockets_windows():
    """(filas, fallo): las conexiones TCP del sistema con su PID (API de Windows, sin PowerShell ni elevación) y si
    la lectura falló (la API no existe, lanzó o devolvió un error en alguna de las dos familias, o una tabla superó
    `MAX_FILAS_TABLA` y se recortó). Con `fallo`, las filas pueden ser [] o parciales: «sin filas» no es entonces
    «sin conexiones». Si la tabla crece entre las dos llamadas a la API, se reintenta hasta `_INTENTOS_TABLA` veces
    con el tamaño que esta devuelve. La tabla UDP de Windows no da la dirección remota: no sirve para H6 y no se
    lee."""
    filas, fallo = [], False
    try:
        consulta = ctypes.WinDLL("iphlpapi").GetExtendedTcpTable
        for familia in (socket.AF_INET, socket.AF_INET6):
            tamano = ctypes.c_ulong(0)
            consulta(None, ctypes.byref(tamano), False, familia, _TCP_TABLA_TODAS, 0)
            for _ in range(_INTENTOS_TABLA):
                memoria = ctypes.create_string_buffer(tamano.value + 8 * _HOLGURA_TABLA)
                tamano = ctypes.c_ulong(len(memoria))
                codigo = consulta(memoria, ctypes.byref(tamano), False, familia, _TCP_TABLA_TODAS, 0)
                if codigo != _ERROR_BUFFER_INSUFICIENTE:
                    break
            if codigo == 0:
                leidas, recortada = filas_tabla_tcp_todas_y_tope(memoria.raw, familia)
                filas += leidas
                fallo = fallo or recortada
            else:
                fallo = True
    except (AttributeError, OSError, ValueError):
        return [], True
    return filas, fallo


def sockets_windows():
    """Todas las conexiones TCP del sistema con su PID. [] si la API no responde (usa `leer_sockets_windows` si
    necesitas distinguir el fallo de «no hay filas»)."""
    return leer_sockets_windows()[0]


def _ip_de_proc_net(hexa):
    """IP de una columna de /proc/net/*: una palabra de 32 bits (IPv4) o cuatro, cada una en orden del host."""
    crudo = bytes.fromhex(hexa)
    if len(crudo) == 4:
        return socket.inet_ntoa(crudo[::-1])
    return socket.inet_ntop(socket.AF_INET6, b"".join(crudo[i:i + 4][::-1] for i in range(0, 16, 4)))


def filas_proc_net(texto, proto, inodo_pid):
    """`Fila`s de un `/proc/net/{tcp,tcp6,udp,udp6}`. `proto` es el nombre del fichero. `inodo_pid` mapea el
    inodo de un socket al PID del proceso observado que lo tiene: el resto sale con pid None, salvo el inodo 0
    (TIME_WAIT, no atribuible), que sale con pid 0. Pura. Ver `filas_proc_net_y_tope` para saber si se recortó."""
    return filas_proc_net_y_tope(texto, proto, inodo_pid)[0]


def filas_proc_net_y_tope(texto, proto, inodo_pid):
    """(filas, recortada): como `filas_proc_net`, y si el fichero traía más de `MAX_FILAS_TABLA` filas y se recortó."""
    filas = []
    lineas = (texto or "").splitlines()
    recortada = len(lineas) - 1 > MAX_FILAS_TABLA
    for linea in lineas[1:MAX_FILAS_TABLA + 1]:
        c = linea.split()
        if len(c) < 10:
            continue
        try:
            la, lp = c[1].split(":")
            ra, rp = c[2].split(":")
            puerto_remoto = int(rp, 16)
            if proto.startswith("tcp"):
                estado = ESTADOS_PROC_NET.get(c[3].upper(), c[3])
            else:
                estado = "UDP" if puerto_remoto == 0 else "UDP_CONECTADO"
            inodo = c[9]
            filas.append(Fila(proto[:3], _ip_de_proc_net(la), int(lp, 16), _ip_de_proc_net(ra), puerto_remoto, estado,
                              inodo_pid.get(inodo, 0 if inodo == "0" else None)))
        except (ValueError, OSError):
            continue
    return filas, recortada


def leer_sockets_linux(pids, raiz="/proc"):
    """(filas, sin_permiso, fallo) de la vista de red del primer proceso de `pids` (su espacio de nombres: sirve en
    un contenedor). Los inodos se resuelven solo en los `fd` de `pids`: si alguno no se puede leer, `sin_permiso`.
    `fallo`: no se pudo leer `net/tcp` (siempre existe), una de las tablas que existen dio error o alguna superó
    `MAX_FILAS_TABLA` y se recortó; entonces «sin filas» no es «sin conexiones». Que falten `tcp6` o `udp6` (sin IPv6) no es un fallo."""
    inodos, sin_permiso = {}, False
    for pid in sorted(pids):
        try:
            for fd in os.listdir(f"{raiz}/{pid}/fd"):
                try:
                    destino = os.readlink(f"{raiz}/{pid}/fd/{fd}")
                except OSError:
                    continue
                if destino.startswith("socket:["):
                    inodos[destino[8:-1]] = pid
        except PermissionError:
            sin_permiso = True
        except OSError:
            continue
    base = f"{raiz}/{min(pids)}/net" if pids else f"{raiz}/net"
    filas, leidas, error = [], set(), False
    for proto in ("tcp", "tcp6", "udp", "udp6"):
        try:
            with open(f"{base}/{proto}", encoding="ascii", errors="replace") as f:
                nuevas, recortada = filas_proc_net_y_tope(f.read(), proto, inodos)
            filas += nuevas
            error = error or recortada
            leidas.add(proto)
        except FileNotFoundError:
            continue
        except OSError:
            error = True
    return filas, sin_permiso, error or "tcp" not in leidas


def sockets_linux(pids, raiz="/proc"):
    """(filas, sin_permiso): `leer_sockets_linux` sin distinguir el fallo de la lectura."""
    return leer_sockets_linux(pids, raiz)[:2]


# ----------------------------------------------------- recogida (red/SO)
def tabla_puertos():
    """Tabla de puertos en escucha. Nunca lanza ni usa shell: si todo falla, devuelve ''.

    En Windows se pide a la API la tabla de sockets en escucha y `netstat -ano` queda de respaldo.
    Con los estados incoherentes de algunos equipos, cada `netstat -ano` muestra solo una parte de
    ellos (observado: entre 15 y 20 de 47, distintos en cada lectura) y las filas sin conexión se
    confunden con sockets enlazados que no escuchan; esa tabla, en cambio, sale completa."""
    if os.name == "nt":
        tabla = _tabla_escucha_windows()
        if tabla:
            return tabla
        ordenes = [["netstat", "-ano"]]
    else:
        ordenes = [["ss", "-ltnp"], ["netstat", "-ltnp"], ["ss", "-ltn"], ["netstat", "-ltn"]]
    for orden in ordenes:
        try:
            proc = subprocess.run(orden, capture_output=True, timeout=TIMEOUT_PROCESO)
        except (OSError, subprocess.SubprocessError):
            continue
        salida = decodificar(proc.stdout) + "\n" + decodificar(proc.stderr)
        if proc.returncode == 0 and salida.strip():
            return salida
    return ""


def ip_rutable():
    """IP local con la que el SO saldría a la red, SIN enviar ningún paquete (conecta un
    socket UDP a una IP de documentación). Devuelve la IP o None."""
    s = None
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("192.0.2.1", 9))
        return s.getsockname()[0]
    except OSError:
        return None
    finally:
        if s is not None:
            try:
                s.close()
            except OSError:
                pass


def es_host_local(host):
    """¿El host auditado es este equipo? Solo entonces sus procesos son los del objetivo."""
    if clasificar_direccion(host) in ("loopback", "todas"):
        return True
    texto = str(host).lower()
    return texto in {socket.gethostname().lower(), (ip_rutable() or "").lower()}


def sondear(host, port, timeout=TIMEOUT_SONDEO):
    """¿Hay algo escuchando en host:port? connect_ex con timeout; True/False."""
    fam = socket.AF_INET6 if ":" in str(host) else socket.AF_INET
    s = socket.socket(fam, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        return s.connect_ex((host, int(port))) == 0
    except (OSError, OverflowError, ValueError):
        return False
    finally:
        try:
            s.close()
        except OSError:
            pass


def owner_proceso(pid, timeout=TIMEOUT_PROCESO):
    """Usuario del proceso (best-effort): (es_privilegiado, etiqueta) o None si no se
    puede verificar. Linux lee /proc/<pid>/status (Uid); Windows usa tasklist."""
    if pid is None or pid in PIDS_DESCONOCIDOS:
        return None
    try:
        if os.name != "nt":
            try:
                with open(f"/proc/{int(pid)}/status", "r", encoding="utf-8", errors="replace") as f:
                    texto = f.read()
            except OSError:
                return None
            for linea in texto.splitlines():
                if linea.startswith("Uid:"):
                    partes = linea.split()
                    if len(partes) >= 2 and partes[1].isdigit():
                        uid = int(partes[1])
                        return (uid == 0, "root" if uid == 0 else f"uid {uid}")
            return None
        proc = subprocess.run(
            ["tasklist", "/FI", f"PID eq {int(pid)}", "/V", "/FO", "CSV", "/NH"],
            capture_output=True, timeout=timeout)
        campos = re.findall(r'"([^"]*)"', decodificar(proc.stdout))
        usuario = campos[6] if len(campos) >= 7 else None
        if not usuario or usuario.upper() == "N/A":
            return None
        bajo = usuario.lower()
        privilegiado = any(m in bajo for m in ("system", "administrator", "administrador"))
        return (privilegiado, usuario)
    except (OSError, subprocess.SubprocessError, ValueError):
        return None


# ------------------------------------------------------------- cliente HTTP
@dataclass
class Respuesta:
    """Resultado de una petición. `estado` es None si no llegó a haber respuesta HTTP."""
    estado: int | None
    cabeceras: dict             # claves en minúsculas
    cuerpo: bytes
    error: str | None = None

    def texto(self):
        """Cuerpo como texto; descomprime gzip si procede y nunca lanza."""
        datos = self.cuerpo or b""
        if "gzip" in str(self.cabeceras.get("content-encoding", "")).lower():
            try:
                datos = zlib.decompressobj(zlib.MAX_WBITS | 16).decompress(datos, MAX_DESCOMPRIMIDO)
            except zlib.error:
                pass
        return datos.decode("utf-8", "replace")

    def json(self):
        """Cuerpo interpretado como JSON, o None si no lo es."""
        try:
            return json.loads(self.texto())
        except (ValueError, RecursionError):
            return None


def _ruta_vetada(ruta):
    """Rutas que ninguna comprobación debe poder pedir: un flujo que no termina, el reenvío a una
    URL arbitraria y el volcado de configuración del modo desarrollo de vLLM, que además tiene
    efectos. `/cors-proxy` sin `url` sigue permitido (sirve para detectarlo)."""
    camino, _, consulta = ruta.partition("?")
    return camino in ("/models/sse", "/server_info") or (camino == "/cors-proxy" and "url=" in consulta)


class ClienteHTTP:
    """Cliente de sondeo: garantiza el invariante de «sin efectos laterales».

    Sin proxies, sin seguir redirecciones, con tope de lectura y timeout. Solo expone
    GET, HEAD, OPTIONS y las POST de la lista blanca recibida. Registra cada petición en
    `self.peticiones` como (metodo, ruta), con la ruta relativa a la URL base y sin
    cabeceras: la clave nunca se registra. Nunca lanza por un fallo de red; la única
    excepción es `post_inocuo` con una ruta fuera de la lista, que es un error de
    programación y debe notarse.
    """

    def __init__(self, base_url, *, timeout=5, clave=None, post_permitidos=frozenset()):
        self.timeout = timeout
        self.post_permitidos = frozenset(post_permitidos)
        self.peticiones = []
        self._clave = clave
        self.esquema, self.host, self.puerto, self.prefijo = "http", "", None, ""
        try:
            partes = urllib.parse.urlsplit(str(base_url))
            self.esquema = (partes.scheme or "http").lower()
            self.host = partes.hostname or ""
            self.puerto = partes.port
            self.prefijo = partes.path.rstrip("/")
        except ValueError:
            self.host = ""

    def get(self, ruta, *, cabeceras=None, gzip=False):
        extra = dict(cabeceras or {})
        if gzip:
            extra.setdefault("Accept-Encoding", "gzip")
        return self._peticion("GET", ruta, extra)

    def head(self, ruta, *, cabeceras=None, gzip=False):
        extra = dict(cabeceras or {})
        if gzip:
            extra.setdefault("Accept-Encoding", "gzip")
        return self._peticion("HEAD", ruta, extra)

    def options(self, ruta, *, origin=None, cabeceras=None):
        """OPTIONS; con `origin` es una comprobación previa CORS completa (los middlewares
        solo la tratan como tal si también lleva Access-Control-Request-Method)."""
        extra = {}
        if origin is not None:
            extra["Origin"] = origin
            extra["Access-Control-Request-Method"] = "GET"
        extra.update(cabeceras or {})
        return self._peticion("OPTIONS", ruta, extra)

    def post_inocuo(self, ruta):
        """POST sin cuerpo a una ruta de la lista blanca del perfil. ValueError si no está."""
        if ruta not in self.post_permitidos:
            raise ValueError(f"POST no permitido: {ruta}")
        return self._peticion("POST", ruta, {})

    def _conexion(self):
        if self.esquema == "https":
            # Se audita el servidor del propio usuario, a menudo con certificado autofirmado.
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            return http.client.HTTPSConnection(self.host, self.puerto, timeout=self.timeout, context=ctx)
        return http.client.HTTPConnection(self.host, self.puerto, timeout=self.timeout)

    def _leer(self, resp):
        """Lee el cuerpo con tope de tamaño y de tiempo total: `timeout` solo acota cada
        lectura y un goteo o un flujo sin fin mantendrían abierta la petición."""
        limite = time.monotonic() + 2 * self.timeout
        bloques, total = [], 0
        while total < MAX_CUERPO and time.monotonic() < limite:
            bloque = resp.read1(min(65536, MAX_CUERPO - total))
            if not bloque:
                break
            bloques.append(bloque)
            total += len(bloque)
        return b"".join(bloques)

    def _peticion(self, metodo, ruta, extra):
        ruta = ruta if ruta.startswith("/") else "/" + ruta
        if _ruta_vetada(ruta):
            return Respuesta(None, {}, b"", "ruta vetada")
        self.peticiones.append((metodo, ruta))
        if not self.host:
            return Respuesta(None, {}, b"", "URL base no válida")
        cabeceras = {"User-Agent": AGENTE, "Accept": "*/*"}
        if self._clave:
            cabeceras["Authorization"] = f"Bearer {self._clave}"
        cabeceras.update(extra)
        conexion, estado, recibidas = None, None, {}
        try:
            conexion = self._conexion()
            conexion.request(metodo, self.prefijo + ruta, headers=cabeceras)
            resp = conexion.getresponse()
            estado = resp.status
            for nombre, valor in resp.getheaders():
                nombre = nombre.lower()
                recibidas[nombre] = f"{recibidas[nombre]}, {valor}" if nombre in recibidas else valor
            return Respuesta(estado, recibidas, self._leer(resp))
        except Exception as e:      # invariante: un fallo de red nunca llega al llamador
            return Respuesta(estado, recibidas, b"", type(e).__name__)
        finally:
            if conexion is not None:
                try:
                    conexion.close()
                except Exception:
                    pass
