"""Pruebas herméticas de H6-SALIDAS: parsers de tablas de sockets, clasificación, observación con fuentes inyectadas,
síntesis, auditoría estática de canales y una integración con un servidor falso. No sale nada de la máquina."""
import json
import os
import re
import socket
import struct
import threading
from pathlib import Path

import pytest

from mrrobotia import nucleo, procesos, red
from mrrobotia.contexto import Contexto, ServidorDetectado
from mrrobotia.modulos import h6_salidas as h6
from mrrobotia.nucleo import Informe, Severidad
from mrrobotia.perfiles import PERFILES
from mrrobotia.perfiles import vllm as perfil_vllm
from mrrobotia.red import Fila
from servidor_falso import ServidorFalso

FIX = Path(__file__).parent / "fixtures" / "h6"
VLLM, LLAMA = PERFILES[1], PERFILES[0]
EXTERNA = "93.184.216.34"      # solo se usa como texto: ninguna prueba conecta a ella


@pytest.fixture(autouse=True)
def _sin_consultar_al_so_el_propietario(monkeypatch):
    """Hermético: `red.owner_proceso` lanzaría `tasklist` (Windows) o leería /proc de PID inventados. Sin propietario
    conocido, el HOME del auditor no se usa; las pruebas que lo necesitan lo fijan ellas."""
    monkeypatch.setattr(red, "owner_proceso", lambda pid, *a, **k: None)


def leer(nombre):
    return (FIX / nombre).read_text(encoding="ascii")


def servidor(tipo="vllm", **kw):
    # Con PID, por defecto el servidor está asociado a su proceso (fuente «proceso»); sin PID, solo se vio por red.
    return ServidorDetectado(**{"tipo": tipo, "host": "127.0.0.1", "puerto": 8000,
                                "fuentes": ["proceso"] if kw.get("pid") else ["http"], "enlace": "loopback", **kw})


def fila(local="10.0.0.2", puerto_local=50000, remota=EXTERNA, puerto=443, estado="ESTABLISHED", pid=10, proto="tcp"):
    return Fila(proto, local, puerto_local, remota, puerto, estado, pid)


# ------------------------------------------------------------------------------------------------ parsers
def _ipv4(estado, la, lp, ra, rp, pid):
    return struct.pack("<IIIIII", estado, struct.unpack("<I", socket.inet_aton(la))[0], socket.htons(lp),
                       struct.unpack("<I", socket.inet_aton(ra))[0], socket.htons(rp), pid)


def _ipv6(la, lp, ra, rp, estado, pid):
    return (socket.inet_pton(socket.AF_INET6, la) + struct.pack("<II", 0, socket.htons(lp))
            + socket.inet_pton(socket.AF_INET6, ra) + struct.pack("<IIIII", 0, socket.htons(rp), estado, pid, 0))[:56]


def test_tabla_windows_ipv4():
    datos = struct.pack("<I", 3) + _ipv4(2, "0.0.0.0", 8000, "0.0.0.0", 0, 100) + _ipv4(
        5, "10.0.0.2", 50000, EXTERNA, 443, 100) + _ipv4(11, "10.0.0.2", 50001, EXTERNA, 443, 0)
    escucha, viva, espera = red.filas_tabla_tcp_todas(datos, socket.AF_INET)
    assert (escucha.estado, escucha.puerto_local, escucha.pid) == ("LISTEN", 8000, 100)
    assert (viva.remota, viva.puerto_remoto, viva.estado, viva.pid, viva.local) == (EXTERNA, 443, "ESTABLISHED", 100, "10.0.0.2")
    assert (espera.estado, espera.pid) == ("TIME_WAIT", 0)


def test_tabla_windows_ipv6():
    datos = struct.pack("<I", 1) + _ipv6("fd00::2", 51000, "2001:db8::1", 443, 3, 77)
    assert len(datos) == 4 + 56
    (f,) = red.filas_tabla_tcp_todas(datos, socket.AF_INET6)
    assert (f.local, f.puerto_local, f.remota, f.puerto_remoto, f.estado, f.pid) == (
        "fd00::2", 51000, "2001:db8::1", 443, "SYN_SENT", 77)


def test_tabla_windows_corrupta_no_lanza():
    assert red.filas_tabla_tcp_todas(b"\x05\x00\x00\x00abc", socket.AF_INET) == []
    assert red.filas_tabla_tcp_todas(b"", socket.AF_INET) == []


def test_proc_net_tcp_real():
    filas = red.filas_proc_net(leer("proc_net_tcp_conexiones.txt"), "tcp", {"10437": 55, "11972": 55, "11974": 55})
    syn = [f for f in filas if f.estado == "SYN_SENT"]
    assert len(syn) == 1
    assert (syn[0].remota, syn[0].puerto_remoto, syn[0].pid) == ("172.23.223.250", 443, 55)
    escucha = [f for f in filas if f.estado == "LISTEN" and f.pid == 55]
    assert [f.puerto_local for f in escucha] == [0x49C8]
    assert any(f.pid is None for f in filas)            # sockets de otros procesos: no atribuidos


def test_proc_net_ipv6_y_udp_real():
    (f6,) = red.filas_proc_net(leer("proc_net_tcp6_conexiones.txt"), "tcp6", {})
    assert (f6.local, f6.estado, f6.proto) == ("::1", "LISTEN", "tcp")
    udp = red.filas_proc_net(leer("proc_net_udp_conexiones.txt"), "udp", {"11976": 9})
    conectado = [f for f in udp if f.estado == "UDP_CONECTADO"]
    assert [(f.remota, f.puerto_remoto, f.pid) for f in conectado] == [("172.23.223.250", 53, 9)]
    assert {f.estado for f in udp} == {"UDP", "UDP_CONECTADO"}


def test_proc_net_time_wait_sin_inodo():
    texto = "sl\n 0: 0100007F:1F40 0100007F:D9F6 06 00000000:00000000 00:00000000 00000000 0 0 0 1 0 0 0 0\n"
    (f,) = red.filas_proc_net(texto, "tcp", {})
    assert (f.estado, f.pid) == ("TIME_WAIT", 0)


def test_sockets_reales_ven_un_socket_propio():
    """El lector real de la plataforma ve el socket que acabamos de abrir (en Windows o Linux)."""
    escucha = socket.socket()
    escucha.bind(("127.0.0.1", 0))
    escucha.listen(1)
    try:
        puerto = escucha.getsockname()[1]
        if os.name == "nt":
            filas = red.sockets_windows()
        else:
            filas, _ = red.sockets_linux({os.getpid()})
        assert any(f.puerto_local == puerto and f.estado == "LISTEN" and f.pid == os.getpid() for f in filas)
    finally:
        escucha.close()


def test_tabla_de_procesos_real_incluye_este_proceso():
    tabla = procesos.tabla_pid_ppid()
    assert os.getpid() in tabla and isinstance(tabla[os.getpid()][1], str)


def test_arbol_de_sigue_hijos_y_resiste_ciclos():
    tabla = {1: (0, "a"), 2: (1, "b"), 3: (2, "c"), 4: (9, "x"), 5: (6, "p"), 6: (5, "q")}
    assert procesos.arbol_de(tabla, [1]) == {1, 2, 3}
    assert procesos.arbol_de(tabla, [5]) == {5, 6}
    assert procesos.arbol_de(tabla, [99]) == set()


# ------------------------------------------------------------------------------------------------ clasificar
def clase(f, escucha=(8000,), propias=("10.0.0.2",), permitidas=(), api=8000):
    return h6.clasificar(f, set(escucha), set(propias), permitidas, api)


@pytest.mark.parametrize("remota,esperada", [
    ("127.0.0.1", "propia"), ("::1", "propia"), ("::ffff:127.0.0.1", "propia"), ("10.0.0.2", "propia"),
    (EXTERNA, "SALIDA"), ("10.9.9.9", "SALIDA"), ("fd00::9", "SALIDA")])
def test_clasificar_destinos(remota, esperada):
    assert clase(fila(remota=remota)) == esperada


def test_clasificar_escucha_entrante_y_pull():
    assert clase(fila(estado="LISTEN", remota="0.0.0.0", puerto=0)) == "escucha"
    assert clase(fila(proto="udp", estado="UDP", remota=None, puerto=None)) == "escucha"
    assert clase(fila(puerto_local=8000, remota="127.0.0.1", puerto=51000)) == "entrante"
    assert clase(fila(puerto_local=8000, remota="192.168.1.50", puerto=51000)) == "entrante"        # cliente de la API
    assert clase(fila(puerto_local=5557, remota="192.168.1.50", puerto=51000), escucha=(8000, 5557)) == "pull"
    assert clase(fila(puerto_local=5557, remota="127.0.0.1", puerto=51000), escucha=(8000, 5557)) == "entrante"


def test_clasificar_permitidas():
    reglas, _, error = h6.parsear_permitidas(["10.0.0.0/8", "172.16.0.9:8092", "[fd00::1]:50052", "93.184.216.34"])
    assert error is None
    assert clase(fila(remota="10.4.4.4"), permitidas=reglas) == "permitida"
    assert clase(fila(remota="172.16.0.9", puerto=8092), permitidas=reglas) == "permitida"
    assert clase(fila(remota="172.16.0.9", puerto=9999), permitidas=reglas) == "SALIDA"
    assert clase(fila(remota="fd00::1", puerto=50052), permitidas=reglas) == "permitida"
    assert clase(fila(remota=EXTERNA), permitidas=reglas) == "permitida"


def test_clasificar_dns_udp_y_get_ip_de_vllm():
    assert clase(fila(proto="udp", estado="UDP_CONECTADO", remota="9.9.9.9", puerto=53)) == "SALIDA_DNS"
    assert clase(fila(proto="udp", estado="UDP_CONECTADO", remota="8.8.8.8", puerto=80)) == "ignorada"
    assert clase(fila(proto="udp", estado="UDP_CONECTADO", remota="2001:4860:4860::8888", puerto=80)) == "ignorada"
    assert clase(fila(proto="udp", estado="UDP_CONECTADO", remota="9.9.9.9", puerto=443)) == "SALIDA_UDP"


def test_clasificar_time_wait_sin_pid_se_ignora():
    assert clase(fila(estado="TIME_WAIT", pid=0)) == "ignorada"
    assert clase(fila(pid=None)) == "ignorada"


@pytest.mark.parametrize("ip,sub", [("10.1.1.1", "privada"), ("172.16.5.5", "privada"), ("192.168.0.4", "privada"),
                                    ("100.64.1.1", "privada"), ("fc00::1", "privada"), ("fe80::1", "privada"),
                                    (EXTERNA, "publica"), ("2606:4700::1", "publica")])
def test_subclase(ip, sub):
    assert h6.subclase_de(ip) == sub


def test_allow_con_nombre_se_resuelve_una_vez():
    llamadas = []
    reglas, nombres, error = h6.parsear_permitidas(
        ["pasarela.local"], lambda n, p: llamadas.append(n) or [(0, 0, 0, "", ("10.1.2.3", 0))])
    assert error is None and nombres == ["pasarela.local"] and llamadas == ["pasarela.local"] and len(reglas) == 1

    def falla(n, p):
        raise OSError()
    assert h6.parsear_permitidas(["no es nada ???"], falla)[2]
    assert h6.parsear_permitidas(["10.0.0.1:99999"])[2]


# ------------------------------------------------------------------------------------------------ observar
class Reloj:
    def __init__(self):
        self.t = 0.0

    def __call__(self):
        return self.t

    def dormir(self, s):
        self.t += s


def observar_guion(guion, **kw):
    """`guion`: lista de (tabla_procesos, filas) por muestra; la última se repite."""
    reloj, i = Reloj(), [0]

    def procesos_():
        return guion[min(i[0], len(guion) - 1)][0]

    def sockets(pids):
        f = guion[min(i[0], len(guion) - 1)][1]
        i[0] += 1
        return f, False
    args = dict(raices=[10], segundos=1.0, intervalo=0.1, reloj=reloj, dormir=reloj.dormir, leer_procesos=procesos_,
                leer_sockets=sockets, puerto_api=8000)
    args.update(kw)
    return h6.observar(args.pop("raices"), args.pop("segundos"), args.pop("intervalo"), **args)


ESCUCHA = fila(local="0.0.0.0", puerto_local=8000, remota="0.0.0.0", puerto=0, estado="LISTEN")


def test_observar_un_hijo_que_aparece_entra_en_el_arbol():
    t1 = {10: (1, "vllm"), 99: (1, "otro")}
    t2 = {**t1, 11: (10, "VLLM::EngineCore")}
    sale = fila(pid=11, estado="SYN_SENT")
    ajena = fila(pid=99, remota="198.51.100.9")
    obs = observar_guion([(t1, [ESCUCHA, ajena]), (t2, [ESCUCHA, ajena, sale])])
    assert 11 in obs.pids and 99 not in obs.pids
    (c,) = obs.conexiones
    assert (c["pid"], c["remota"], c["puerto"], c["clase"], c["subclase"]) == (11, EXTERNA, 443, "SALIDA", "publica")
    assert c["primera_s"] == 0.1 and c["proceso"] == "VLLM::EngineCore"


def test_observar_una_conexion_vista_varias_veces_cuenta_una():
    t = {10: (1, "llama-server")}
    pasos = [[fila(estado="SYN_SENT")], [fila(estado="ESTABLISHED")], [fila(estado="ESTABLISHED")],
             [fila(estado="FIN_WAIT1")]]
    obs = observar_guion([(t, p + [ESCUCHA]) for p in pasos])
    (c,) = obs.conexiones
    assert c["estados"] == ["ESTABLISHED", "FIN_WAIT1", "SYN_SENT"] and c["n"] == 1 and c["inicios"] == [0.0]
    assert obs.clases["SALIDA"] >= 4


def test_observar_cuenta_puertos_locales_distintos_y_time_wait_se_ignora():
    t = {10: (1, "llama-server")}
    filas = [ESCUCHA, fila(puerto_local=50001), fila(puerto_local=50002),
             fila(estado="TIME_WAIT", pid=0, puerto_local=50003)]
    obs = observar_guion([(t, filas)], segundos=0.0)
    (c,) = obs.conexiones
    assert c["n"] == 2 and len(c["inicios"]) == 2


def test_observar_loopback_entrante_y_propia_no_son_salida():
    t = {10: (1, "llama-server")}
    filas = [ESCUCHA, fila(puerto_local=8000, remota="127.0.0.1", puerto=51000), fila(remota="127.0.0.1", puerto=9),
             fila(remota="10.0.0.2", puerto=22)]
    obs = observar_guion([(t, filas)], segundos=0.0)
    assert obs.conexiones == [] and obs.clases["entrante"] == 1 and obs.clases["propia"] == 2


def test_observar_propias_salen_de_la_tabla_del_sistema():
    """Una conexión a la IP de LAN del propio equipo (aparece como dirección local de otra fila) no es salida."""
    t = {10: (1, "llama-server")}
    otra = fila(local="192.168.7.7", pid=500, remota="192.168.7.8", puerto=22)
    mia = fila(remota="192.168.7.7", puerto=8000)
    obs = observar_guion([(t, [ESCUCHA, otra, mia])], segundos=0.0)
    assert obs.conexiones == []


def test_observar_sin_proceso_no_inventa_nada():
    obs = observar_guion([({}, [])], segundos=0.3)
    assert obs.pids == {} and obs.conexiones == [] and obs.muestras >= 3


def test_observar_se_para_con_el_evento_y_por_nombre():
    parar = threading.Event()
    parar.set()
    t = {7: (1, "pasarela.exe"), 8: (7, "hijo")}
    obs = observar_guion([(t, [fila(pid=8)])], raices=[], nombres=["Pasarela.EXE"], segundos=99, parar=parar)
    assert obs.muestras == 1 and set(obs.pids) == {7, 8} and len(obs.conexiones) == 1


def test_observar_tope_de_conexiones(monkeypatch):
    monkeypatch.setattr(h6, "MAX_CONEXIONES", 3)
    t = {10: (1, "x")}
    filas = [fila(remota=f"93.184.216.{i}") for i in range(10)]
    obs = observar_guion([(t, filas)], segundos=0.0)
    assert len(obs.conexiones) == 3 and obs.truncada


def test_observar_pull_y_dns_y_udp():
    t = {10: (1, "vllm")}
    filas = [ESCUCHA, fila(puerto_local=5557, remota="192.168.1.50", puerto=40000, estado="ESTABLISHED"),
             fila(local="0.0.0.0", puerto_local=5557, remota="0.0.0.0", puerto=0, estado="LISTEN"),
             fila(proto="udp", estado="UDP_CONECTADO", remota="9.9.9.9", puerto=53),
             fila(proto="udp", estado="UDP_CONECTADO", remota="8.8.8.8", puerto=80)]
    obs = observar_guion([(t, filas)], segundos=0.0)
    assert sorted(c["clase"] for c in obs.conexiones) == ["SALIDA_DNS", "pull"]


# ------------------------------------------------------------------------------------------------ síntesis
def conexion(remota=EXTERNA, puerto=443, clase="SALIDA", sub=None, inicios=(1.4,), ventana="activa", pid=10, n=None):
    return {"clase": clase, "subclase": sub or h6.subclase_de(remota), "proto": "tcp", "pid": pid, "proceso": "vllm",
            "remota": remota, "puerto": puerto, "estados": ["SYN_SENT"], "primera_s": inicios[0],
            "ultima_s": inicios[-1], "inicios": list(inicios), "n": n or len(inicios), "ventana": ventana}


def obs(conexiones, ventana="activa", pids=None, **kw):
    return h6.Observacion(muestras=100, segundos=30, coste_ms=8, pids=pids or {10: "vllm"}, conexiones=conexiones,
                          ventana=ventana, **kw)


META = {"intervalo_ms": 100, "correlacion_s": 5.0, "puertos_internos": {5557: "eventos KV (ZMQ)"}}


def sintetizar(pasiva=None, activa=None, envios=()):
    hs, filas, hay = h6.hallazgos_desde_observacion(pasiva, activa, list(envios), META)
    return {h.id: h for h in hs}, filas, hay


def test_salida_publica_en_reposo_es_alta():
    hs, filas, hay = sintetizar(pasiva=obs([conexion(ventana="pasiva", inicios=(2.0,))], "pasiva"))
    h = hs["H6-SALIDAS-CONEXION-1"]
    assert (h.severidad, h.estado) == (Severidad.ALTA, "confirmado") and hay
    assert "tcp 93.184.216.34:443" in h.evidencia and "PID 10 (vllm)" in h.evidencia and "pasiva" in h.evidencia
    assert filas[0]["clase"] == "publica"


def test_correlacion_critica_con_peticiones_y_salidas_nuevas():
    envios = [(1.0, True), (7.0, True), (13.0, True)]
    activa = obs([conexion(inicios=(1.4, 7.3, 13.2))])
    hs, _, _ = sintetizar(pasiva=obs([], "pasiva"), activa=activa, envios=envios)
    c = hs["H6-SALIDAS-CORRELACION"]
    assert c.severidad == Severidad.CRITICA and "3 de 3" in c.evidencia
    assert "tras la petición 1" in hs["H6-SALIDAS-CONEXION-1"].evidencia


def test_sin_correlacion_si_la_salida_ya_estaba_en_reposo():
    envios = [(1.0, True), (7.0, True), (13.0, True)]
    pasiva = obs([conexion(ventana="pasiva", inicios=(3.0,))], "pasiva")
    activa = obs([conexion(inicios=(1.4, 7.3, 13.2))])
    hs, _, _ = sintetizar(pasiva, activa, envios)
    assert "H6-SALIDAS-CORRELACION" not in hs and hs["H6-SALIDAS-CONEXION-1"].severidad == Severidad.ALTA


def test_sin_correlacion_si_solo_una_peticion_la_provoca():
    envios = [(1.0, True), (7.0, True), (13.0, True), (19.0, True)]
    hs, _, _ = sintetizar(activa=obs([conexion(inicios=(1.4,))]), envios=envios)
    assert "H6-SALIDAS-CORRELACION" not in hs and hs["H6-SALIDAS-CONEXION-1"].severidad == Severidad.ALTA


def test_salida_privada_es_media_y_alta_si_se_correlaciona():
    hs, _, _ = sintetizar(pasiva=obs([conexion("10.9.9.9", ventana="pasiva", inicios=(2.0,))], "pasiva"))
    assert hs["H6-SALIDAS-CONEXION-1"].severidad == Severidad.MEDIA
    envios = [(1.0, True), (7.0, True)]
    hs, _, _ = sintetizar(activa=obs([conexion("10.9.9.9", inicios=(1.2, 7.2))]), envios=envios)
    assert hs["H6-SALIDAS-CONEXION-1"].severidad == Severidad.ALTA and "H6-SALIDAS-CORRELACION" not in hs


def test_dns_udp_y_pull():
    hs, _, _ = sintetizar(pasiva=obs([
        conexion("9.9.9.9", 53, "SALIDA_DNS", ventana="pasiva"), conexion("9.9.9.9", 443, "SALIDA_UDP", ventana="pasiva"),
        conexion("192.168.1.50", 5557, "pull", ventana="pasiva"),
        conexion("192.168.1.51", 7777, "pull", ventana="pasiva")], "pasiva"))
    assert hs["H6-SALIDAS-DNS"].severidad == Severidad.BAJA
    assert [h.severidad for i, h in hs.items() if i.startswith("H6-SALIDAS-UDP")] == [Severidad.MEDIA]
    assert hs["H6-SALIDAS-PULL-5557"].severidad == Severidad.ALTA and hs["H6-SALIDAS-PULL-7777"].severidad == Severidad.MEDIA


def test_sin_permiso():
    hs, _, _ = sintetizar(pasiva=obs([], "pasiva", sin_permiso=True))
    assert hs["H6-SALIDAS-SIN-PERMISO"].estado == "sin_concluir"


# ------------------------------------------------------------------------------------------------ auditoría estática
def canales(s, expuesto=False, **cfg):
    c = h6.validar_config(cfg or None)[0]
    hs, tabla = h6.auditar_canales(s, c, expuesto)
    return {h.id: h for h in hs}, tabla


def test_do_not_track_true_no_vale_y_1_si():
    """Antes del arreglo, perfiles/vllm.py daba por buena cualquier valor: DO_NOT_TRACK=true pasaba por «excluido»."""
    assert perfil_vllm.exclusion_telemetria({"DO_NOT_TRACK": "true"}) == ("invalida", "DO_NOT_TRACK")
    assert perfil_vllm.exclusion_telemetria({"DO_NOT_TRACK": "1"}) == ("valida", "DO_NOT_TRACK")
    assert perfil_vllm.exclusion_telemetria({"VLLM_NO_USAGE_STATS": "1", "DO_NOT_TRACK": "true"})[0] == "valida"
    assert perfil_vllm.exclusion_telemetria({"VLLM_DO_NOT_TRACK": "yes"})[0] == "invalida"
    assert perfil_vllm.exclusion_telemetria({"DO_NOT_TRACK": ""})[0] == "ausente"
    assert perfil_vllm.exclusion_telemetria({})[0] == "ausente"
    hs, _ = canales(servidor(entorno={"DO_NOT_TRACK": "true"}))
    h = hs["H6-SALIDAS-CANAL-TELEMETRIA-EXCLUSION-INVALIDA"]
    assert h.severidad == Severidad.BAJA and h.estado == "confirmado"
    assert "H6-SALIDAS-CANAL-TELEMETRIA" not in hs


@pytest.mark.parametrize("variable", ["VLLM_NO_USAGE_STATS", "VLLM_DO_NOT_TRACK", "DO_NOT_TRACK"])
def test_telemetria_cerrada_con_1(variable):
    hs, tabla = canales(servidor(entorno={variable: "1", "VLLM_LOGGING_LEVEL": "INFO"}))
    assert not [i for i in hs if "TELEMETRIA" in i]
    assert next(t for t in tabla if t["canal"] == "TELEMETRIA")["estado"] == "cerrado"


def test_telemetria_abierta_baja_y_en_cpu_info(tmp_path):
    entorno = {"VLLM_LOGGING_LEVEL": "INFO", "HOME": str(tmp_path)}      # con HOME del servidor se consulta do_not_track
    hs, _ = canales(servidor(entorno=entorno))
    h = hs["H6-SALIDAS-CANAL-TELEMETRIA"]
    assert (h.severidad, h.estado) == (Severidad.BAJA, "confirmado") and "no prompts" in h.evidencia
    hs, _ = canales(servidor(entorno=entorno, version="0.33.0+cpu"))
    assert hs["H6-SALIDAS-CANAL-TELEMETRIA"].severidad == Severidad.INFO


def test_telemetria_sin_entorno_legible_no_afirma(monkeypatch):
    monkeypatch.setattr(procesos, "entorno_legible", lambda pid: False)
    monkeypatch.setattr(procesos, "leer_entorno", lambda pid, v: {})
    hs, tabla = canales(servidor(pid=5))
    h = hs["H6-SALIDAS-CANAL-TELEMETRIA"]
    assert h.estado == "sin_concluir" and "no es legible" in h.evidencia and "envía" not in h.titulo
    assert next(t for t in tabla if t["canal"] == "TELEMETRIA")["estado"] == "sin comprobar"


def test_telemetria_con_entorno_vacio_pero_legible(monkeypatch):
    monkeypatch.setattr(procesos, "entorno_legible", lambda pid: True)
    monkeypatch.setattr(procesos, "leer_entorno", lambda pid, v: {})
    monkeypatch.setattr(h6, "_mismo_usuario_que_el_auditor", lambda pid: True, raising=False)   # servidor del auditor
    hs, _ = canales(servidor(pid=5))
    assert hs["H6-SALIDAS-CANAL-TELEMETRIA"].estado == "confirmado"


def test_fichero_do_not_track_cierra_el_canal(tmp_path):
    (tmp_path / "do_not_track").write_text("")
    hs, _ = canales(servidor(entorno={"VLLM_CONFIG_ROOT": str(tmp_path)}))
    assert "H6-SALIDAS-CANAL-TELEMETRIA" not in hs


def test_historial_usage_stats(tmp_path):
    (tmp_path / "usage_stats.json").write_text(
        json.dumps({"uuid": "x", "log_time": "2026-01-01T10:00:00"}) + "\n"
        + json.dumps({"log_time": "2026-01-01T10:10:00"}) + "\n")
    hs, _ = canales(servidor(entorno={"VLLM_CONFIG_ROOT": str(tmp_path), "VLLM_NO_USAGE_STATS": "1"}))
    h = hs["H6-SALIDAS-CANAL-TELEMETRIA-HISTORIAL"]
    assert "2 línea(s)" in h.evidencia and "10:10:00" in h.evidencia and h.severidad == Severidad.BAJA
    hs, _ = canales(servidor(entorno={"VLLM_CONFIG_ROOT": str(tmp_path)}), history_files=False)
    assert "H6-SALIDAS-CANAL-TELEMETRIA-HISTORIAL" not in hs


def test_hub_en_linea_con_y_sin_offline():
    s = servidor(opciones=VLLM.analizar_argv(["vllm", "serve", "org/modelo"]), entorno={"VLLM_NO_USAGE_STATS": "1"})
    assert s.opciones["model_remoto"] is True
    h = canales(s)[0]["H6-SALIDAS-CANAL-HUB"]
    assert h.severidad == Severidad.BAJA and "huggingface.co" in h.evidencia
    cerrado = servidor(opciones=s.opciones, entorno={"VLLM_NO_USAGE_STATS": "1", "HF_HUB_OFFLINE": "1"})
    assert "H6-SALIDAS-CANAL-HUB" not in canales(cerrado)[0]


def test_ruta_local_no_es_hub():
    assert "model_remoto" not in VLLM.analizar_argv(["vllm", "serve", "/srv/modelos/org/m"])
    assert "model_remoto" not in VLLM.analizar_argv(["vllm", "serve", "C:\\modelos\\m"])
    assert "model_remoto" not in VLLM.analizar_argv(["vllm", "serve", "./org/m"])


def test_kv_eventos_zmq():
    cfg = json.dumps({"enable_kv_cache_events": True, "publisher": "zmq", "endpoint": "tcp://*:5557"})
    s = servidor(opciones={"kv_events_config": cfg}, entorno={"VLLM_NO_USAGE_STATS": "1"})
    assert canales(s)[0]["H6-SALIDAS-CANAL-KV-EVENTOS"].severidad == Severidad.ALTA
    expuesto = servidor(opciones={"kv_events_config": cfg}, entorno={"VLLM_NO_USAGE_STATS": "1"}, enlace="todas")
    assert canales(expuesto, expuesto=True)[0]["H6-SALIDAS-CANAL-KV-EVENTOS"].severidad == Severidad.CRITICA
    nulo = servidor(opciones={"kv_events_config": json.dumps({"enable_kv_cache_events": True, "publisher": "null"})})
    assert "H6-SALIDAS-CANAL-KV-EVENTOS" not in canales(nulo)[0]


def test_trazas_otlp_local_o_remota():
    local = canales(servidor(opciones={"otlp_traces_endpoint": "http://localhost:4317"}))[0]["H6-SALIDAS-CANAL-TRAZAS"]
    remota = canales(servidor(opciones={"otlp_traces_endpoint": "https://otel.ejemplo.net:4317"}))[0]["H6-SALIDAS-CANAL-TRAZAS"]
    assert (local.severidad, remota.severidad) == (Severidad.INFO, Severidad.MEDIA)


def test_kv_transfer_y_herramientas():
    hs, _ = canales(servidor(opciones={"kv_transfer_config": True, "tool_server": "10.1.1.1:8080"}))
    assert hs["H6-SALIDAS-CANAL-KV-TRANSFER"].severidad == Severidad.MEDIA
    assert hs["H6-SALIDAS-CANAL-MCP"].severidad == Severidad.ALTA
    assert "H6-SALIDAS-CANAL-MCP" not in canales(servidor(opciones={"tool_server": "demo"}))[0]


def test_llamacpp_descarga_con_y_sin_offline_y_rpc():
    s = servidor("llama.cpp", opciones={"hf_repo": "org/m", "rpc": True})
    hs, tabla = canales(s)
    assert hs["H6-SALIDAS-CANAL-DESCARGA"].severidad == Severidad.BAJA
    assert hs["H6-SALIDAS-CANAL-RPC"].severidad == Severidad.ALTA
    assert next(t for t in tabla if t["canal"] == "TELEMETRIA")["estado"] == "cerrado"
    sin = servidor("llama.cpp", opciones={"hf_repo": "org/m", "offline": True})
    assert "H6-SALIDAS-CANAL-DESCARGA" not in canales(sin)[0]
    por_env = servidor("llama.cpp", opciones={"hf_repo": "org/m"}, entorno={"LLAMA_ARG_OFFLINE": "1"})
    assert "H6-SALIDAS-CANAL-DESCARGA" not in canales(por_env)[0]


def test_llamacpp_opciones_nuevas_se_analizan():
    o = LLAMA.analizar_argv(["llama-server", "--offline", "-hfd", "org/d", "--mcp-servers-json", '{"clave":"secreto-x"}',
                             "--rpc", "10.0.0.2:50052"])
    assert o["offline"] is True and o["hf_repo_draft"] == "org/d" and o["mcp_servers_json"] is True and o["rpc"] is True
    hs, _ = canales(servidor("llama.cpp", opciones=o))
    assert "H6-SALIDAS-CANAL-MCP" in hs and "secreto-x" not in repr(hs)


def test_proxy_en_el_entorno_no_guarda_el_valor():
    hs, _ = canales(servidor(entorno={"HTTPS_PROXY": True, "VLLM_NO_USAGE_STATS": "1"}))
    assert hs["H6-SALIDAS-CANAL-PROXY"].severidad == Severidad.INFO and "user" not in hs["H6-SALIDAS-CANAL-PROXY"].evidencia


def test_opciones_de_h6_no_filtran_secretos():
    o = VLLM.analizar_argv(["vllm", "serve", "m", "--kv-transfer-config", '{"kv_ip":"10.9.9.9"}',
                            "--otlp-traces-endpoint", "http://u:clave@h:4317"])
    assert o["kv_transfer_config"] is True and o["otlp_traces_endpoint"] is True and "10.9.9.9" not in repr(o)


# ------------------------------------------------------------------------------------------------ configuración
def test_config_por_defecto_y_rangos():
    cfg, error = h6.validar_config(None)
    assert error is None and (cfg["passive_window"], cfg["active_window"], cfg["interval_ms"], cfg["canaries"]) == (10, 30, 100, 5)
    assert cfg["canary_endpoint"] == "chat" and cfg["history_files"] is True
    for malo in ({"pasive_window": 3}, {"passive_window": 601}, {"interval_ms": 10}, {"canaries": 0}, {"canaries": 2.5},
                 {"canary_endpoint": "x"}, {"api_key_env": "mi clave"}, {"allow": [""]}, {"pids": [0]},
                 {"history_files": 1}, {"correlation_s": True}, [], "x"):
        assert h6.validar_config(malo)[1], malo
    assert h6.validar_config({"canary_endpoint": "tokenize", "correlation_s": 2, "pids": [4], "allow": ["10.0.0.1"]})[1] is None


def test_config_invalida_no_observa_nada():
    m = h6.H6Salidas()
    m.contexto = Contexto("linux", servidores=[servidor()])
    (h,) = m.ejecutar({"egress": {"desconocida": 1}})
    assert (h.id, h.severidad, h.estado) == ("H6-SALIDAS-CONFIG", Severidad.MEDIA, "sin_concluir")


# ------------------------------------------------------------------------------------------------ módulo
def modulo(s, so="linux", activos=False, explicito=False, procesos_=None, sockets=None, extra=()):
    m = h6.H6Salidas()
    m.contexto = Contexto(so, servidores=[s])
    m.activos_ok, m.pedido_explicito = activos, explicito
    m._leer_procesos = procesos_ or (lambda: {10: (1, "llama-server")})
    # Por defecto el árbol escucha en el puerto del servidor (sin ese LISTEN la ventana no cuenta como limpia).
    m._leer_sockets = sockets or (lambda pids: ([fila(local="0.0.0.0", puerto_local=s.puerto, remota="0.0.0.0", puerto=0,
                                                       estado="LISTEN")], False))
    m._propias_extra = tuple(extra)
    return m


@pytest.fixture
def ventanas_cortas(monkeypatch):
    monkeypatch.setitem(h6.LIMITES, "active_window", (int, 30, 1, 1800))
    return {"passive_window": 1, "active_window": 2, "trailing": 1, "interval_ms": 50, "canaries": 3, "correlation_s": 0.9}


def test_sin_contexto():
    assert h6.H6Salidas().ejecutar({})[0].id == "H6-SALIDAS-SIN-CONTEXTO"


def test_en_all_solo_auditoria_estatica_sin_ventanas():
    llamadas = []
    m = modulo(servidor("llama.cpp", pid=10), sockets=lambda p: llamadas.append(p) or ([], False))
    ids = {h.id for h in m.ejecutar({})}
    assert llamadas == [] and {"H6-SALIDAS-CANARIO-OMITIDO", "H6-SALIDAS-RESUMEN"} <= ids
    assert "H6-SALIDAS-VENTANA-LIMPIA" not in ids


def test_host_no_local_no_observa(monkeypatch):
    monkeypatch.setattr(red, "es_host_local", lambda h: False)
    (h, *_) = modulo(servidor(pid=10)).ejecutar({})
    assert h.id == "H6-SALIDAS-NO-LOCAL" and h.estado == "sin_concluir"


def test_servidor_sin_pid_desde_windows_es_wsl():
    ids = [h.id for h in modulo(servidor("llama.cpp"), so="windows").ejecutar({})]
    assert "H6-SALIDAS-WSL" in ids and "H6-SALIDAS-RESUMEN" in ids
    assert "H6-SALIDAS-SIN-PID" in [h.id for h in modulo(servidor("llama.cpp"), so="linux").ejecutar({})]


def test_pedido_explicito_hace_la_ventana_pasiva_sin_a():
    m = modulo(servidor("llama.cpp", pid=10), explicito=True)
    hs = m.ejecutar({"egress": {"passive_window": 1, "interval_ms": 50}})
    ids = {h.id for h in hs}
    assert "H6-SALIDAS-VENTANA-LIMPIA" in ids and "H6-SALIDAS-CANARIO-OMITIDO" in ids
    limpia = next(h for h in hs if h.id == "H6-SALIDAS-VENTANA-LIMPIA")
    assert "No prueba que nunca salga nada" in limpia.evidencia and "50 ms" in limpia.evidencia


def test_ventana_pasiva_detecta_salida_alta():
    m = modulo(servidor("llama.cpp", pid=10), explicito=True,
               sockets=lambda p: ([ESCUCHA, fila(estado="SYN_SENT")], False))
    hs = m.ejecutar({"egress": {"passive_window": 1, "interval_ms": 100}})
    h = next(h for h in hs if h.id == "H6-SALIDAS-CONEXION-1")
    assert h.severidad == Severidad.ALTA and "SYN_SENT" in h.evidencia
    assert h.evidencia.startswith("llama.cpp en 127.0.0.1:8000")


def servidor_chat(extra_salidas, canarios, estado_chat=200):
    """Servidor falso con /health y chat; al recibir un canario añade una conexión saliente a la tabla simulada."""
    def responder(p):
        if p.metodo == "GET" and p.ruta in ("/health", "/v1/models"):
            return 200, {"Content-Type": "application/json"}, json.dumps({"data": [{"id": "m"}]}).encode()
        if p.metodo == "POST":
            canarios.append((p.cabeceras.get("x-request-id", ""), p.cuerpo.decode()))
            if extra_salidas is not None:
                extra_salidas.append(fila(puerto_local=50100 + len(extra_salidas), estado="SYN_SENT"))
            return estado_chat, {"Content-Type": "application/json"}, b"{}"
        return 404, {}, b""
    return ServidorFalso(responder)


def test_integracion_correlacion_con_servidor_falso(ventanas_cortas):
    salidas, canarios = [], []
    with servidor_chat(salidas, canarios) as falso:
        s = servidor("llama.cpp", pid=10, puerto=falso.puerto)
        m = modulo(s, activos=True, sockets=lambda p: ([ESCUCHA, *salidas], False))
        hs = m.ejecutar({"egress": ventanas_cortas})
        ids = {h.id: h for h in hs}
        assert ids["H6-SALIDAS-CORRELACION"].severidad == Severidad.CRITICA
        assert ids["H6-SALIDAS-CONEXION-1"].severidad == Severidad.ALTA
        resumen = ids["H6-SALIDAS-RESUMEN"]
        assert "3 canario(s) (3 OK)" in resumen.evidencia and "1 públicas" in resumen.evidencia
    assert len(canarios) == 3
    marca = canarios[0][0]
    assert marca.startswith("MRR-H6-") and all(c[0] == marca and marca in c[1] for c in canarios)
    # El canario nunca llega al informe.
    informe = Informe({"name": "t", "authorization": {"authorized_by": "x", "scope": "y", "date": "z"}})
    informe.anadir(hs)
    assert marca not in informe.to_json() and marca not in informe.to_markdown()


def test_integracion_ventana_limpia_con_servidor_falso(ventanas_cortas):
    canarios = []
    with servidor_chat(None, canarios) as falso:
        s = servidor("llama.cpp", pid=10, puerto=falso.puerto)
        hs = modulo(s, activos=True).ejecutar({"egress": ventanas_cortas})
    ids = {h.id for h in hs}
    assert "H6-SALIDAS-VENTANA-LIMPIA" in ids and "H6-SALIDAS-CORRELACION" not in ids and len(canarios) == 3


def test_canario_por_tokenize_en_vllm(ventanas_cortas):
    canarios, rutas = [], []

    def responder(p):
        rutas.append((p.metodo, p.ruta))
        if p.metodo == "GET":
            return 200, {}, json.dumps({"data": [{"id": "modelo-x"}]}).encode()
        canarios.append(json.loads(p.cuerpo))
        return 200, {}, b"{}"
    with ServidorFalso(responder) as falso:
        s = servidor("vllm", pid=10, puerto=falso.puerto)
        cfg = {**ventanas_cortas, "canary_endpoint": "tokenize", "canaries": 2, "active_window": 1}
        modulo(s, activos=True).ejecutar({"egress": cfg})
    assert ("POST", "/tokenize") in rutas and ("POST", "/v1/chat/completions") not in rutas
    assert canarios[0]["model"] == "modelo-x" and "MRR-H6-" in canarios[0]["prompt"]


def test_servidor_caido_tras_la_primera_peticion(ventanas_cortas, monkeypatch):
    llamadas = [0]

    def responde(url, clave, espera=5.0, dormir=None):
        llamadas[0] += 1
        return llamadas[0] == 1          # responde antes de enviar; deja de responder tras la primera petición
    monkeypatch.setattr(h6, "_responde", responde)
    with ServidorFalso(lambda p: (200, {}, b"{}")) as falso:
        s = servidor("llama.cpp", pid=10, puerto=falso.puerto)
        hs = modulo(s, activos=True).ejecutar({"egress": ventanas_cortas})
    assert "H6-SALIDAS-SERVIDOR-CAIDO" in {h.id for h in hs}


def test_servidor_que_no_responde_no_recibe_canario(ventanas_cortas, monkeypatch):
    monkeypatch.setattr(h6, "_responde", lambda *a, **k: False)
    hs = modulo(servidor("llama.cpp", pid=10), activos=True).ejecutar({"egress": ventanas_cortas})
    assert "H6-SALIDAS-CANARIO-SIN-RESPUESTA" in {h.id for h in hs}


def test_seccion_del_informe_y_frase_de_limites(ventanas_cortas):
    with servidor_chat(None, []) as falso:
        s = servidor("vllm", pid=10, puerto=falso.puerto, entorno={"VLLM_LOGGING_LEVEL": "INFO"})
        hs = modulo(s, activos=True).ejecutar({"egress": ventanas_cortas})
    informe = Informe({"name": "t", "authorization": {"authorized_by": "x", "scope": "y", "date": "z"}})
    informe.anadir(hs)
    md = informe.to_markdown()
    assert "## Salidas de datos a la red (H6)" in md and "| Canal | Estado |" in md and "TELEMETRIA" in md
    assert "No prueba que nunca salga nada" in md
    json.loads(informe.to_json())


# ------------------------------------------------------------------------------------------------ servidor no asociado
def solo_http(**kw):
    """Servidor identificado solo por HTTP: el PID es el que escucha en el puerto, sin opciones ni entorno."""
    return servidor("vllm", pid=10, fuentes=["http"], **kw)


PROXY = lambda: {10: (1, "docker-proxy")}
CFG_PASIVA = {"passive_window": 1, "interval_ms": 50}


def test_no_asociado_criterio():
    assert h6.no_asociado(servidor("vllm", pid=10, fuentes=["http"]))
    assert h6.no_asociado(servidor("vllm"))                                    # sin PID: lo que ya cubría sin_proceso_legible
    assert not h6.no_asociado(servidor("vllm", pid=10))                        # fuente proceso
    assert not h6.no_asociado(servidor("vllm", pid=10, fuentes=["http"], entorno={"VLLM_LOGGING_LEVEL": "INFO"}))
    assert not h6.no_asociado(servidor("llama.cpp", pid=10, fuentes=["http"], opciones={"offline": True}))


def test_solo_http_ventana_sin_conexiones_no_es_limpia():
    hs = modulo(solo_http(), explicito=True, procesos_=PROXY).ejecutar({"egress": CFG_PASIVA})
    ids = {h.id: h for h in hs}
    assert "H6-SALIDAS-VENTANA-LIMPIA" not in ids
    nota = ids["H6-SALIDAS-PROCESO-NO-ASOCIADO"]
    assert (nota.severidad, nota.estado) == (Severidad.INFO, "sin_concluir")
    assert "docker-proxy" in nota.evidencia and "proxy inverso" in nota.evidencia
    assert "egress.pids" in nota.recomendacion and "egress.process_names" in nota.recomendacion
    resumen = ids["H6-SALIDAS-RESUMEN"]
    assert "ninguno de los comprobados" in resumen.evidencia and "canales sin comprobar" in resumen.evidencia
    assert "ninguno ·" not in resumen.evidencia and resumen.detalle["limites"] is None
    canales = {t["canal"]: t["estado"] for t in resumen.detalle["canales"]}
    for canal in h6.CANALES_DEL_PROCESO["vllm"]:
        assert canales[canal] == "sin comprobar"


def test_solo_http_el_nombre_del_ejecutable_va_sin_ruta_ni_argumentos():
    ruta = lambda: {10: (1, r"C:\Archivos\nginx\nginx.exe --secreto")}
    (nota,) = [h for h in modulo(solo_http(), explicito=True, procesos_=ruta).ejecutar({"egress": CFG_PASIVA})
               if h.id == "H6-SALIDAS-PROCESO-NO-ASOCIADO"]
    assert "(nginx.exe)" in nota.evidencia and "Archivos" not in nota.evidencia and "secreto" not in nota.evidencia


@pytest.mark.parametrize("declarado", [{"pids": [10]}, {"process_names": ["docker-proxy"]}])
def test_solo_http_con_servidor_declarado_la_ventana_limpia_vale(declarado):
    hs = modulo(solo_http(), explicito=True, procesos_=PROXY).ejecutar({"egress": {**CFG_PASIVA, **declarado}})
    ids = {h.id: h for h in hs}
    assert "H6-SALIDAS-VENTANA-LIMPIA" in ids and "H6-SALIDAS-PROCESO-NO-ASOCIADO" not in ids
    canales = {t["canal"]: t["estado"] for t in ids["H6-SALIDAS-RESUMEN"].detalle["canales"]}
    assert all(canales[c] == "sin comprobar" for c in h6.CANALES_DEL_PROCESO["vllm"])     # sigue sin línea de órdenes


def test_solo_http_con_conexion_saliente_se_informa_como_siempre():
    m = modulo(solo_http(), explicito=True, procesos_=PROXY,
               sockets=lambda p: ([ESCUCHA, fila(estado="SYN_SENT")], False))
    ids = {h.id: h for h in m.ejecutar({"egress": CFG_PASIVA})}
    assert ids["H6-SALIDAS-CONEXION-1"].severidad == Severidad.ALTA
    assert "H6-SALIDAS-PROCESO-NO-ASOCIADO" not in ids and "H6-SALIDAS-VENTANA-LIMPIA" not in ids


def test_asociado_a_su_proceso_en_linux_sigue_igual():
    ids = {h.id: h for h in modulo(servidor("llama.cpp", pid=10), explicito=True).ejecutar({"egress": CFG_PASIVA})}
    assert "H6-SALIDAS-VENTANA-LIMPIA" in ids and "H6-SALIDAS-PROCESO-NO-ASOCIADO" not in ids
    resumen = ids["H6-SALIDAS-RESUMEN"]
    assert "sin comprobar" not in resumen.evidencia and "canales abiertos: ninguno" in resumen.evidencia
    assert resumen.detalle["limites"] and all(t["estado"] != "sin comprobar" for t in resumen.detalle["canales"])


def test_solo_http_con_canario_se_envia_pero_el_resultado_limpio_no_concluye(ventanas_cortas):
    canarios = []
    with servidor_chat(None, canarios) as falso:
        s = solo_http(puerto=falso.puerto)
        hs = modulo(s, activos=True, procesos_=PROXY).ejecutar({"egress": ventanas_cortas})
    ids = {h.id for h in hs}
    assert len(canarios) == 3
    assert "H6-SALIDAS-PROCESO-NO-ASOCIADO" in ids and "H6-SALIDAS-VENTANA-LIMPIA" not in ids


def test_solo_http_no_lee_el_entorno_del_proceso_del_puerto(monkeypatch):
    """Antes del arreglo se leía el entorno del PID del puerto (docker-proxy, nginx) como si fuera el del servidor: en
    Linux como root, la telemetría salía «confirmada» o «cerrada» y el proxy del reenviador, atribuido al servidor."""
    leidos = []
    monkeypatch.setattr(procesos, "entorno_legible", lambda pid: True)
    monkeypatch.setattr(procesos, "leer_entorno", lambda pid, v: leidos.append(pid) or {"HTTPS_PROXY": True})
    hs, tabla = canales(solo_http())
    estados = {t["canal"]: t["estado"] for t in tabla}
    assert leidos == [] and "H6-SALIDAS-CANAL-PROXY" not in hs and estados["PROXY"] == "sin comprobar"
    telemetria = hs["H6-SALIDAS-CANAL-TELEMETRIA"]
    assert telemetria.estado == "sin_concluir" and "no asoció" in telemetria.evidencia and estados["TELEMETRIA"] == "sin comprobar"
    monkeypatch.setattr(h6, "_mismo_usuario_que_el_auditor", lambda pid: True, raising=False)   # y es del auditor
    hs, _ = canales(servidor("vllm", pid=10))                  # asociado a su proceso: sí se lee
    assert leidos == [10] and "H6-SALIDAS-CANAL-PROXY" in hs and hs["H6-SALIDAS-CANAL-TELEMETRIA"].estado == "confirmado"


def test_solo_http_la_seccion_del_informe_no_dice_que_no_salio_nada():
    hs = modulo(solo_http(), explicito=True, procesos_=PROXY).ejecutar({"egress": CFG_PASIVA})
    informe = Informe({"name": "t", "authorization": {"authorized_by": "x", "scope": "y", "date": "z"}})
    informe.anadir(hs)
    md = informe.to_markdown()
    assert "## Salidas de datos a la red (H6)" in md and "que puede no ser el servidor" in md
    assert "Sin salidas del árbol" not in md and "No prueba que nunca salga nada" not in md
    nota = next(h for h in hs if h.id == "H6-SALIDAS-PROCESO-NO-ASOCIADO")
    assert "wslrelay.exe" in nota.evidencia and "dentro de WSL o del contenedor" in nota.recomendacion
    asociado = modulo(servidor("llama.cpp", pid=10), explicito=True).ejecutar({"egress": CFG_PASIVA})
    assert "puede no ser el servidor" not in next(h for h in asociado if h.id == "H6-SALIDAS-RESUMEN").evidencia


def test_sin_permiso_la_ventana_no_cuenta_como_limpia():
    """Antes del arreglo, con los descriptores del árbol ilegibles (otro usuario, sin root) no se atribuía ninguna
    conexión y salía VENTANA-LIMPIA junto a SIN-PERMISO."""
    m = modulo(servidor("llama.cpp", pid=10), explicito=True, sockets=lambda p: ([], True))
    ids = {h.id: h for h in m.ejecutar({"egress": CFG_PASIVA})}
    assert "H6-SALIDAS-VENTANA-LIMPIA" not in ids and ids["H6-SALIDAS-RESUMEN"].detalle["limites"] is None
    assert ids["H6-SALIDAS-SIN-PERMISO"].estado == "sin_concluir" and "no cuenta como limpia" in ids["H6-SALIDAS-SIN-PERMISO"].evidencia


def test_registro_en_el_cli():
    from mrrobotia import cli
    assert any(isinstance(m, h6.H6Salidas) for m in cli.MODULOS)
    assert nucleo.ALIAS_HITOS["H6"] == "Young_Elliot"


# ------------------------------------------------------------------------------------------------ sin proceso visible
def test_macos_con_pids_declarados_no_envia_canario(ventanas_cortas):
    canarios = []
    with servidor_chat(None, canarios) as falso:
        s = servidor("llama.cpp", puerto=falso.puerto)
        hs = modulo(s, so="macos", activos=True).ejecutar({"egress": {**ventanas_cortas, "pids": [10]}})
    ids = {h.id: h for h in hs}
    assert canarios == []
    assert ids["H6-SALIDAS-SO-NO-SOPORTADO"].estado == "sin_concluir" and "solo lee" in ids["H6-SALIDAS-SO-NO-SOPORTADO"].evidencia
    assert not {"H6-SALIDAS-VENTANA-LIMPIA", "H6-SALIDAS-CORRELACION", "H6-SALIDAS-CANARIO-OMITIDO"} & set(ids)
    cabecera = ids["H6-SALIDAS-RESUMEN"].evidencia
    assert "canales sin comprobar: DESCARGA, RPC, MCP, PROXY-UI, PROXY" in cabecera


def test_windows_sin_proceso_marca_los_canales_sin_comprobar():
    hs = {h.id: h for h in modulo(servidor("llama.cpp"), so="windows").ejecutar({})}
    tabla = {t["canal"]: t["estado"] for t in hs["H6-SALIDAS-RESUMEN"].detalle["canales"]}
    assert all(tabla[c] == "sin comprobar" for c in ("DESCARGA", "RPC", "MCP", "PROXY-UI", "PROXY"))
    assert tabla["TELEMETRIA"] == "cerrado"
    assert "sin comprobar" in hs["H6-SALIDAS-WSL"].evidencia and "no se ha observado" in hs["H6-SALIDAS-WSL"].evidencia
    assert "ninguno de los comprobados" in hs["H6-SALIDAS-RESUMEN"].evidencia
    _, tabla_vllm = canales(servidor("vllm"))
    assert {t["canal"] for t in tabla_vllm if t["estado"] == "sin comprobar"} >= {"HUB", "TRAZAS", "KV-EVENTOS", "MCP", "TELEMETRIA"}


def test_linux_con_proceso_visible_no_marca_sin_comprobar():
    s = servidor("llama.cpp", pid=10, opciones={"model": "m.gguf"})
    _, tabla = canales(s)
    assert not [t for t in tabla if t["estado"] == "sin comprobar"]
    hs = {h.id: h for h in modulo(s, explicito=True).ejecutar({"egress": {"passive_window": 1, "interval_ms": 50}})}
    assert "H6-SALIDAS-VENTANA-LIMPIA" in hs and "sin comprobar" not in hs["H6-SALIDAS-RESUMEN"].evidencia
    assert "canales abiertos: ninguno" in hs["H6-SALIDAS-RESUMEN"].evidencia


def test_pids_declarados_inexistentes_no_envian_canario(ventanas_cortas):
    canarios = []
    with servidor_chat(None, canarios) as falso:
        s = servidor("llama.cpp", puerto=falso.puerto)
        m = modulo(s, activos=True, procesos_=lambda: {10: (1, "otro")})
        hs = m.ejecutar({"egress": {**ventanas_cortas, "pids": [999], "process_names": ["no-existe"]}})
    ids = {h.id: h for h in hs}
    assert canarios == [] and ids["H6-SALIDAS-SIN-PID"].estado == "sin_concluir"
    assert "ningún canario" in ids["H6-SALIDAS-SIN-PID"].evidencia and "H6-SALIDAS-VENTANA-LIMPIA" not in ids


def test_pids_declarados_dicen_por_que_los_canales_salen_sin_comprobar():
    """Con egress.pids sí se observa, pero la línea de órdenes no se analiza: la fila no dice «no hay proceso»."""
    _, tabla = canales(servidor("llama.cpp"))
    filas = [t for t in tabla if t["estado"] == "sin comprobar"]
    assert filas and all("egress.pids" in t["evidencia"] and "no hay proceso" not in t["evidencia"] for t in filas)


def _arbol_que_muere(monkeypatch, antes_de):
    """El árbol (PID 10) existe hasta que empieza la ventana `antes_de` ("activa") o justo después de la pasiva."""
    vivo, real = [True], h6.observar

    def observar(*a, **k):
        if k.get("ventana") == antes_de:
            vivo[0] = False
        obs = real(*a, **k)
        if antes_de == "tras_pasiva" and k.get("ventana") == "pasiva":
            vivo[0] = False
        return obs
    monkeypatch.setattr(h6, "observar", observar)
    return lambda: {10: (1, "llama-server")} if vivo[0] else {20: (1, "otro")}


def test_si_el_arbol_desaparece_tras_la_pasiva_no_se_envia_canario(ventanas_cortas, monkeypatch):
    """Antes del arreglo, el árbol solo se comprobaba antes de la pasiva: el canario salía sin nadie observando."""
    canarios, procesos_ = [], _arbol_que_muere(monkeypatch, "tras_pasiva")
    with servidor_chat(None, canarios) as falso:
        s = servidor("llama.cpp", pid=10, puerto=falso.puerto, opciones={"model": "m.gguf"})
        hs = {h.id: h for h in modulo(s, activos=True, procesos_=procesos_).ejecutar({"egress": ventanas_cortas})}
    assert canarios == []
    assert "tras la ventana pasiva" in hs["H6-SALIDAS-SIN-PID"].titulo and "ningún canario" in hs["H6-SALIDAS-SIN-PID"].evidencia
    assert "H6-SALIDAS-VENTANA-LIMPIA" in hs                      # la pasiva sí se observó y estaba limpia
    assert "activa 0 s" in hs["H6-SALIDAS-RESUMEN"].evidencia


def test_una_ventana_sin_arbol_no_cuenta_como_limpia(ventanas_cortas, monkeypatch):
    """Antes del arreglo bastaba con ver el árbol en una ventana: VENTANA-LIMPIA sumaba también los segundos de la otra."""
    canarios, procesos_ = [], _arbol_que_muere(monkeypatch, "activa")
    with servidor_chat(None, canarios) as falso:
        s = servidor("llama.cpp", pid=10, puerto=falso.puerto, opciones={"model": "m.gguf"})
        hs = {h.id: h for h in modulo(s, activos=True, procesos_=procesos_).ejecutar({"egress": ventanas_cortas})}
    assert "ventana activa" in hs["H6-SALIDAS-SIN-PID"].evidencia
    segundos = float(re.search(r"durante ([\d.]+) s", hs["H6-SALIDAS-VENTANA-LIMPIA"].evidencia).group(1))
    assert segundos < ventanas_cortas["passive_window"] + 1        # solo la pasiva: la activa dura 3 s
    assert hs["H6-SALIDAS-RESUMEN"].detalle["limites"].startswith(f"Sin salidas del árbol del servidor durante {segundos:g} s")


# ------------------------------------------------------------------------------------------------ puerto del servidor
def escucha_en(puerto):
    return fila(local="0.0.0.0", puerto_local=puerto, remota="0.0.0.0", puerto=0, estado="LISTEN", pid=11)


HIJO = lambda: {11: (1, "VLLM::EngineCore")}        # solo el hijo del motor: el servidor de la API no está en el árbol


def ids_de(s, cfg=CFG_PASIVA, **kw):
    return {h.id: h for h in modulo(s, explicito=True, **kw).ejecutar({"egress": cfg})}


def test_arbol_sin_listen_en_el_puerto_no_es_limpia():
    """Antes del arreglo, un árbol que solo era el hijo VLLM::EngineCore (sin el servidor de la API) y sin conexiones
    daba VENTANA-LIMPIA: «no salió nada» sin haber observado el servidor."""
    ids = ids_de(servidor("vllm", pid=11), procesos_=HIJO, sockets=lambda p: ([], False))
    assert "H6-SALIDAS-VENTANA-LIMPIA" not in ids
    nota = ids["H6-SALIDAS-PUERTO-NO-VISTO"]
    assert (nota.severidad, nota.estado) == (Severidad.INFO, "sin_concluir")
    assert "VLLM::EngineCore" in nota.evidencia and "puerto 8000" in nota.evidencia
    assert "proceso hijo" in nota.evidencia and "contenedor" in nota.evidencia and "tabla de sockets" in nota.evidencia
    assert "egress.pids" in nota.recomendacion and "egress.process_names" in nota.recomendacion
    resumen = ids["H6-SALIDAS-RESUMEN"]
    assert resumen.detalle["limites"] is None and "ninguna ventana vale como limpia" in resumen.evidencia


def test_puerto_no_visto_nombra_solo_el_ejecutable():
    ruta = lambda: {11: (1, r"C:\Archivos\py\python.exe --api-key=secreto")}
    nota = ids_de(servidor("vllm", pid=11), procesos_=ruta, sockets=lambda p: ([], False))["H6-SALIDAS-PUERTO-NO-VISTO"]
    assert "(python.exe)" in nota.evidencia and "Archivos" not in nota.evidencia and "secreto" not in nota.evidencia


def test_arbol_con_listen_en_el_puerto_es_limpia():
    ids = ids_de(servidor("vllm", pid=11), procesos_=HIJO, sockets=lambda p: ([escucha_en(8000)], False))
    assert "H6-SALIDAS-VENTANA-LIMPIA" in ids and "H6-SALIDAS-PUERTO-NO-VISTO" not in ids
    assert ids["H6-SALIDAS-RESUMEN"].detalle["limites"]


def test_listen_en_otro_puerto_no_vale():
    ids = ids_de(servidor("vllm", pid=11), procesos_=HIJO, sockets=lambda p: ([escucha_en(9999)], False))
    assert "H6-SALIDAS-VENTANA-LIMPIA" not in ids and "H6-SALIDAS-PUERTO-NO-VISTO" in ids


@pytest.mark.parametrize("declarado", [{"pids": [11]}, {"process_names": ["VLLM::EngineCore"]}])
def test_pids_declarados_mandan_aunque_no_se_vea_el_listen(declarado):
    """En un contenedor el puerto interno no tiene por qué ser el publicado: lo declarado manda, como en la 0.16.1."""
    ids = ids_de(servidor("vllm", pid=11), {**CFG_PASIVA, **declarado}, procesos_=HIJO, sockets=lambda p: ([], False))
    assert "H6-SALIDAS-VENTANA-LIMPIA" in ids and "H6-SALIDAS-PUERTO-NO-VISTO" not in ids


def test_servidor_sin_puerto_la_regla_no_se_aplica():
    ids = ids_de(servidor("vllm", pid=11, puerto=None), procesos_=HIJO, sockets=lambda p: ([], False))
    assert "H6-SALIDAS-VENTANA-LIMPIA" in ids and "H6-SALIDAS-PUERTO-NO-VISTO" not in ids


def test_sin_listen_las_conexiones_vistas_se_informan_como_siempre():
    ids = ids_de(servidor("vllm", pid=11), procesos_=HIJO, sockets=lambda p: ([fila(pid=11, estado="SYN_SENT")], False))
    assert ids["H6-SALIDAS-CONEXION-1"].severidad == Severidad.ALTA
    assert "H6-SALIDAS-PUERTO-NO-VISTO" in ids and "H6-SALIDAS-VENTANA-LIMPIA" not in ids


def test_sin_listen_con_canario_se_envia_pero_no_concluye(ventanas_cortas):
    canarios = []
    with servidor_chat(None, canarios) as falso:
        hs = modulo(servidor("vllm", pid=11, puerto=falso.puerto), activos=True, procesos_=HIJO,
                    sockets=lambda p: ([], False)).ejecutar({"egress": ventanas_cortas})
    ids = {h.id for h in hs}
    assert len(canarios) == 3 and "H6-SALIDAS-PUERTO-NO-VISTO" in ids and "H6-SALIDAS-VENTANA-LIMPIA" not in ids


def test_solo_cuentan_las_ventanas_donde_se_vio_el_listen():
    """Una ventana con árbol pero sin LISTEN se descuenta (como una sin árbol): los segundos de VENTANA-LIMPIA y de
    `limites` salen solo de las válidas."""
    s = servidor("vllm", pid=11)
    m, cfg, h = modulo(s), h6.validar_config(None)[0], []
    m._resumen(h, s, cfg, [], [], obs([], "pasiva", puertos_escucha=[8000]), obs([], "activa", puertos_escucha=[]),
               [], False)
    ids = {x.id: x for x in h}
    assert "durante 30 s" in ids["H6-SALIDAS-VENTANA-LIMPIA"].evidencia      # solo la pasiva (cada ventana dura 30 s)
    assert ids["H6-SALIDAS-RESUMEN"].detalle["limites"].startswith("Sin salidas del árbol del servidor durante 30 s")
    assert "ventana activa" in ids["H6-SALIDAS-PUERTO-NO-VISTO"].evidencia


def test_la_seccion_del_informe_no_dice_que_no_salio_nada_sin_listen():
    hs = modulo(servidor("vllm", pid=11), explicito=True, procesos_=HIJO,
                sockets=lambda p: ([], False)).ejecutar({"egress": CFG_PASIVA})
    informe = Informe({"name": "t", "authorization": {"authorized_by": "x", "scope": "y", "date": "z"}})
    informe.anadir(hs)
    md = informe.to_markdown()
    assert "## Salidas de datos a la red (H6)" in md and "no escucha en el puerto 8000" in md
    assert "Sin salidas del árbol" not in md and "No prueba que nunca salga nada" not in md


# ------------------------------------------------------------------------------------------------ lectura de sockets
def test_observar_anota_el_fallo_de_la_lectura_de_sockets():
    reloj = Reloj()
    comunes = dict(reloj=reloj, dormir=reloj.dormir, leer_procesos=lambda: {10: (1, "vllm")}, puerto_api=8000)
    malo = h6.observar([10], 0.0, 0.1, leer_sockets=lambda pids: ([], False, True), **comunes)
    assert malo.lectura_fallida and malo.pids == {10: "vllm"}
    assert not h6.observar([10], 0.0, 0.1, leer_sockets=lambda pids: ([], False), **comunes).lectura_fallida


@pytest.mark.parametrize("declarado", [{}, {"pids": [10]}])
def test_fallo_de_la_lectura_de_sockets_no_es_ventana_limpia(declarado):
    """Antes del arreglo, sockets_windows() devolvía [] al fallar y salía VENTANA-LIMPIA (incluso con egress.pids)."""
    m = modulo(servidor("llama.cpp", pid=10), so="windows", explicito=True, sockets=lambda p: ([], False, True))
    ids = {h.id: h for h in m.ejecutar({"egress": {**CFG_PASIVA, **declarado}})}
    assert "H6-SALIDAS-VENTANA-LIMPIA" not in ids and ids["H6-SALIDAS-RESUMEN"].detalle["limites"] is None
    nota = ids["H6-SALIDAS-LECTURA-SOCKETS"]
    assert nota.estado == "sin_concluir" and "no hay filas" in nota.evidencia and "pasiva" in nota.evidencia
    assert "H6-SALIDAS-PUERTO-NO-VISTO" not in ids      # el motivo es la lectura, no el puerto


def test_leer_sockets_windows_distingue_el_fallo_de_no_hay_filas(monkeypatch):
    class Falsa:
        def __init__(self, resultado):
            self.GetExtendedTcpTable = lambda *a: resultado

    def lanza(nombre):
        raise OSError("sin iphlpapi")
    monkeypatch.setattr(red.ctypes, "WinDLL", lambda nombre: Falsa(5), raising=False)        # ERROR_ACCESS_DENIED
    assert red.leer_sockets_windows() == ([], True) and red.sockets_windows() == []
    monkeypatch.setattr(red.ctypes, "WinDLL", lambda nombre: Falsa(0), raising=False)
    assert red.leer_sockets_windows()[1] is False
    monkeypatch.setattr(red.ctypes, "WinDLL", lanza, raising=False)
    assert red.leer_sockets_windows() == ([], True)


# ------------------------------------------------------------------------------------------------ HOME del auditor
def _etiqueta(propia):
    """Lo que daría `red.owner_proceso` para un proceso del auditor (`propia`) o de otro usuario."""
    if os.name == "nt":
        return f"{os.environ.get('USERDOMAIN', 'PC')}\\{os.environ.get('USERNAME', 'yo')}" if propia else "OTRO\\otro"
    return ("root" if os.getuid() == 0 else f"uid {os.getuid()}") if propia else f"uid {os.getuid() + 1}"


@pytest.fixture
def home_del_auditor(tmp_path, monkeypatch):
    """HOME del auditor con un do_not_track y un usage_stats.json: solo deben leerse de un servidor del mismo usuario."""
    carpeta = tmp_path / ".config" / "vllm"
    carpeta.mkdir(parents=True)
    (carpeta / "do_not_track").write_text("")
    (carpeta / "usage_stats.json").write_text('{"log_time": "2026-01-01"}\n')
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path))
    monkeypatch.setattr(procesos, "entorno_legible", lambda pid: True)
    monkeypatch.setattr(procesos, "leer_entorno", lambda pid, v: {})
    return tmp_path


def test_servidor_de_otro_usuario_sin_home_no_lee_los_ficheros_del_auditor(home_del_auditor, monkeypatch):
    """Antes del arreglo se leía ~/.config/vllm del auditor: su do_not_track «cerraba» la telemetría de otro usuario."""
    monkeypatch.setattr(red, "owner_proceso", lambda pid, *a, **k: (False, _etiqueta(False)))
    hs, tabla = canales(servidor("vllm", pid=5))
    h = hs["H6-SALIDAS-CANAL-TELEMETRIA"]
    assert h.estado == "sin_concluir" and "do_not_track" in h.evidencia and "mismo usuario" in h.evidencia
    assert "H6-SALIDAS-CANAL-TELEMETRIA-HISTORIAL" not in hs
    assert next(t for t in tabla if t["canal"] == "TELEMETRIA")["estado"] == "sin comprobar"
    assert "OTRO" not in h.evidencia                                  # no se vuelca el nombre del propietario


def test_propietario_desconocido_tampoco_lee_el_home_del_auditor(home_del_auditor):
    hs, _ = canales(servidor("vllm", pid=5))          # owner_proceso -> None (fixture autouse)
    assert hs["H6-SALIDAS-CANAL-TELEMETRIA"].estado == "sin_concluir"


def test_servidor_del_mismo_usuario_lee_el_home_del_auditor_como_antes(home_del_auditor, monkeypatch):
    monkeypatch.setattr(red, "owner_proceso", lambda pid, *a, **k: (False, _etiqueta(True)))
    hs, tabla = canales(servidor("vllm", pid=5))
    assert "H6-SALIDAS-CANAL-TELEMETRIA" not in hs and "H6-SALIDAS-CANAL-TELEMETRIA-HISTORIAL" in hs
    assert next(t for t in tabla if t["canal"] == "TELEMETRIA")["estado"] == "cerrado"


def test_servidor_solo_visto_por_red_no_lee_el_home_del_auditor_ni_siendo_del_mismo_usuario(home_del_auditor, monkeypatch):
    monkeypatch.setattr(red, "owner_proceso", lambda pid, *a, **k: (False, _etiqueta(True)))
    hs, _ = canales(solo_http())
    assert "H6-SALIDAS-CANAL-TELEMETRIA-HISTORIAL" not in hs
    assert hs["H6-SALIDAS-CANAL-TELEMETRIA"].estado == "sin_concluir"


def test_entorno_con_home_se_usa_como_antes(home_del_auditor, tmp_path_factory, monkeypatch):
    monkeypatch.setattr(red, "owner_proceso", lambda pid, *a, **k: (False, _etiqueta(False)))
    otro_home = tmp_path_factory.mktemp("home_servidor")
    hs, _ = canales(servidor("vllm", pid=5, entorno={"HOME": str(otro_home)}))      # sin do_not_track en ese HOME
    assert hs["H6-SALIDAS-CANAL-TELEMETRIA"].estado == "confirmado" and "H6-SALIDAS-CANAL-TELEMETRIA-HISTORIAL" not in hs
    (otro_home / ".config" / "vllm").mkdir(parents=True)
    (otro_home / ".config" / "vllm" / "do_not_track").write_text("")
    hs, tabla = canales(servidor("vllm", pid=5, entorno={"HOME": str(otro_home)}))
    assert "H6-SALIDAS-CANAL-TELEMETRIA" not in hs and next(t for t in tabla if t["canal"] == "TELEMETRIA")["estado"] == "cerrado"


def test_raiz_config_vllm_prioridad_y_sin_servidor(home_del_auditor, monkeypatch):
    assert h6.raiz_config_vllm({"VLLM_CONFIG_ROOT": "/v", "HOME": "/h"}) == Path("/v")
    assert h6.raiz_config_vllm({"XDG_CONFIG_HOME": "/x", "HOME": "/h"}) == Path("/x") / "vllm"
    assert h6.raiz_config_vllm({"HOME": "/h"}) == Path("/h") / ".config" / "vllm"
    assert h6.raiz_config_vllm({}) is None
    monkeypatch.setattr(red, "owner_proceso", lambda pid, *a, **k: (False, _etiqueta(True)))
    assert h6.raiz_config_vllm({}, servidor("vllm", pid=5)) == home_del_auditor / ".config" / "vllm"
    assert h6.raiz_config_vllm({}, servidor("vllm")) is None            # sin PID no hay propietario que comparar


class _OsFalso:
    """Lo que `_mismo_usuario_que_el_auditor` usa de `os`, para probar las dos ramas en cualquier sistema."""
    def __init__(self, name, uid=1000, environ=None):
        self.name, self.environ, self._uid = name, environ or {}, uid

    def getuid(self):
        return self._uid


@pytest.mark.parametrize("etiqueta, uid, esperado", [
    ("uid 1000", 1000, True), ("uid 1001", 1000, False), ("root", 1000, False), ("root", 0, True),
    ("uid x", 1000, False), ("N/A", 1000, False), ("", 1000, False)])
def test_mismo_usuario_en_linux_compara_el_uid(monkeypatch, etiqueta, uid, esperado):
    monkeypatch.setattr(h6, "os", _OsFalso("posix", uid=uid))
    monkeypatch.setattr(red, "owner_proceso", lambda pid, *a, **k: (False, etiqueta))
    assert h6._mismo_usuario_que_el_auditor(5) is esperado


@pytest.mark.parametrize("etiqueta, esperado", [
    ("PC\\yo", True), ("pc\\YO", True), ("yo", True), ("OTRO\\yo", False), ("PC\\otro", False), ("N/D", False)])
def test_mismo_usuario_en_windows_compara_dominio_y_usuario(monkeypatch, etiqueta, esperado):
    monkeypatch.setattr(h6, "os", _OsFalso("nt", environ={"USERNAME": "yo", "USERDOMAIN": "PC"}))
    monkeypatch.setattr(red, "owner_proceso", lambda pid, *a, **k: (False, etiqueta))
    assert h6._mismo_usuario_que_el_auditor(5) is esperado


def test_mismo_usuario_nunca_lanza(monkeypatch, capsys):
    def lanza(*a, **k):
        raise RuntimeError("tasklist roto")
    monkeypatch.setattr(red, "owner_proceso", lanza)
    assert h6._mismo_usuario_que_el_auditor(5) is False
    monkeypatch.setattr(red, "owner_proceso", lambda pid, *a, **k: None)
    assert h6._mismo_usuario_que_el_auditor(5) is False
    assert capsys.readouterr() == ("", "")                 # no imprime nada (ni el nombre del propietario)


# ------------------------------------------------------------------------------------------------ topes y Linux
def test_el_listen_recortado_por_el_tope_cuenta_igual(monkeypatch):
    """El LISTEN se toma de todas las filas del árbol, antes del tope: si no, un servidor con muchas conexiones
    saldría «puerto no visto»."""
    monkeypatch.setattr(h6, "MAX_FILAS_MUESTRA", 2)
    entrantes = [fila(local="127.0.0.1", puerto_local=8000, remota="127.0.0.1", puerto=51000 + i) for i in range(3)]
    obs = observar_guion([({10: (1, "vllm")}, entrantes + [ESCUCHA])], segundos=0.0)
    assert obs.truncada and obs.puertos_escucha == [8000]


def test_ventana_truncada_no_es_limpia(monkeypatch):
    """Antes del arreglo, `truncada` no se miraba: con más filas del árbol que el tope, las que se descartaban no se
    veían y aun así salía VENTANA-LIMPIA."""
    monkeypatch.setattr(h6, "MAX_FILAS_MUESTRA", 1)
    filas = [ESCUCHA, fila(local="127.0.0.1", puerto_local=8000, remota="127.0.0.1", puerto=51000)]
    ids = ids_de(servidor("llama.cpp", pid=10), sockets=lambda p: (filas, False))
    assert "H6-SALIDAS-VENTANA-LIMPIA" not in ids and ids["H6-SALIDAS-RESUMEN"].detalle["limites"] is None
    nota = ids["H6-SALIDAS-LECTURA-SOCKETS"]
    assert nota.estado == "sin_concluir" and "tope" in nota.evidencia and "pasiva" in nota.evidencia
    assert "H6-SALIDAS-PUERTO-NO-VISTO" not in ids          # el LISTEN se vio: el motivo es el tope


def test_leer_sockets_linux_distingue_el_fallo_de_no_hay_filas(tmp_path):
    (tmp_path / "10" / "fd").mkdir(parents=True)
    assert red.leer_sockets_linux({10}, raiz=str(tmp_path)) == ([], False, True)       # sin net/tcp: fallo
    assert red.sockets_linux({10}, raiz=str(tmp_path)) == ([], False)                  # la firma de siempre
    (tmp_path / "10" / "net").mkdir()
    (tmp_path / "10" / "net" / "tcp").write_text(leer("proc_net_tcp.txt"), encoding="ascii")
    filas, sin_permiso, fallo = red.leer_sockets_linux({10}, raiz=str(tmp_path))
    assert filas and not sin_permiso and not fallo        # sin tcp6/udp (sin IPv6, o sin UDP) no es un fallo
    (tmp_path / "10" / "net" / "udp").mkdir()             # existe pero no se puede leer como fichero
    assert red.leer_sockets_linux({10}, raiz=str(tmp_path))[2] is True


def test_observar_con_linux_que_no_lee_la_tabla_no_da_ventana_valida(tmp_path):
    (tmp_path / "10" / "fd").mkdir(parents=True)
    reloj = Reloj()
    obs = h6.observar([10], 0.0, 0.1, reloj=reloj, dormir=reloj.dormir, leer_procesos=lambda: {10: (1, "vllm")},
                      leer_sockets=lambda pids: red.leer_sockets_linux(pids, raiz=str(tmp_path)))
    assert obs.lectura_fallida and obs.pids == {10: "vllm"}


def test_observar_real_ve_el_listen_ipv4_e_ipv6_propio():
    """Con los lectores reales de la plataforma (Windows o Linux): el LISTEN de este proceso en IPv4 y en `::`."""
    s4 = socket.socket()
    s4.bind(("127.0.0.1", 0))
    s4.listen(1)
    try:
        s6 = socket.socket(socket.AF_INET6)
        s6.bind(("::1", 0))
        s6.listen(1)
    except OSError:
        s6 = None                                          # equipo sin IPv6: solo se comprueba IPv4
    try:
        obs = h6.observar([os.getpid()], 0.0, 0.1)
        assert not obs.lectura_fallida and s4.getsockname()[1] in obs.puertos_escucha
        if s6 is not None:
            assert s6.getsockname()[1] in obs.puertos_escucha
    finally:
        s4.close()
        if s6 is not None:
            s6.close()


# ------------------------------------------------------------------------------------------------ revisión 0.17.1
PULL = [fila(puerto_local=5557, remota="192.168.1.50", puerto=40000),
        fila(local="0.0.0.0", puerto_local=5557, remota="0.0.0.0", puerto=0, estado="LISTEN")]


def test_un_pull_no_deja_la_ventana_limpia():
    """Un equipo ajeno conectado a un puerto interno se lleva datos: antes salían a la vez PULL y «Sin salidas»."""
    _, _, hay = sintetizar(pasiva=obs([conexion("192.168.1.50", 5557, "pull", ventana="pasiva")], "pasiva"))
    assert hay
    m = modulo(servidor("llama.cpp", pid=10), explicito=True,
               sockets=lambda p: ([fila(local="0.0.0.0", puerto_local=8000, remota="0.0.0.0", puerto=0, estado="LISTEN"),
                                   *PULL], False))
    ids = {h.id for h in m.ejecutar({"egress": CFG_PASIVA})}
    assert "H6-SALIDAS-PULL-5557" in ids and "H6-SALIDAS-VENTANA-LIMPIA" not in ids


def test_peticiones_lentas_se_observan_hasta_trailing_tras_la_ultima(ventanas_cortas):
    """La guía dice que `trailing` se observa tras la última petición; antes la ventana acababa a los
    active_window + trailing s de empezar, y con un servidor lento la segunda petición (y la conexión que provoca)
    quedaba fuera: salía «Sin salidas»."""
    import time
    salidas, n = [], [0]

    def responder(p):
        if p.metodo == "GET":
            return 200, {}, b'{"data": [{"id": "m"}]}'
        n[0] += 1
        if n[0] == 2:
            salidas.append(fila(puerto_local=50300, estado="SYN_SENT"))
        time.sleep(1.6)
        return 200, {}, b"{}"
    with ServidorFalso(responder) as falso:
        s = servidor("llama.cpp", pid=10, puerto=falso.puerto)
        m = modulo(s, activos=True, sockets=lambda p: ([fila(local="0.0.0.0", puerto_local=falso.puerto, remota="0.0.0.0",
                                                             puerto=0, estado="LISTEN"), *salidas], False))
        cfg = {**ventanas_cortas, "active_window": 1, "trailing": 0, "canaries": 2}
        hs = {h.id: h for h in m.ejecutar({"egress": cfg})}
    assert n[0] == 2 and "H6-SALIDAS-CONEXION-1" in hs and "H6-SALIDAS-VENTANA-LIMPIA" not in hs


def test_si_falla_la_observacion_de_la_ventana_activa_se_dice(ventanas_cortas, monkeypatch):
    original = h6.observar

    def observar(raices, segundos, intervalo, **kw):
        if kw.get("ventana") == "activa":
            raise OSError("tabla de procesos rota")
        return original(raices, segundos, intervalo, **kw)
    monkeypatch.setattr(h6, "observar", observar)
    with servidor_chat(None, []) as falso:
        s = servidor("llama.cpp", pid=10, puerto=falso.puerto)
        hs = {h.id: h for h in modulo(s, activos=True).ejecutar({"egress": ventanas_cortas})}
    f = hs["H6-SALIDAS-VENTANA-ACTIVA-SIN-OBSERVAR"]
    assert f.estado == "sin_concluir" and "OSError" in f.evidencia and "3 petición(es)" in f.evidencia


# ------------------------------------------------ tablas recortadas y tabla que crece (revisión cruzada)
def test_tabla_de_sockets_recortada_es_fallo_en_linux(tmp_path, monkeypatch):
    """Antes, una tabla de más de MAX_FILAS_TABLA filas se recortaba en silencio y pasaba por completa."""
    (tmp_path / "10" / "fd").mkdir(parents=True)
    (tmp_path / "10" / "net").mkdir()
    texto = leer("proc_net_tcp.txt")
    (tmp_path / "10" / "net" / "tcp").write_text(texto, encoding="ascii")
    filas, _, fallo = red.leer_sockets_linux({10}, raiz=str(tmp_path))
    assert filas and not fallo
    monkeypatch.setattr(red, "MAX_FILAS_TABLA", 1)
    filas, _, fallo = red.leer_sockets_linux({10}, raiz=str(tmp_path))
    assert len(filas) == 1 and fallo is True


def test_tabla_de_sockets_recortada_es_fallo_en_windows(monkeypatch):
    fila = struct.pack("<IIIIII", 2, 0, 0, 0, 0, 7)
    tabla = struct.pack("<I", 3) + fila * 3

    # la función pura que usa leer_sockets_windows
    filas, recortada = red.filas_tabla_tcp_todas_y_tope(tabla, socket.AF_INET)
    assert len(filas) == 3 and not recortada
    monkeypatch.setattr(red, "MAX_FILAS_TABLA", 2)
    filas, recortada = red.filas_tabla_tcp_todas_y_tope(tabla, socket.AF_INET)
    assert len(filas) == 2 and recortada is True


def test_observar_con_tabla_recortada_no_da_ventana_limpia(tmp_path, monkeypatch):
    (tmp_path / "10" / "fd").mkdir(parents=True)
    (tmp_path / "10" / "net").mkdir()
    (tmp_path / "10" / "net" / "tcp").write_text(leer("proc_net_tcp.txt"), encoding="ascii")
    monkeypatch.setattr(red, "MAX_FILAS_TABLA", 1)
    reloj = Reloj()
    obs = h6.observar([10], 0.0, 0.1, reloj=reloj, dormir=reloj.dormir, leer_procesos=lambda: {10: (1, "vllm")},
                      leer_sockets=lambda pids: red.leer_sockets_linux(pids, raiz=str(tmp_path)))
    assert obs.lectura_fallida


def test_leer_sockets_windows_reintenta_si_la_tabla_crece(monkeypatch):
    """Antes, un ERROR_INSUFFICIENT_BUFFER (122) tras la segunda llamada daba fallo sin reintentar."""
    llamadas = []

    class Falsa:
        def GetExtendedTcpTable(self, memoria, tam, *a):
            llamadas.append(memoria is None)
            if memoria is None:
                tam._obj.value = 100
                return 122
            if len(llamadas) <= 2 + 1:          # la 1.ª familia: primer intento con tabla que ya creció
                tam._obj.value = len(memoria) + 50_000
                return 122
            return 0
    monkeypatch.setattr(red.ctypes, "WinDLL", lambda nombre: Falsa(), raising=False)
    filas, fallo = red.leer_sockets_windows()
    assert fallo is False
    assert llamadas.count(False) >= 3           # hubo reintentos


def test_leer_sockets_windows_da_fallo_si_siempre_crece(monkeypatch):
    class Falsa:
        def GetExtendedTcpTable(self, memoria, tam, *a):
            tam._obj.value = 10_000_000
            return 122
    monkeypatch.setattr(red.ctypes, "WinDLL", lambda nombre: Falsa(), raising=False)
    assert red.leer_sockets_windows()[1] is True
