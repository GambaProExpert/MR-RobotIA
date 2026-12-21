"""Pruebas de H3-PUERTOS: puertos abiertos innecesarios o inseguros del host.

Prueba la función PURA `_evaluar_puertos` con entradas fabricadas (sin red real ni
herramientas externas) y un par de pruebas de integración ligera de `ejecutar()` en modo
pasivo (con la tabla de puertos y el propietario parcheados, sin tocar la red). Verifica
también el invariante de privacidad: la evidencia es puerto/bind/pid y nunca vuelca datos
ni banners del servicio.
"""
import pytest

from mrrobotia.contexto import Contexto, ServidorDetectado
from mrrobotia.modulos import h3_puertos as h3
from mrrobotia.modulos.h3_puertos import H3Puertos, _evaluar_puertos, PELIGROSOS
from mrrobotia.nucleo import Severidad
from mrrobotia.perfiles import PERFILES


# --------------------------------------------------- casos obligatorios (función pura)
def test_peligroso_no_loopback_sube_nivel():
    # 445 (SMB) base ALTA + enlace en todas las interfaces -> sube a CRITICA.
    hallazgos = _evaluar_puertos([(445, "todas", 10)], set(), PELIGROSOS)
    assert len(hallazgos) == 1
    h = hallazgos[0]
    assert h.id == "H3-PUERTOS-445"
    assert h.severidad == Severidad.CRITICA
    assert h.estado == "confirmado"


def test_solo_esperado_en_loopback_da_ok():
    hallazgos = _evaluar_puertos([(8080, "loopback", 10)], {8080}, PELIGROSOS)
    ids = {h.id for h in hallazgos}
    assert "H3-PUERTOS-OK" in ids
    h = next(h for h in hallazgos if h.id == "H3-PUERTOS-OK")
    assert h.severidad == Severidad.INFO and "(TCP" in h.evidencia and "TCP" in h.titulo
    # No hay ningún hallazgo de peligro.
    assert not any(x.id.startswith("H3-PUERTOS-") and x.id[len("H3-PUERTOS-"):].isdigit()
                   for x in hallazgos)


def test_inesperado_no_loopback_es_baja():
    hallazgos = _evaluar_puertos([(9999, "todas", 10)], {8080}, PELIGROSOS)
    assert len(hallazgos) == 1
    h = hallazgos[0]
    assert h.id == "H3-PUERTOS-INESPERADO-9999"
    assert h.severidad == Severidad.BAJA


def test_peligroso_loopback_mantiene_base_y_evidencia_sin_banners():
    SERVICIO_BANNER = "Redis 7.2.0 — datos del usuario"   # jamás debe salir en la evidencia
    hallazgos = _evaluar_puertos([(6379, "loopback", 10)], set(), PELIGROSOS)
    assert len(hallazgos) == 1
    h = hallazgos[0]
    assert h.id == "H3-PUERTOS-6379"
    assert h.severidad == Severidad.CRITICA            # base CRITICA, en loopback no sube
    assert "loopback" in h.evidencia                   # el enlace
    assert "10" in h.evidencia                          # el pid
    assert SERVICIO_BANNER not in h.evidencia           # nunca datos/banners del servicio
    assert "banner" not in h.evidencia.lower()


# ------------------------------------------------------ casos extra (función pura)
def test_media_sube_a_alta_por_expuestos_lan():
    # 161 (SNMP) base MEDIA; aunque el bind sea loopback, el barrido lo marca alcanzable.
    hallazgos = _evaluar_puertos([(161, "loopback", 7)], set(), PELIGROSOS,
                                 expuestos_lan={161})
    assert hallazgos[0].severidad == Severidad.ALTA


def test_inesperado_loopback_es_info():
    hallazgos = _evaluar_puertos([(4444, "loopback", 7)], set(), PELIGROSOS)
    assert hallazgos[0].id == "H3-PUERTOS-INESPERADO-4444"
    assert hallazgos[0].severidad == Severidad.INFO


def test_pid_desconocido_se_representa_con_interrogante():
    hallazgos = _evaluar_puertos([(3306, "todas", None)], set(), PELIGROSOS)
    assert "pid ?" in hallazgos[0].evidencia


def test_esperado_no_loopback_no_genera_ni_ok_ni_peligro():
    # Puerto esperado pero en todas las interfaces: H3 no lo señala (lo cubre H2) y no hay OK.
    hallazgos = _evaluar_puertos([(8000, "todas", 9)], {8000}, PELIGROSOS)
    assert hallazgos == []


# ------------------------------------------------ integración ligera (modo pasivo)
TABLA = (
    "  TCP    127.0.0.1:8080    0.0.0.0:0    LISTENING    1000\n"
    "  TCP    0.0.0.0:6379      0.0.0.0:0    LISTENING    2000\n"
)


def test_ejecutar_pasivo_detecta_peligroso_y_omite_activo(monkeypatch):
    monkeypatch.setattr(h3, "tabla_puertos", lambda: TABLA)
    monkeypatch.setattr(h3, "owner_proceso", lambda pid: None)   # sin tocar tasklist/proc
    # Red: aseguramos que el barrido NO se ejecuta (activos_ok=False); si se llamara, falla.
    monkeypatch.setattr(h3, "sondear", lambda *a, **k: (_ for _ in ()).throw(AssertionError("sondear")))
    monkeypatch.setattr(h3, "ip_rutable", lambda: None)

    m = H3Puertos()
    m.activos_ok = False
    objetivo = {"host": "127.0.0.1", "endpoint": "http://127.0.0.1:8080/v1", "authorization": {}}
    hallazgos = m.ejecutar(objetivo)
    ids = {h.id for h in hallazgos}

    assert "H3-PUERTOS-6379" in ids                 # Redis en 0.0.0.0 -> peligroso
    assert "H3-PUERTOS-ACTIVO-OMITIDO" in ids        # sin --active
    # 8080 es el puerto declarado -> no se señala; y como 6379 es peligroso, no hay OK.
    assert "H3-PUERTOS-INESPERADO-8080" not in ids and "H3-PUERTOS-OK" not in ids
    redis = next(h for h in hallazgos if h.id == "H3-PUERTOS-6379")
    assert redis.severidad == Severidad.CRITICA      # base CRITICA (0.0.0.0 no la sube más)


def test_ejecutar_sin_tabla_da_hallazgo_informativo(monkeypatch):
    monkeypatch.setattr(h3, "tabla_puertos", lambda: "")
    m = H3Puertos()
    m.activos_ok = False
    hallazgos = m.ejecutar({"host": "127.0.0.1", "authorization": {}})
    ids = {h.id for h in hallazgos}
    assert "H3-PUERTOS-SIN-TABLA" in ids
    assert "H3-PUERTOS-OK" not in ids                # sin tabla no se afirma que todo esté bien


def test_invariante_privacidad_ejecutar_no_vuelca_datos(monkeypatch):
    monkeypatch.setattr(h3, "tabla_puertos", lambda: TABLA)
    monkeypatch.setattr(h3, "owner_proceso", lambda pid: None)
    m = H3Puertos()
    m.activos_ok = False
    hallazgos = m.ejecutar({"host": "127.0.0.1", "authorization": {}})
    volcado = " ".join(f"{x.titulo} {x.evidencia} {x.recomendacion}" for x in hallazgos)
    # La evidencia solo contiene puerto/bind/pid y texto de recomendación; nada de banners.
    assert "banner" not in volcado.lower()
    # El nombre de usuario del proceso nunca se vuelca (owner solo se resume como privilegiado).
    assert "Usuario" not in volcado and "SYSTEM" not in volcado


# ------------------------------------------------ adaptado a lo identificado
LLAMA, VLLM = PERFILES
CONFIRMADO = {"confirm_non_local": True}


def ids(hallazgos):
    return {h.id for h in hallazgos}


def contexto(*servidores):
    return Contexto("linux", servidores=[ServidorDetectado(tipo, "127.0.0.1", puerto) for tipo, puerto in servidores])


def ejecutar(monkeypatch, tabla, ctx=None, objetivo=None, activos=False):
    monkeypatch.setattr(h3, "tabla_puertos", lambda: tabla)
    monkeypatch.setattr(h3, "owner_proceso", lambda pid: None)
    m = H3Puertos()
    m.activos_ok = activos
    m.contexto = ctx
    return m.ejecutar(objetivo or {"host": "127.0.0.1", "authorization": {}})


def fila(direccion):
    return f"  TCP    {direccion}    0.0.0.0:0    LISTENING    1000\n"


def test_puerto_del_servidor_identificado_es_esperado(monkeypatch):
    h = ejecutar(monkeypatch, fila("127.0.0.1:9931"), contexto(("llama.cpp", 9931)))
    assert ids(h) >= {"H3-PUERTOS-OK"} and "H3-PUERTOS-INESPERADO-9931" not in ids(h)


def test_sin_identificar_ese_puerto_no_es_esperado(monkeypatch):
    assert "H3-PUERTOS-INESPERADO-9931" in ids(ejecutar(monkeypatch, fila("127.0.0.1:9931"), contexto()))


def test_no_se_deduce_el_servidor_por_el_puerto(monkeypatch):
    # 8000 y 8265 eran «de vLLM» por deducción; sin identificarlo no son esperados.
    h = ejecutar(monkeypatch, fila("127.0.0.1:8000") + fila("127.0.0.1:8265"))
    assert {"H3-PUERTOS-INESPERADO-8000", "H3-PUERTOS-INESPERADO-8265"} <= ids(h)


def test_puertos_declarados_y_de_contexto_se_suman(monkeypatch):
    objetivo = {"host": "127.0.0.1", "authorization": {}, "ports": {"expected": [7000, "7001"]}}
    h = ejecutar(monkeypatch, fila("127.0.0.1:7000") + fila("127.0.0.1:7001") + fila("127.0.0.1:18080"),
                 contexto(("llama.cpp", 18080)), objetivo)
    assert not [i for i in ids(h) if i.startswith("H3-PUERTOS-INESPERADO")]


def test_sin_contexto_funciona_con_lo_declarado(monkeypatch):
    objetivo = {"host": "127.0.0.1", "authorization": {}, "ports": {"expected": [7000]}}
    h = ejecutar(monkeypatch, fila("127.0.0.1:7000"), None, objetivo)
    assert "H3-PUERTOS-OK" in ids(h)


def test_tipo_sin_perfil_no_aporta_canales(monkeypatch):
    h = ejecutar(monkeypatch, fila("0.0.0.0:5557"), contexto(("otro:algo", 1)))
    assert "H3-PUERTOS-INESPERADO-5557" in ids(h)


def test_canal_interno_en_loopback_no_se_senala(monkeypatch):
    h = ejecutar(monkeypatch, fila("127.0.0.1:29500"), contexto(("vllm", 8000)))
    assert "H3-PUERTOS-OK" in ids(h) and not [i for i in ids(h) if "29500" in i]


def test_canal_interno_fuera_de_loopback_es_alta(monkeypatch):
    h = ejecutar(monkeypatch, fila("0.0.0.0:5557") + fila("10.0.0.5:29550"), contexto(("vllm", 8000)))
    for puerto in (5557, 29550):
        interno = next(x for x in h if x.id == f"H3-PUERTOS-INTERNO-{puerto}")
        assert interno.severidad == Severidad.ALTA and "autenticación" in interno.recomendacion


def test_rpc_de_llamacpp_es_canal_interno(monkeypatch):
    assert 50052 in LLAMA.puertos_internos
    assert "H3-PUERTOS-INTERNO-50052" in ids(ejecutar(monkeypatch, fila("0.0.0.0:50052"), contexto(("llama.cpp", 18080))))


def test_canal_de_otro_servidor_no_cuenta(monkeypatch):
    # 5557 es de vLLM: en un host con llama.cpp es, simplemente, un puerto inesperado.
    h = ejecutar(monkeypatch, fila("0.0.0.0:5557"), contexto(("llama.cpp", 18080)))
    assert "H3-PUERTOS-INESPERADO-5557" in ids(h) and "H3-PUERTOS-INTERNO-5557" not in ids(h)


def test_canal_interno_se_marca_expuesto_por_el_barrido(monkeypatch):
    sondeados = []
    monkeypatch.setattr(h3, "ip_rutable", lambda: "192.0.2.10")
    monkeypatch.setattr(h3, "es_host_local", lambda host: True)
    monkeypatch.setattr(h3, "sondear", lambda host, p, timeout=2: sondeados.append((host, p)) or p == 5600)
    h = ejecutar(monkeypatch, fila("127.0.0.1:5600"), contexto(("vllm", 8000)), activos=True)
    assert "H3-PUERTOS-INTERNO-5600" in ids(h)
    assert {p for _, p in sondeados} >= set(PELIGROSOS) | set(VLLM.puertos_internos) | {8000}
    assert {d for d, _ in sondeados} == {"192.0.2.10"}


def test_barrido_desde_el_propio_equipo_no_afirma_acceso_externo(monkeypatch):
    monkeypatch.setattr(h3, "ip_rutable", lambda: "192.0.2.10")
    monkeypatch.setattr(h3, "es_host_local", lambda host: True)
    monkeypatch.setattr(h3, "sondear", lambda host, p, timeout=2: p == 6379)
    redis = next(x for x in ejecutar(monkeypatch, "", activos=True) if x.id == "H3-PUERTOS-6379")
    assert "IP de red de este equipo" in redis.titulo and "desde la red" not in redis.titulo


# -------------------------------------------------- un host que no es este equipo
def test_host_no_local_no_lee_la_tabla_del_auditor(monkeypatch):
    monkeypatch.setattr(h3, "tabla_puertos", lambda: (_ for _ in ()).throw(AssertionError("tabla del auditor")))
    m = H3Puertos()
    h = m.ejecutar({"host": "192.0.2.1", "authorization": CONFIRMADO})
    assert ids(h) == {"H3-PUERTOS-NO-LOCAL", "H3-PUERTOS-ACTIVO-OMITIDO"}
    assert all(x.severidad == Severidad.INFO for x in h)
    assert "--active" in next(x for x in h if x.id == "H3-PUERTOS-ACTIVO-OMITIDO").evidencia


def test_host_no_local_sin_confirmar_no_sondea(monkeypatch):
    monkeypatch.setattr(h3, "sondear", lambda *a, **k: (_ for _ in ()).throw(AssertionError("no debe conectar")))
    m = H3Puertos()
    m.activos_ok = True
    h = m.ejecutar({"host": "192.0.2.1", "authorization": {}})
    assert "confirm_non_local" in next(x for x in h if x.id == "H3-PUERTOS-ACTIVO-OMITIDO").evidencia


def test_host_no_local_solo_barre_ese_host(monkeypatch):
    sondeados = []
    monkeypatch.setattr(h3, "tabla_puertos", lambda: (_ for _ in ()).throw(AssertionError("tabla del auditor")))
    monkeypatch.setattr(h3, "ip_rutable", lambda: "10.9.9.9")
    monkeypatch.setattr(h3, "sondear", lambda host, p, timeout=2: sondeados.append(host) or p in (445, 5557))
    m = H3Puertos()
    m.activos_ok = True
    m.contexto = Contexto("linux", servidores=[ServidorDetectado("vllm", "192.0.2.1", 8000)])
    h = m.ejecutar({"host": "192.0.2.1", "authorization": CONFIRMADO})
    assert set(sondeados) == {"192.0.2.1"}
    assert {"H3-PUERTOS-445", "H3-PUERTOS-INTERNO-5557"} <= ids(h)
    assert "equipo auditor" in next(x for x in h if x.id == "H3-PUERTOS-445").titulo


def test_objetivo_malformado_no_llega_al_llamador(monkeypatch):
    h = ejecutar(monkeypatch, fila("127.0.0.1:7000"), objetivo={"host": "127.0.0.1", "authorization": {}, "exposure": ["x"]})
    assert "H3-PUERTOS-INESPERADO-7000" in ids(h)


def test_host_local_por_su_ip_de_red_lee_la_tabla(monkeypatch):
    monkeypatch.setattr(h3, "es_host_local", lambda host: host == "10.1.2.3")
    h = ejecutar(monkeypatch, fila("0.0.0.0:6379"), objetivo={"host": "10.1.2.3", "authorization": CONFIRMADO})
    assert "H3-PUERTOS-6379" in ids(h) and "H3-PUERTOS-NO-LOCAL" not in ids(h)


# ------------------------------------------------- rango dinámico de Windows (una causa, un hallazgo)
def test_dinamicos_se_agrupan_en_un_hallazgo():
    dinamicos = [(p, "todas", 4) for p in (49664, 49665, 49666, 50100, 65535)]
    hallazgos = _evaluar_puertos([*dinamicos, (9999, "loopback", 5)], {8080}, PELIGROSOS, agrupar_dinamicos=True)
    por_id = {h.id: h for h in hallazgos}
    assert set(por_id) == {"H3-PUERTOS-DINAMICOS", "H3-PUERTOS-INESPERADO-9999"}
    h = por_id["H3-PUERTOS-DINAMICOS"]
    assert h.severidad == Severidad.BAJA and h.estado == "confirmado"
    assert "5 puertos" in h.titulo and "49152-65535" in h.titulo
    assert "49664, 49665, 49666, 50100, 65535" in h.evidencia


def test_dinamicos_solo_en_loopback_son_info():
    h, = _evaluar_puertos([(50000, "loopback", 1), (50001, "loopback", 1)], set(), PELIGROSOS, agrupar_dinamicos=True)
    assert h.id == "H3-PUERTOS-DINAMICOS" and h.severidad == Severidad.INFO


def test_dinamicos_sin_agrupar_dan_un_hallazgo_por_puerto():
    hallazgos = _evaluar_puertos([(50000, "todas", 1), (50001, "todas", 1)], set(), PELIGROSOS)
    assert [h.id for h in hallazgos] == ["H3-PUERTOS-INESPERADO-50000", "H3-PUERTOS-INESPERADO-50001"]


def test_dinamicos_no_incluyen_esperados_peligrosos_ni_internos():
    peligrosos = {**PELIGROSOS, 50002: ("Servicio", Severidad.ALTA)}
    hallazgos = _evaluar_puertos(
        [(50000, "todas", 1), (50001, "todas", 1), (50002, "todas", 1), (50003, "todas", 1)],
        {50000}, peligrosos, internos={50001: "canal interno"}, agrupar_dinamicos=True)
    por_id = {h.id: h for h in hallazgos}
    assert set(por_id) == {"H3-PUERTOS-INTERNO-50001", "H3-PUERTOS-50002", "H3-PUERTOS-DINAMICOS"}
    assert "50003" in por_id["H3-PUERTOS-DINAMICOS"].evidencia
    assert "50000" not in por_id["H3-PUERTOS-DINAMICOS"].evidencia


def test_ejecutar_agrupa_dinamicos_solo_en_windows(monkeypatch):
    enumerados = [(p, "todas", 4) for p in (49664, 49665)]
    monkeypatch.setattr(H3Puertos, "_enumerar", lambda self, h: enumerados)
    objetivo = {"host": "127.0.0.1"}
    for agrupa in (True, False):
        monkeypatch.setattr(h3, "_es_windows", lambda: agrupa)
        ids = [h.id for h in H3Puertos().ejecutar(objetivo)]
        assert ("H3-PUERTOS-DINAMICOS" in ids) is agrupa
        assert ("H3-PUERTOS-INESPERADO-49664" in ids) is (not agrupa)


# ----------------------------------- procesos auxiliares de vLLM y DNS de WSL (vLLM 0.33.0 real)
TABLA_WSL = ('State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n'
             'LISTEN 0 2048 127.0.0.1:8010 0.0.0.0:* users:(("vllm",pid=500,fd=13))\n'
             'LISTEN 0 4096 127.0.1.1:37109 0.0.0.0:* users:(("VLLM::Worker",pid=593,fd=35))\n'
             'LISTEN 0 4096 0.0.0.0:41331 0.0.0.0:* users:(("VLLM::Worker",pid=593,fd=59))\n'
             'LISTEN 0 4096 127.0.0.54:53 0.0.0.0:*\n'
             'LISTEN 0 1000 10.255.255.254:53 0.0.0.0:*\n'
             'LISTEN 0 4096 127.0.0.53%lo:53 0.0.0.0:*\n')


def ctx_vllm(wsl, hijos=(552, 593)):
    s = ServidorDetectado("vllm", "127.0.0.1", 8010, pid=500, pids_hijos=list(hijos))
    return Contexto("linux", wsl=wsl, servidores=[s])


def test_puertos_de_procesos_hijos_no_son_inesperados_y_fuera_de_loopback_son_internos(monkeypatch):
    h = ejecutar(monkeypatch, TABLA_WSL, ctx_vllm(True))
    assert "H3-PUERTOS-INESPERADO-37109" not in ids(h)
    assert "H3-PUERTOS-INTERNO-41331" in ids(h) and "H3-PUERTOS-INESPERADO-41331" not in ids(h)


def test_sin_arbol_conocido_los_puertos_de_los_hijos_siguen_siendo_inesperados(monkeypatch):
    assert "H3-PUERTOS-INESPERADO-37109" in ids(ejecutar(monkeypatch, TABLA_WSL, ctx_vllm(True, hijos=())))


def test_dns_de_wsl_solo_se_ignora_en_wsl(monkeypatch):
    assert "H3-PUERTOS-INESPERADO-53" not in ids(ejecutar(monkeypatch, TABLA_WSL, ctx_vllm(True)))
    assert "H3-PUERTOS-INESPERADO-53" in ids(ejecutar(monkeypatch, TABLA_WSL, ctx_vllm(False)))


@pytest.mark.parametrize("fila_dns", [
    'LISTEN 0 1000 10.255.255.254:53 0.0.0.0:* users:(("dnsmasq",pid=77,fd=4))\n',       # con proceso visible
    'LISTEN 0 1000 192.168.1.5:53 0.0.0.0:*\n',                                           # otra dirección
])
def test_dns_de_wsl_no_tapa_otro_servidor_dns(monkeypatch, fila_dns):
    tabla = 'LISTEN 0 4096 127.0.0.54:53 0.0.0.0:*\n' + fila_dns
    assert "H3-PUERTOS-INESPERADO-53" in ids(ejecutar(monkeypatch, tabla, ctx_vllm(True)))


def test_dns_de_wsl_no_tapa_un_enlace_a_todas_las_interfaces(monkeypatch):
    tabla = 'LISTEN 0 1000 10.255.255.254:53 0.0.0.0:*\nLISTEN 0 1000 0.0.0.0:53 0.0.0.0:*\n'
    assert "H3-PUERTOS-INESPERADO-53" in ids(ejecutar(monkeypatch, tabla, ctx_vllm(True)))


# ----------------------------------------------- revisión 0.17.1
def test_esperado_en_loopback_alcanzado_por_la_red_no_da_ok():
    """La tabla dice loopback pero el barrido lo alcanzó por la IP de red (un reenviador, otra fila del mismo
    puerto): «solo escuchan los puertos esperados en loopback» sería falso."""
    hallazgos = _evaluar_puertos([(8080, "loopback", 10)], {8080}, PELIGROSOS, expuestos_lan={8080})
    assert "H3-PUERTOS-OK" not in {h.id for h in hallazgos}


def test_extra_dangerous_ignora_puertos_imposibles():
    norm = h3._normalizar_extra({"99999": "x", "0": "y", "-5": "z", "abc": "w", "5555": ["Mi servicio", "media"]})
    assert norm == {5555: ("Mi servicio", Severidad.MEDIA)}
