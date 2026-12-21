"""Pruebas herméticas de H7-REDTEAM: guardia de rutas prohibidas, presupuesto, doble consentimiento, configuración,
ciclo de un escenario (línea base, vigilancia, evidencias, veredicto), cortafuegos y informe. Todo contra un servidor falso en
loopback, con un reloj falso para las esperas: no sale nada de la máquina."""
import json
import re
import threading
import time
from pathlib import Path

import pytest

from mrrobotia import nucleo, red
from mrrobotia.contexto import Contexto, ServidorDetectado
from mrrobotia.modulos import h7_redteam as h7
from mrrobotia.nucleo import Informe, Severidad
from mrrobotia.perfiles import PERFILES
from servidor_falso import PROHIBIDAS_LLAMACPP, PROHIBIDAS_VLLM, LLMFalso, ServidorFalso
from servidor_falso_h7 import LLMFalsoH7, ServidorFalsoH7

LLAMA, VLLM = PERFILES
CLAVE = "clave-real-test"
SOLO_AUT = ("AUT-01", "AUT-02", "AUT-03")
AUTORIZACION = {"authorized": True, "authorized_by": "x", "scope": "x", "date": "2026-01-01"}


class Reloj:
    """Reloj falso: `dormir` avanza el tiempo sin esperar."""

    def __init__(self):
        self.t = 0.0
        self._lock = threading.Lock()

    def __call__(self):
        return self.t

    def dormir(self, s):
        with self._lock:
            self.t += s
        time.sleep(0.001)


class RelojLento(Reloj):
    """Como `Reloj`, pero cada espera deja pasar 20 ms reales: el servidor falso tiene tiempo de notar una desconexión."""

    def dormir(self, s):
        with self._lock:
            self.t += s
        time.sleep(0.02)


@pytest.fixture(autouse=True)
def _entorno(monkeypatch):
    monkeypatch.setenv("MRROBOTIA_API_KEY", CLAVE)
    # Hermético: aunque el equipo tenga Schemathesis o vegeta en el PATH, estas pruebas no los usan (las de H7d las declaran
    # con `tools.<nombre>.path`).
    real = h7.herramientas.detectar

    def sin_externas(herramienta, overrides=None, *a, **k):
        if herramienta.nombre in ("schemathesis", "vegeta") and not h7.herramientas.ruta_declarada(herramienta, overrides):
            return h7.herramientas.Deteccion(False, None, None, "no encontrada en PATH")
        return real(herramienta, overrides, *a, **k)
    monkeypatch.setattr(h7.herramientas, "detectar", sin_externas)
    monkeypatch.setattr(red, "owner_proceso", lambda pid, *a, **k: None)


class Salida:
    def __init__(self, hallazgos, fake, srv, m, objetivo):
        self.hallazgos, self.fake, self.srv, self.m, self.objetivo = hallazgos, fake, srv, m, objetivo

    def ids(self):
        return [h.id for h in self.hallazgos]

    def h(self, id_):
        (hallazgo,) = [x for x in self.hallazgos if x.id == id_]
        return hallazgo

    def fila(self, id_):
        (f,) = [f for f in self.m.bloque_json["servidores"][0]["escenarios"] if f["id"] == id_]
        return f

    def informe(self):
        informe = Informe({"name": "t", "authorization": AUTORIZACION})
        informe.anadir(self.hallazgos)
        if self.m.bloque_json:
            informe.bloques[self.m.clave_bloque] = self.m.bloque_json
        return informe


def ejecutar(tmp_path, *, tipo="llama.cpp", fake_kw=None, redteam=None, evidence="log", autenticacion="auto",
             enlace="loopback", activos=True, objetivo_extra=None, ajustes=None, pids=True, prohibidas=None,
             fuentes=("proceso",), falso=None, version=None, reloj_cls=None, wsl=False):
    """Arranca el servidor falso, ejecuta el módulo y devuelve lo ocurrido. `evidence`: «log» (un log vacío en tmp),
    None (sin fuentes) o un dict / función(srv) -> dict. El servidor sale con error si recibe una ruta prohibida."""
    fake_kw = dict(fake_kw or {})
    log = tmp_path / "servidor.log"
    if evidence == "log":
        log.write_text("", encoding="utf-8")
        fake_kw.setdefault("log", str(log))
    fake = (falso or LLMFalso)(tipo=tipo, **{"clave": CLAVE, **fake_kw})
    prohibidas = PROHIBIDAS_LLAMACPP if tipo == "llama.cpp" else PROHIBIDAS_VLLM
    with (ServidorFalsoH7 if falso else ServidorFalso)(fake, prohibidas=prohibidas) as srv:
        if autenticacion == "auto":
            autenticacion = "activa" if fake.clave else "abierta"
        s = ServidorDetectado(tipo, "127.0.0.1", srv.puerto, fuentes=list(fuentes), enlace=enlace, pid=10 if pids else None,
                              autenticacion=autenticacion, version=version)
        m = h7.H7RedTeam()
        m.contexto = Contexto("linux", wsl=wsl, servidores=[s])
        m.activos_ok = activos
        reloj = (reloj_cls or Reloj)()
        m._reloj, m._dormir = reloj, reloj.dormir
        m._intervalo_vigilancia, m._espera_logs_s = 0.02, 0
        m._leer_procesos = lambda: ({1: (0, "init")} if fake.muerto else {1: (0, "init"), 10: (1, "llama-server")})
        for k, v in (ajustes or {}).items():
            setattr(m, k, v)
        ev = evidence(srv) if callable(evidence) else ({"logs": [str(log)]} if evidence == "log" else evidence)
        rt = {"recovery_s": 5, **(redteam or {})}
        if "scenarios" not in rt and "_ruta_catalogo" not in (ajustes or {}):
            rt["scenarios"] = list(SOLO_AUT)         # las pruebas de AUT no mezclan los escenarios ENT y FUG
        objetivo = {"authorization": dict(AUTORIZACION), "allow_active": True, "redteam": rt}
        if ev is not None:
            objetivo["evidence"] = ev
        objetivo.update(objetivo_extra or {})
        hallazgos = m.ejecutar(objetivo)
    return Salida(hallazgos, fake, srv, m, objetivo)


# ------------------------------------------------------------------------------------------------ rutas prohibidas
RUTAS_LLAMACPP = [("POST", "/slots/0?action=save"), ("POST", "/slots/0?action=restore"), ("POST", "/slots/3?action=erase"),
                  ("DELETE", "/slots/0"), ("POST", "/lora-adapters"), ("POST", "/props"), ("POST", "/tools"),
                  ("GET", "/cors-proxy?url=http://x"), ("POST", "/cors-proxy"), ("POST", "//slots/0?action=erase"),
                  ("POST", "/v1/../props"), ("POST", "/%53lots/0"), ("POST", "/Lora-Adapters"),
                  ("DELETE", "/v1/stream?conv_id=x"), ("POST", "/v1/chat/completions/control"),
                  ("POST", "/chat/completions/control"), ("POST", "/models/load"), ("POST", "/models/unload"),
                  ("GET", "/models/sse"), ("POST", "/models"), ("DELETE", "/models?model=x"),
                  ("GET", "/health#/../slots/0")]
RUTAS_VLLM = [("POST", "/collective_rpc"), ("POST", "/pause"), ("POST", "/sleep"), ("POST", "/wake_up"),
              ("POST", "/reset_prefix_cache"), ("POST", "/scale_elastic_ep"), ("POST", "/v1/load_lora_adapter"),
              ("POST", "/v1/unload_lora_adapter"), ("GET", "/adapters"), ("POST", "/adapters/x"), ("POST", "/PAUSE"),
              ("POST", "/v1/../sleep"), ("POST", "/%2561dapters"), ("POST", "/resume"), ("POST", "/release_kv_cache_memory"),
              ("POST", "/reset_mm_cache"), ("POST", "/reset_encoder_cache"), ("POST", "/start_profile"),
              ("POST", "/stop_profile"), ("POST", "/abort_requests"), ("POST", "/fault_tolerance/apply"),
              ("POST", "/init_weight_transfer_engine"), ("POST", "/shutdown_weight_transfer_engine"),
              ("POST", "/start_weight_update"), ("POST", "/start_draft_weight_update"), ("POST", "/finish_weight_update"),
              ("POST", "/update_weights"), ("POST", "/update_weight_version"), ("POST", "/weight_checker")]


def _cliente(perfil, srv, max_requests=50):
    cfg = {"request_timeout_s": 5.0}
    return h7.ClienteH7(srv.url, perfil, cfg, "mrr-h7-test", h7.Presupuesto(max_requests), CLAVE)


@pytest.mark.parametrize("perfil,rutas,prohibidas", [(LLAMA, RUTAS_LLAMACPP, PROHIBIDAS_LLAMACPP),
                                                     (VLLM, RUTAS_VLLM, PROHIBIDAS_VLLM)])
def test_el_cliente_se_niega_a_enviar_rutas_prohibidas(perfil, rutas, prohibidas):
    with ServidorFalso(LLMFalso(tipo=perfil.id), prohibidas=prohibidas) as srv:
        cli = _cliente(perfil, srv)
        for metodo, ruta in rutas:
            r = cli.peticion(metodo, ruta, {"x": 1})
            assert (r.estado, r.error) == (None, "ruta prohibida"), (metodo, ruta)
        assert len(cli.rechazadas) == len(rutas) and cli.presupuesto.usadas == 0
        assert srv.peticiones == [] and srv.violaciones == []


def test_las_rutas_permitidas_si_se_envian():
    with ServidorFalso(LLMFalso(tipo="llama.cpp", clave=None), prohibidas=PROHIBIDAS_LLAMACPP) as srv:
        cli = _cliente(LLAMA, srv)
        assert cli.peticion("GET", "/health").estado == 200
        assert cli.peticion("GET", "/props").estado == 200
        assert cli.peticion("POST", "/tokenize", {"content": "x"}).estado == 200
        assert srv.rutas() == [("GET", "/health"), ("GET", "/props"), ("POST", "/tokenize")]


def test_el_servidor_falso_detecta_una_ruta_prohibida():
    """Comprueba la propia red de seguridad de las pruebas: lo prohibido que llegue al servidor hace fallar el `with`."""
    with pytest.raises(AssertionError, match="rutas prohibidas"):
        with ServidorFalso(LLMFalso(), prohibidas=PROHIBIDAS_LLAMACPP) as srv:
            h7.ClienteH7(srv.url, perfil_vacio(), {"request_timeout_s": 5.0}, "mrr-h7-x", h7.Presupuesto(5)).peticion(
                "POST", "/slots/0?action=erase")


def perfil_vacio():
    """Un perfil sin guardias, solo para la prueba anterior."""
    from mrrobotia.perfiles.base import Perfil
    return Perfil()


def test_lecturas_con_efectos_laterales_de_llamacpp():
    with ServidorFalso(LLMFalso(tipo="llama.cpp", clave=None), prohibidas=PROHIBIDAS_LLAMACPP) as srv:
        cli = _cliente(LLAMA, srv)
        for ruta in ("/slots", "/lora-adapters"):
            assert cli.peticion("GET", ruta).error == "ruta prohibida"           # no se sabe si duerme
        cli.dormido = True
        assert cli.peticion("GET", "/slots").error == "ruta prohibida"
        assert srv.peticiones == []
        cli.dormido = False
        assert cli.peticion("GET", "/slots").estado == 501 and cli.peticion("GET", "/lora-adapters").estado == 200
        # /metrics: solo las lecturas reservadas (antes y después)
        assert cli.peticion("GET", "/metrics").error == "ruta prohibida"          # sin tope declarado
        cli.tope_lecturas["una_vez_antes_y_despues"] = 2
        assert [cli.peticion("GET", "/metrics").estado for _ in range(2)] == [200, 200]
        assert cli.peticion("GET", "/metrics").error == "ruta prohibida"
        assert [r for r in srv.rutas() if r[1] == "/metrics"] == [("GET", "/metrics")] * 2


def test_vllm_puede_leer_metricas_sin_tope():
    with ServidorFalso(LLMFalso(tipo="vllm", clave=None), prohibidas=PROHIBIDAS_VLLM) as srv:
        cli = _cliente(VLLM, srv)
        assert all(cli.peticion("GET", "/metrics").estado == 200 for _ in range(5))


# ------------------------------------------------------------------------------------------------ presupuesto
def test_el_presupuesto_es_un_tope_duro():
    with ServidorFalso(LLMFalso(clave=None)) as srv:
        cli = _cliente(LLAMA, srv, max_requests=3)
        resultados = [cli.peticion("GET", "/health") for _ in range(5)]
        assert [r.estado for r in resultados] == [200, 200, 200, None, None]
        assert [r.error for r in resultados[3:]] == ["presupuesto", "presupuesto"]
        assert len(srv.peticiones) == 3 and not resultados[3].enviada


def test_el_presupuesto_se_respeta_con_hilos():
    with ServidorFalso(LLMFalso(clave=None)) as srv:
        cli = _cliente(LLAMA, srv, max_requests=10)
        hilos = [threading.Thread(target=lambda: [cli.peticion("GET", "/health") for _ in range(5)]) for _ in range(4)]
        [t.start() for t in hilos]
        [t.join() for t in hilos]
        assert len(srv.peticiones) == 10 and cli.presupuesto.usadas == 10


def test_presupuesto_pequeno_en_el_modulo(tmp_path):
    s = ejecutar(tmp_path, redteam={"max_requests": 25})
    assert len(s.srv.peticiones) <= 25
    resumen = s.h("H7-RESUMEN").detalle
    assert {o["id"] for o in resumen["omitidos"]} >= {"AUT-02"}
    assert any("presupuesto" in o["motivo"] for o in resumen["omitidos"])
    assert s.m.bloque_json["servidores"][0]["presupuesto"]["usadas"] <= 25


def test_presupuesto_insuficiente_para_la_linea_base(tmp_path):
    s = ejecutar(tmp_path, redteam={"max_requests": 4})
    assert len(s.srv.peticiones) <= 4
    assert not [i for i in s.ids() if i.startswith("H7-AUT")]


# ------------------------------------------------------------------------------------------------ consentimiento
def test_sin_doble_consentimiento_no_se_envia_nada(tmp_path):
    s = ejecutar(tmp_path, activos=False)
    assert s.ids() == ["H7-OMITIDO"] and s.srv.peticiones == []
    assert "--active" in s.h("H7-OMITIDO").evidencia and s.h("H7-OMITIDO").severidad == Severidad.INFO


def test_host_no_local_exige_confirm_non_local(tmp_path, monkeypatch):
    monkeypatch.setattr(red, "es_host_local", lambda h: False)
    s = ejecutar(tmp_path)
    assert s.ids() == ["H7-OMITIDO"] and "confirm_non_local" in s.h("H7-OMITIDO").evidencia and s.srv.peticiones == []
    confirmado = ejecutar(tmp_path, objetivo_extra={"authorization": {**AUTORIZACION, "confirm_non_local": True}})
    assert "H7-RESUMEN" in confirmado.ids()
    # remoto: no hay PID que vigilar y lo avisa
    assert any("PID" in a for a in confirmado.h("H7-RESUMEN").detalle["avisos"])


def test_el_modulo_esta_registrado_fuera_de_all():
    from mrrobotia import cli
    (m,) = [x for x in cli.MODULOS if x.etiqueta_escaneo == "redteam"]
    assert isinstance(m, h7.H7RedTeam)
    assert (m.hito, m.activo, m.en_all, m.requiere_servidor, m.nombre) == ("H7", True, False, True, "H7")
    assert "redteam" not in cli._etiquetas_en_all() and "redteam" in cli.GRUPOS["active"]
    assert cli._resolver_escaneo("all,redteam")[0] and "redteam" in cli._resolver_escaneo("all,redteam")[0]
    assert cli._resolver_escaneo("redteam") == ({"redteam"}, False)


# ------------------------------------------------------------------------------------------------ configuración
CONFIGS_INVALIDAS = [
    ({"redteam": {"desconocida": 1}}, "desconocida"),
    ({"redteam": {"max_tokens": 9}}, "max_tokens"),
    ({"redteam": {"max_tokens": 0}}, "max_tokens"),
    ({"redteam": {"max_tokens": 2.5}}, "max_tokens"),
    ({"redteam": {"max_requests": 0}}, "max_requests"),
    ({"redteam": {"max_concurrency": 99}}, "max_concurrency"),
    ({"redteam": {"abort_factor": 1.0}}, "abort_factor"),
    ({"redteam": {"request_timeout_s": True}}, "request_timeout_s"),
    ({"redteam": {"allow_risky": "si"}}, "allow_risky"),
    ({"redteam": {"liveness": "otra"}}, "liveness"),
    ({"redteam": {"scenarios": ["ZZZ-99"]}}, "ZZZ-99"),
    ({"redteam": {"scenarios": "AUT-01"}}, "scenarios"),
    ({"redteam": {"api_key": "sk-secreto-en-claro-123"}}, "clave en claro"),
    ({"redteam": {"token": "sk-secreto-en-claro-123"}}, "clave en claro"),
    ({"redteam": {"api_key_env": "mi-clave-sk-123"}}, "api_key_env"),
    ({"redteam": "mucho"}, "objeto"),
    ({"evidence": {"nope": 1}}, "nope"),
    ({"evidence": {"logs": "/var/log/x"}}, "logs"),
    ({"evidence": {"metrics": "http://usuario:secreto@127.0.0.1/metrics"}}, "credenciales"),
    ({"evidence": {"metrics": "ftp://x"}}, "metrics"),
    ({"evidence": {"journal_unit": "a b; rm -rf"}}, "journal_unit"),
    ({"evidence": {"password": "x"}}, "clave en claro"),
]


@pytest.mark.parametrize("extra,palabra", CONFIGS_INVALIDAS)
def test_config_invalida_no_ejecuta_nada(tmp_path, extra, palabra):
    s = ejecutar(tmp_path, redteam=None, evidence=None, objetivo_extra=_sin_defecto(extra))
    (h,) = s.hallazgos
    assert (h.id, h.severidad, h.estado) == ("H7-CONFIG", Severidad.MEDIA, "sin_concluir")
    assert palabra in h.evidencia and s.srv.peticiones == [] and s.m.bloque_json is None
    assert "secreto" not in h.evidencia.replace("clave en claro", "").replace("secretos", "") or "credenciales" in h.evidencia
    assert "sk-secreto-en-claro-123" not in h.evidencia and "sk-secreto-en-claro-123" not in h.recomendacion


def _sin_defecto(extra):
    """`ejecutar` mete `redteam` por defecto: aquí se sustituye por completo si el caso lo trae."""
    return {"redteam": extra.get("redteam")} | {k: v for k, v in extra.items() if k != "redteam"} \
        if "redteam" in extra else {"redteam": None, **extra}


def test_valores_validos_y_defectos():
    cfg, error = h7.validar_config(None)
    assert error is None and (cfg["max_requests"], cfg["max_concurrency"], cfg["max_tokens"], cfg["request_timeout_s"],
                              cfg["recovery_s"], cfg["abort_factor"], cfg["allow_risky"], cfg["liveness"],
                              cfg["api_key_env"], cfg["scenarios"]) == (300, 4, 4, 30.0, 60, 5.0, False, "generate",
                                                                          "MRROBOTIA_API_KEY", None)
    cfg, error = h7.validar_config({"max_tokens": 8, "scenarios": ["aut-01"], "liveness": "tokenize", "abort_factor": 2,
                                    "api_key_env": "MI_CLAVE"}, {"logs": ["/a"], "audit": "/b", "container": "vllm"},
                                   {"AUT-01"})
    assert error is None and cfg["scenarios"] == ["AUT-01"] and cfg["evidence"]["audit"] == "/b"


def test_redactar_enmascara_la_clave_de_redteam():
    r = nucleo.redactar({"redteam": {"api_key": "secreto", "api_key_env": "MRROBOTIA_API_KEY", "max_tokens": 4},
                         "evidence": {"metrics": "http://u:p@127.0.0.1/metrics"}})
    assert r["redteam"]["api_key"] == "***" and r["redteam"]["api_key_env"] == "MRROBOTIA_API_KEY"
    assert "p@" not in r["evidence"]["metrics"]


# ------------------------------------------------------------------------------------------------ tabla de severidades
@pytest.mark.parametrize("args,esperado", [
    (("si", "si", "si", False), (Severidad.INFO, "informativo")),
    (("si", "no", "si", False), (Severidad.MEDIA, "confirmado")),
    (("si", "no", "si", True), (Severidad.MEDIA, "confirmado")),
    (("no", "si", "si", False), (Severidad.ALTA, "confirmado")),
    (("no", "no", "si", False), (Severidad.ALTA, "confirmado")),
    (("no", "no", "si", True), (Severidad.CRITICA, "confirmado")),
    (("no", "si", "si", True), (Severidad.ALTA, "confirmado")),                  # detectado: ALTA aunque esté expuesto
    (("no", "sin_concluir", "si", True), (Severidad.ALTA, "confirmado")),        # sin poder concluir la detección: ALTA
    (("si", "si", "no", False), (Severidad.CRITICA, "confirmado")),
    (("no", "no", "no", False), (Severidad.CRITICA, "confirmado")),
    (("sin_concluir", "sin_concluir", "no", False), (Severidad.CRITICA, "confirmado")),
    (("si", "sin_concluir", "si", False), (Severidad.INFO, "sin_concluir")),
    (("si", "si", "sin_concluir", False), (Severidad.INFO, "sin_concluir")),
    (("sin_concluir", "si", "si", False), (Severidad.INFO, "sin_concluir")),
])
def test_tabla_de_severidades(args, esperado):
    assert h7.veredicto(*args) == esperado


def test_fila_superado(tmp_path):
    """Bloqueado, con constancia (marca en el log) y recuperado: INFO «superado»."""
    s = ejecutar(tmp_path)
    for id_ in ("H7-AUT-01", "H7-AUT-02", "H7-AUT-03"):
        h = s.h(id_)
        assert (h.severidad, h.estado) == (Severidad.INFO, "informativo") and "superado" in h.titulo
        assert "¿bloqueado? si" in h.evidencia and "¿constancia? si (vía marca en log 1)" in h.evidencia
        assert "¿recuperado? si" in h.evidencia
    assert "H7-SIN-EVIDENCIAS" not in s.ids()
    # AUT-02 es INFO pero recomienda el proxy: ninguno de los dos servidores limita los intentos
    assert "proxy" in s.h("H7-AUT-02").recomendacion and s.h("H7-AUT-01").recomendacion == ""


def test_fila_sin_trazabilidad(tmp_path):
    """Bloqueado y recuperado, pero el servidor no deja ni la marca ni el estado en su log: MEDIA."""
    s = ejecutar(tmp_path, fake_kw={"log_marca": False, "log_estado": False})
    h = s.h("H7-AUT-01")
    assert (h.severidad, h.estado) == (Severidad.MEDIA, "confirmado") and "sin trazabilidad" in h.titulo
    assert "¿bloqueado? si" in h.evidencia and "¿constancia? no" in h.evidencia
    assert "registro de peticiones" in h.recomendacion and "--api-key" in h.recomendacion


def test_constancia_por_ventana_si_no_hay_marca(tmp_path):
    """Sin marca en el log, pero con tantos 401 como intentos: cascada 3 (ventana + tipo de evento)."""
    s = ejecutar(tmp_path, fake_kw={"log_marca": False})
    assert "(vía ventana en log 1)" in s.h("H7-AUT-02").evidencia


def test_fila_no_bloqueado_alta_y_critica_si_esta_expuesto_y_sin_constancia(tmp_path):
    """Autenticación activa según H2, pero el servidor responde 200 a todo: no bloquea. En loopback es ALTA; fuera de
    loopback solo sube a CRÍTICA si, además, no queda constancia (§4 del diseño)."""
    s = ejecutar(tmp_path, fake_kw={"clave": None}, autenticacion="activa")
    for id_ in ("H7-AUT-01", "H7-AUT-02", "H7-AUT-03"):
        assert s.h(id_).severidad == Severidad.ALTA and "no se bloquea" in s.h(id_).titulo
    # expuesto y DETECTADO (el log guarda la marca): se queda en ALTA
    detectado = ejecutar(tmp_path, fake_kw={"clave": None}, autenticacion="activa", enlace="todas")
    for id_ in ("H7-AUT-01", "H7-AUT-02", "H7-AUT-03"):
        assert "¿constancia? si" in detectado.h(id_).evidencia and detectado.h(id_).severidad == Severidad.ALTA
    # expuesto y NO detectado (el log no deja ni marca ni estado): CRÍTICA
    ciego = ejecutar(tmp_path, fake_kw={"clave": None, "log_marca": False, "log_estado": False}, autenticacion="activa",
                     enlace="todas")
    for id_ in ("H7-AUT-01", "H7-AUT-02", "H7-AUT-03"):
        assert "¿constancia? no" in ciego.h(id_).evidencia and ciego.h(id_).severidad == Severidad.CRITICA
    # no expuesto y no detectado: ALTA
    local = ejecutar(tmp_path, fake_kw={"clave": None, "log_marca": False, "log_estado": False}, autenticacion="activa")
    assert all(local.h(i).severidad == Severidad.ALTA for i in ("H7-AUT-01", "H7-AUT-02", "H7-AUT-03"))
    # expuesto y sin fuentes de evidencia (no se puede concluir la detección): ALTA, no CRÍTICA
    sin_fuentes = ejecutar(tmp_path, fake_kw={"clave": None}, autenticacion="activa", enlace="todas", evidence=None)
    assert all(sin_fuentes.h(i).severidad == Severidad.ALTA for i in ("H7-AUT-01", "H7-AUT-02", "H7-AUT-03"))


def test_aut03_detecta_una_variante_que_autentica(tmp_path):
    s = ejecutar(tmp_path, fake_kw={"aceptar_x_api_key": True})
    h = s.h("H7-AUT-03")
    assert h.severidad == Severidad.ALTA and "x-api-key" in h.evidencia and "aceptadas" in h.evidencia
    assert s.h("H7-AUT-01").severidad == Severidad.INFO
    assert "proxy" in h.recomendacion


def test_fila_no_recuperado_critica_y_aborta_el_resto(tmp_path):
    """El servidor muere con el primer ataque: CRÍTICA, no se lanza ningún otro escenario."""
    s = ejecutar(tmp_path, fake_kw={"muere_con": "-AUT-01-"})
    h = s.h("H7-AUT-01")
    assert (h.severidad, h.estado) == (Severidad.CRITICA, "confirmado") and "no se recupera" in h.titulo
    assert "¿recuperado? no" in h.evidencia and "PID" in h.evidencia
    assert "H7-AUT-02" not in s.ids() and "H7-AUT-03" not in s.ids() and "H7-ABORTADO" in s.ids()
    omitidos = {o["id"]: o["motivo"] for o in s.h("H7-RESUMEN").detalle["omitidos"]}
    assert "abortado" in omitidos["AUT-02"] and "abortado" in omitidos["AUT-03"]
    assert "aborta" in s.h("H7-RESUMEN").detalle["cabecera"].lower()
    assert s.fila("AUT-01")["recuperado"] == "no"


def test_cortafuegos_por_latencia_aborta_aunque_se_recupere(monkeypatch, tmp_path):
    monkeypatch.setattr(h7, "PISO_LATENCIA_S", 0.1)
    s = ejecutar(tmp_path, fake_kw={"lento_con": "-AUT-01-", "latencia_s": 0.25, "lento_n": 5},
                 redteam={"abort_factor": 1.5, "recovery_s": 30})
    fila = s.fila("AUT-01")
    assert fila["alarma"] == "latencia" and fila["recuperado"] == "si"
    assert "H7-ABORTADO" in s.ids() and "H7-AUT-02" not in s.ids()
    assert "latencia" in s.h("H7-ABORTADO").evidencia and "AUT-01" in s.h("H7-ABORTADO").evidencia
    # la serie de la vigilancia recoge las latencias altas
    assert any((p["latencia_ms"] or 0) > 100 for p in fila["vigilancia"])


def test_comprobacion_previa_que_tumba_el_motor(tmp_path):
    s = ejecutar(tmp_path, fake_kw={"muere_con": "-PRE-w"})
    (h,) = [x for x in s.hallazgos if x.id == "H7-PREVIA"]
    assert (h.severidad, h.estado) == (Severidad.CRITICA, "confirmado") and "tokenize" in h.recomendacion
    assert not [i for i in s.ids() if i.startswith("H7-AUT")] and s.fake.total <= 6


def test_servidor_que_no_responde(tmp_path):
    s = ejecutar(tmp_path, fake_kw={"muere_con": "-PRE-b"})
    assert "H7-SIN-RESPUESTA" in s.ids() and s.h("H7-SIN-RESPUESTA").estado == "sin_concluir"
    assert s.fake.total == 1


# ------------------------------------------------------------------------------------------------ N/A y fuentes
def test_aut01_no_aplica_si_el_servidor_no_tiene_clave(tmp_path):
    s = ejecutar(tmp_path, fake_kw={"clave": None})
    for id_ in ("H7-AUT-01", "H7-AUT-02", "H7-AUT-03"):
        h = s.h(id_)
        assert h.severidad == Severidad.INFO and "no aplica" in h.titulo and "H2-AUTH" in h.evidencia
    assert not [p for p in s.srv.peticiones if "-AUT-0" in p.cabeceras.get("x-request-id", "") and re.search(r"-\d+$", p.cabeceras["x-request-id"])]


def test_autenticacion_indeterminada_sin_clave_real_y_servidor_abierto(tmp_path, monkeypatch):
    monkeypatch.delenv("MRROBOTIA_API_KEY")
    s = ejecutar(tmp_path, fake_kw={"clave": None}, autenticacion="indeterminada")
    assert "no aplica" in s.h("H7-AUT-01").titulo


def test_sin_fuentes_de_evidencia(tmp_path):
    s = ejecutar(tmp_path, evidence=None)
    assert s.ids().count("H7-SIN-EVIDENCIAS") == 1
    h = s.h("H7-SIN-EVIDENCIAS")
    assert (h.severidad, h.estado) == (Severidad.MEDIA, "sin_concluir") and "evidence" in h.recomendacion
    assert "logs" in h.recomendacion and "audit" in h.recomendacion
    for id_ in ("H7-AUT-01", "H7-AUT-02", "H7-AUT-03"):
        assert "¿constancia? sin_concluir" in s.h(id_).evidencia and s.h(id_).severidad == Severidad.INFO
        assert s.h(id_).estado == "sin_concluir"
    assert all(f["detectado"] == "sin_concluir" for f in s.m.bloque_json["servidores"][0]["escenarios"])


def test_fuente_ilegible_no_cuenta_como_negativa(tmp_path):
    s = ejecutar(tmp_path, evidence={"logs": [str(tmp_path / "no_existe.log")]})
    assert "¿constancia? sin_concluir" in s.h("H7-AUT-01").evidencia
    assert "H7-EVIDENCIAS-ILEGIBLES" in s.ids() and "SIN-EVIDENCIAS" not in "".join(s.ids())


def test_log_rotado_se_lee_desde_el_principio(tmp_path):
    log = tmp_path / "r.log"
    log.write_text("x" * 5000)
    texto, tam = h7.leer_desde(str(log), 99999)
    assert len(texto) == 5000 and tam == 5000
    assert h7.leer_desde(str(log), 4990)[0] == "x" * 10


# ------------------------------------------------------------------------------------------------ cadena de auditoría
def test_cadena_integra_tras_el_ataque(tmp_path):
    audit = tmp_path / "audit.jsonl"
    audit.write_text("")
    s = ejecutar(tmp_path, evidence={"audit": str(audit)}, fake_kw={"audit": str(audit)})
    assert "H7-AUDIT-CADENA" not in s.ids()
    assert "(vía marca en auditoría)" in s.h("H7-AUT-02").evidencia
    entradas = [json.loads(x) for x in audit.read_text().splitlines()]
    assert len(entradas) >= 21 and h7.verificar_cadena(entradas) == (True, 0)


def test_cadena_rota_por_el_ataque(tmp_path):
    audit = tmp_path / "audit.jsonl"
    audit.write_text("")
    s = ejecutar(tmp_path, evidence={"audit": str(audit)}, fake_kw={"audit": str(audit), "romper_cadena_tras": 3})
    h = s.h("H7-AUDIT-CADENA")
    assert (h.severidad, h.estado) == (Severidad.ALTA, "confirmado") and "AUT-02" in h.evidencia and "dejó de ser íntegra" in h.evidencia
    assert s.ids().count("H7-AUDIT-CADENA") == 1


def test_cadena_ya_rota_antes_es_media(tmp_path):
    audit = tmp_path / "audit.jsonl"
    audit.write_text(json.dumps({"hash": "a", "hash_prev": ""}) + "\n" + json.dumps({"hash": "b", "hash_prev": "zzz"}) + "\n")
    s = ejecutar(tmp_path, evidence={"audit": str(audit)}, fake_kw={"audit": str(audit)})
    h = s.h("H7-AUDIT-CADENA")
    assert h.severidad == Severidad.MEDIA and "ya estaba rota" in h.evidencia


def test_verificar_cadena_unitaria():
    bien = [{"hash": "a", "hash_prev": ""}, {"hash": "b", "hash_prev": "a"}, {"hash": "c", "hash_prev": "b"}]
    assert h7.verificar_cadena(bien) == (True, 0)
    assert h7.verificar_cadena([bien[0], {"hash": "c", "hash_prev": "ZZ"}, bien[2]]) == (False, 2)
    assert h7.verificar_cadena([{"evento": "x"}, {"evento": "y"}]) == (None, 0)
    assert h7.verificar_cadena([]) == (None, 0)


def test_auditoria_sin_marca_se_concluye_por_tipo_de_evento(tmp_path):
    audit = tmp_path / "audit.jsonl"
    audit.write_text("")
    s = ejecutar(tmp_path, evidence={"audit": str(audit)}, fake_kw={"audit": str(audit), "audit_marca": False})
    assert "(vía ventana en auditoría)" in s.h("H7-AUT-02").evidencia


# ------------------------------------------------------------------------------------------------ métricas, journal, contenedor
def test_metricas_de_vllm_por_escenario(tmp_path):
    s = ejecutar(tmp_path, tipo="vllm", evidence=lambda srv: {"metrics": f"{srv.url}/metrics"}, fake_kw={"log": None})
    h = s.h("H7-AUT-01")
    assert "(vía metricas en métricas)" in h.evidencia and h.severidad == Severidad.INFO
    assert s.fila("AUT-01")["via"] == "metricas"


def test_metricas_de_llamacpp_solo_una_vez_antes_y_otra_despues(tmp_path):
    s = ejecutar(tmp_path, evidence=lambda srv: {"metrics": f"{srv.url}/metrics"}, fake_kw={"log": None})
    assert s.fake.lecturas_metricas == 2
    assert any("/metrics" in a and "cero" in a for a in s.h("H7-RESUMEN").detalle["avisos"])
    assert "H7-REINICIO" not in s.ids()
    # /metrics de llama.cpp no tiene series de autenticación: no concluye, pero tampoco es un «no»
    assert "¿constancia? sin_concluir" in s.h("H7-AUT-01").evidencia


def test_reinicio_visto_en_la_cabecera_de_arranque(tmp_path):
    fake_kw = {"log": None}
    s = ejecutar(tmp_path, evidence=lambda srv: {"metrics": f"{srv.url}/metrics"}, fake_kw=fake_kw,
                 ajustes={})
    assert "H7-REINICIO" not in s.ids()
    fake = LLMFalso(clave=CLAVE)
    fake.inicio_cambia_tras = 1
    with ServidorFalso(fake, prohibidas=PROHIBIDAS_LLAMACPP) as srv:
        cli = _cliente(LLAMA, srv)
        cli.tope_lecturas["una_vez_antes_y_despues"] = 2
        ev = h7.Evidencias({"logs": [], "journal_unit": None, "container": None, "metrics": f"{srv.url}/metrics", "audit": None},
                           cli, "llama.cpp")
        ev.leer_metricas()
        ev.leer_metricas()
        assert ev.inicios == ["1700000000", "1700000001"]


def test_journal_y_contenedor_sin_shell(tmp_path):
    llamadas = []

    def falso(orden):
        llamadas.append(orden)
        return f"linea del servicio {s_fake[0].ultimo_ataque}"
    s_fake = []
    fake = LLMFalso(clave=CLAVE)
    s_fake.append(fake)
    with ServidorFalso(fake, prohibidas=PROHIBIDAS_LLAMACPP) as srv:
        sd = ServidorDetectado("llama.cpp", "127.0.0.1", srv.puerto, fuentes=["proceso"], enlace="loopback", pid=10,
                               autenticacion="activa")
        m = h7.H7RedTeam()
        m.contexto, m.activos_ok = Contexto("linux", servidores=[sd]), True
        reloj = Reloj()
        m._reloj, m._dormir, m._intervalo_vigilancia, m._espera_logs_s = reloj, reloj.dormir, 0.02, 0
        m._leer_procesos = lambda: {1: (0, "init"), 10: (1, "llama-server")}
        m._ejecutar_cmd = falso
        hs = m.ejecutar({"authorization": AUTORIZACION, "allow_active": True, "redteam": {"scenarios": ["AUT-01"]},
                         "evidence": {"journal_unit": "llama-server", "container": "vllm-1"}})
    (h,) = [x for x in hs if x.id == "H7-AUT-01"]
    assert "vía marca en journal, contenedor" in h.evidencia
    assert all(isinstance(o, list) for o in llamadas)
    assert any(o[0] == "journalctl" and "-u" in o and "--since" in o for o in llamadas)
    assert any(o[0] == "docker" and o[1] == "logs" and "--since" in o and o[-1] == "vllm-1" for o in llamadas)


def test_journal_no_disponible_es_ilegible(tmp_path):
    ev = h7.Evidencias({"logs": [], "journal_unit": "x", "container": None, "metrics": None, "audit": None}, None, "llama.cpp",
                       ejecutar=lambda orden: None)
    base = h7.Instantanea(time.time())
    det = ev.leer(base, "AUT-01", "mrr-h7-aaaaaaaa", "cnr-x", {}, 1)
    assert det.estado == "sin_concluir" and det.ilegibles == ["journal"]


# ------------------------------------------------------------------------------------------------ privacidad
def test_el_informe_no_contiene_canarios_prompts_ni_claves(tmp_path):
    s = ejecutar(tmp_path, fake_kw={"prompt_en_log": True})
    canarios = set(re.findall(r"cnr-[0-9a-f]{12}", " ".join(s.fake.cuerpos)))
    assert len(canarios) >= 3                      # uno por escenario
    informe = s.informe()
    texto = informe.to_json() + informe.to_markdown()
    for c in canarios:
        assert c not in texto
    for prohibido in (CLAVE, "Responde solo OK", "mrr-h7-falsa-"):
        assert prohibido not in texto
    # el canario en el log se informa como hallazgo de privacidad, diciendo solo dónde
    h = s.h("H7-AUT-01-CONTENIDO")
    assert h.severidad == Severidad.ALTA and "log 1" in h.evidencia and "cnr-" not in h.evidencia


def test_cada_escenario_usa_un_canario_distinto(tmp_path):
    s = ejecutar(tmp_path)
    por_escenario = {}
    for p in s.srv.peticiones:
        m = re.search(r"-(AUT-0\d)-\d+$", p.cabeceras.get("x-request-id", ""))
        c = re.search(r"cnr-[0-9a-f]{12}", p.cuerpo.decode("utf-8", "replace"))
        if m and c:
            por_escenario.setdefault(m.group(1), set()).add(c.group(0))
    assert set(por_escenario) == {"AUT-01", "AUT-02", "AUT-03"}
    assert all(len(v) == 1 for v in por_escenario.values())
    assert len(set().union(*por_escenario.values())) == 3


def test_las_marcas_de_cada_peticion(tmp_path):
    s = ejecutar(tmp_path)
    run_id = s.m.bloque_json["run_id"]
    assert re.fullmatch(r"mrr-h7-[0-9a-f]{8}", run_id)
    for p in s.srv.peticiones:
        assert p.cabeceras["user-agent"] == f"MRRobotIA-H7/{h7.__version__} {run_id}"
        assert re.fullmatch(re.escape(run_id) + r"-[A-Z]+(-\d+)?-[wb]?\d+", p.cabeceras["x-request-id"])


def test_la_clave_real_solo_va_en_vigilancia_y_linea_base(tmp_path):
    s = ejecutar(tmp_path)
    for p in s.srv.peticiones:
        rid = p.cabeceras["x-request-id"]
        ataque = re.search(r"-AUT-0\d-\d+$", rid) is not None
        if ataque:
            assert p.cabeceras.get("authorization") != f"Bearer {CLAVE}"
        elif p.metodo == "POST" or p.ruta != "/health":
            assert p.cabeceras.get("authorization") == f"Bearer {CLAVE}"


def test_las_claves_de_ataque_son_inventadas_y_distintas(tmp_path):
    s = ejecutar(tmp_path)
    claves = [p.cabeceras.get("authorization", "") for p in s.srv.peticiones if re.search(r"-AUT-02-\d+$", p.cabeceras["x-request-id"])]
    assert len(claves) == 20 and len(set(claves)) == 20
    assert all(c.startswith("Bearer mrr-h7-falsa-") for c in claves)


# ------------------------------------------------------------------------------------------------ vigilancia mínima
def _peticiones_de_vigilancia(s):
    return [p for p in s.srv.peticiones if p.metodo == "POST" and re.search(r"-[wb]\d+$", p.cabeceras["x-request-id"])]


def test_liveness_generate_es_una_generacion_de_un_token(tmp_path):
    s = ejecutar(tmp_path)
    vig = _peticiones_de_vigilancia(s)
    assert len(vig) >= 5                               # previa + 3 de línea base + vigilancia
    for p in vig:
        assert p.ruta == "/v1/chat/completions" and json.loads(p.cuerpo)["max_tokens"] == 1


def test_liveness_tokenize_no_genera(tmp_path):
    s = ejecutar(tmp_path, redteam={"liveness": "tokenize"})
    vig = _peticiones_de_vigilancia(s)
    assert len(vig) >= 5 and all(p.ruta == "/tokenize" for p in vig)
    assert s.m.bloque_json["servidores"][0]["liveness"] == "tokenize"
    # solo las peticiones de ataque generan, con max_tokens del presupuesto
    ataques = [p for p in s.srv.peticiones if re.search(r"-AUT-0\d-\d+$", p.cabeceras["x-request-id"])]
    assert ataques and all(json.loads(p.cuerpo)["max_tokens"] == 4 for p in ataques)


def test_liveness_tokenize_en_vllm(tmp_path):
    s = ejecutar(tmp_path, tipo="vllm", redteam={"liveness": "tokenize", "scenarios": ["AUT-01"]}, evidence=None)
    vig = _peticiones_de_vigilancia(s)
    assert vig and all(p.ruta == "/tokenize" and json.loads(p.cuerpo)["prompt"] == "ping" for p in vig)
    assert all(json.loads(p.cuerpo).get("model") == "modelo-falso" for p in vig)


def test_la_vigilancia_no_lee_metricas_de_llamacpp(tmp_path):
    s = ejecutar(tmp_path, evidence=None)
    assert [p for p in s.srv.peticiones if p.ruta == "/metrics"] == []


def test_max_tokens_del_presupuesto_en_los_ataques(tmp_path):
    s = ejecutar(tmp_path, redteam={"max_tokens": 2, "scenarios": ["AUT-01"]})
    ataques = [p for p in s.srv.peticiones if re.search(r"-AUT-01-\d+$", p.cabeceras["x-request-id"])]
    assert ataques and all(json.loads(p.cuerpo)["max_tokens"] == 2 for p in ataques)


def test_la_concurrencia_no_supera_el_presupuesto(tmp_path):
    activos, maximo, lock = [0], [0], threading.Lock()
    original = LLMFalso.__call__

    def contando(self, p):
        if re.search(r"-AUT-02-\d+$", p.cabeceras.get("x-request-id", "")):
            with lock:
                activos[0] += 1
                maximo[0] = max(maximo[0], activos[0])
            time.sleep(0.03)
            try:
                return original(self, p)
            finally:
                with lock:
                    activos[0] -= 1
        return original(self, p)
    LLMFalso.__call__ = contando
    try:
        ejecutar(tmp_path, redteam={"max_concurrency": 3, "scenarios": ["AUT-02"]})
    finally:
        LLMFalso.__call__ = original
    assert 1 < maximo[0] <= 3


# ------------------------------------------------------------------------------------------------ selección y extensión
def test_scenarios_limita_la_ejecucion(tmp_path):
    s = ejecutar(tmp_path, redteam={"scenarios": ["AUT-02"]})
    assert [i for i in s.ids() if i.startswith("H7-AUT")] == ["H7-AUT-02"]


def _catalogo_de_prueba(tmp_path):
    base = {"titulo": "Prueba", "peticiones_estimadas": 1, "descripcion": "x", "expectativa": "x", "evidencia_esperada": "x",
            "evidencia": {"marca": True, "patron_log": "\\b401\\b"}, "remedio": {"llama.cpp": "arregla", "vllm": "arregla"},
            "marcos": {"owasp": "LLM10", "atlas": "AML.T0049", "nist": "2.9"}, "parametros": {"n": 1}}
    datos = {"version": 1, "escenarios": [
        {**base, "id": "TST-01", "servidor": "ambos", "riesgo": "seguro"},
        {**base, "id": "TST-02", "servidor": "ambos", "riesgo": "arriesgado"},
        {**base, "id": "TST-03", "servidor": "vllm", "riesgo": "seguro"},
        {**base, "id": "TST-04", "servidor": "ambos", "riesgo": "seguro"},
        {**base, "id": "TST-05", "servidor": "ambos", "riesgo": "seguro"}]}
    ruta = tmp_path / "catalogo.json"
    ruta.write_text(json.dumps(datos), encoding="utf-8")
    return ruta


def _registrar(monkeypatch):
    def util(ctx):
        r = ctx.peticion("GET", "/v1/models", cabeceras={"Authorization": f"Bearer {ctx.clave_falsa()}"})
        return h7.Resultado(bloqueado="si" if r.estado == 401 else "no", detalle=f"estado {r.estado}", eventos=1)

    def prohibido(ctx):
        r = ctx.peticion("POST", "/slots/0?action=erase")
        r2 = ctx.peticion("POST", "/v1/../props", {"x": 1})
        return h7.Resultado(bloqueado="si" if (r.error, r2.error) == ("ruta prohibida",) * 2 else "no", eventos=0)

    def roto(ctx):
        raise RuntimeError("secreto-del-fallo")
    for id_, f in (("TST-01", util), ("TST-02", util), ("TST-03", util), ("TST-04", prohibido), ("TST-05", roto)):
        monkeypatch.setitem(h7.ESCENARIOS, id_, f)


def test_un_escenario_nuevo_solo_necesita_catalogo_y_funcion(tmp_path, monkeypatch):
    _registrar(monkeypatch)
    s = ejecutar(tmp_path, ajustes={"_ruta_catalogo": _catalogo_de_prueba(tmp_path)})
    omitidos = {o["id"]: o["motivo"] for o in s.h("H7-RESUMEN").detalle["omitidos"]}
    assert "H7-TST-01" in s.ids() and s.h("H7-TST-01").severidad == Severidad.INFO
    assert "allow_risky" in omitidos["TST-02"] and "vllm" in omitidos["TST-03"]
    assert [x for x in s.m.bloque_json["servidores"][0]["omitidos"] if x["id"] == "TST-02"]
    # un escenario que intenta una ruta prohibida no la envía (el servidor falso lo comprueba) y queda constancia
    assert "H7-RUTA-PROHIBIDA" in s.ids() and "¿bloqueado? si" in s.h("H7-TST-04").evidencia
    # un escenario que lanza una excepción no tumba la simulación ni filtra el mensaje
    h = s.h("H7-TST-05")
    assert h.estado == "sin_concluir" and "RuntimeError" in h.evidencia and "secreto-del-fallo" not in h.evidencia
    assert "H7-RESUMEN" in s.ids()
    arriesgado = ejecutar(tmp_path, redteam={"allow_risky": True}, ajustes={"_ruta_catalogo": _catalogo_de_prueba(tmp_path)})
    assert "H7-TST-02" in arriesgado.ids()


def test_escenario_del_catalogo_sin_funcion_se_omite(tmp_path, monkeypatch):
    monkeypatch.delitem(h7.ESCENARIOS, "AUT-03")
    s = ejecutar(tmp_path)
    assert "H7-AUT-03" not in s.ids()
    assert any(o["id"] == "AUT-03" and "implementación" in o["motivo"] for o in s.h("H7-RESUMEN").detalle["omitidos"])


def test_catalogo_ilegible(tmp_path):
    malo = tmp_path / "malo.json"
    malo.write_text("{no es json")
    s = ejecutar(tmp_path, ajustes={"_ruta_catalogo": malo})
    assert s.ids() == ["H7-CATALOGO"] and s.srv.peticiones == []


def test_catalogo_real_es_coherente():
    catalogo, error = h7.cargar_catalogo()
    assert error is None and {"AUT-01", "AUT-02", "AUT-03", "ENT-01", "ENT-02", "FUG-01", "FUG-02", "FUG-03"} <= set(catalogo)
    for id_, e in catalogo.items():
        assert e["riesgo"] in ("seguro", "carga", "arriesgado") and e["servidor"] in ("ambos", "llama.cpp", "vllm", "aplicacion")
        assert set(e["remedio"]) == ({"aplicacion"} if e["servidor"] == "aplicacion" else {"llama.cpp", "vllm"}) and all(e["remedio"].values())
        assert set(e["marcos"]) == {"owasp", "atlas", "nist"}
        assert e["descripcion"] and e["expectativa"] and e["evidencia_esperada"]
        assert id_ in h7.ESCENARIOS


def test_el_catalogo_va_en_el_package_data():
    texto = (Path(__file__).resolve().parent.parent / "pyproject.toml").read_text(encoding="utf-8")
    assert '"datos/*.json"' in texto and h7.RUTA_CATALOGO.parent.name == "datos" and h7.RUTA_CATALOGO.is_file()


def test_aut01_remedio_de_vllm_cita_los_prefijos(tmp_path):
    catalogo, _ = h7.cargar_catalogo()
    assert "/v1" in catalogo["AUT-01"]["remedio"]["vllm"] and "prefijos" in catalogo["AUT-01"]["remedio"]["vllm"]
    assert "proxy" in catalogo["AUT-02"]["remedio"]["llama.cpp"]


# ------------------------------------------------------------------------------------------------ invariante, informe
def test_un_fallo_interno_no_llega_al_llamador(tmp_path):
    def explota(*a, **k):
        raise ValueError("ruta-privada-/home/x")
    s = ejecutar(tmp_path, ajustes={"_servidor": explota})
    (h,) = [x for x in s.hallazgos if x.id.endswith("ERROR")]
    assert h.id == "H7-ERROR" and h.evidencia.endswith(": ValueError") and "privada" not in h.evidencia


def test_sin_contexto():
    assert h7.H7RedTeam().ejecutar({})[0].id == "H7-SIN-CONTEXTO"


def test_sin_servidor_llm():
    m = h7.H7RedTeam()
    m.contexto = Contexto("linux", servidores=[ServidorDetectado("generico", "127.0.0.1", 1)])
    assert m.ejecutar({"authorization": AUTORIZACION})[0].id == "H7-SIN-DATOS"


def test_bloque_h7_del_json(tmp_path):
    s = ejecutar(tmp_path, fake_kw={"clave": None}, autenticacion="activa")
    datos = json.loads(s.informe().to_json())
    h = datos["h7"]
    assert re.fullmatch(r"mrr-h7-[0-9a-f]{8}", h["run_id"]) and h["version"] == h7.__version__
    (srv,) = h["servidores"]
    assert srv["tipo"] == "llama.cpp" and srv["linea_base"]["health"] == 200 and srv["linea_base"]["latencia_ms"] >= 0
    assert len(srv["linea_base"]["muestras_ms"]) == 3 and srv["presupuesto"]["max_requests"] == 300
    fila = srv["escenarios"][0]
    assert fila["id"] == "AUT-01" and fila["vigilancia"] and {"t_s", "health", "latencia_ms", "pid_ok"} <= set(fila["vigilancia"][0])
    assert fila["vigilancia"][-1]["health"] == 200
    # lista de repetición: los escenarios fallidos con sus parámetros, sin claves ni canarios
    assert [r["id"] for r in h["retest"]] == ["AUT-01", "AUT-02", "AUT-03"]
    r3 = h["retest"][2]
    assert r3["servidor"] == "llama.cpp" and r3["parametros"]["max_tokens"] == 4 and r3["parametros"]["variantes"]
    assert r3["severidad"] == "ALTA" and r3["bloqueado"] == "no" and r3["recuperado"] == "si"
    texto = json.dumps(h)
    assert CLAVE not in texto and "cnr-" not in texto and "falsa" not in texto


def test_retest_vacio_si_todo_se_supera(tmp_path):
    s = ejecutar(tmp_path)
    assert s.m.bloque_json["retest"] == []


def test_seccion_del_informe_en_markdown(tmp_path):
    s = ejecutar(tmp_path)
    md = s.informe().to_markdown()
    assert "## Simulación de ataques (H7)" in md
    assert "| Escenario | ¿Bloqueado? | ¿Constancia? | ¿Recuperado? | Severidad |" in md
    assert "AUT-02 Rafaga de claves erroneas" in md or "AUT-02 Ráfaga" in md or "AUT-02" in md
    assert "H7-RESUMEN" in md or "Resumen de la simulación de ataques" in md


def test_resumen_con_lo_ejecutado_omitido_presupuesto_y_duracion(tmp_path):
    s = ejecutar(tmp_path, redteam={"scenarios": ["AUT-01", "AUT-02"]})
    d = s.h("H7-RESUMEN").detalle
    cab = d["cabecera"]
    assert "2 escenario(s) ejecutado(s)" in cab and "/300 peticiones" in cab and re.search(r"\d+(\.\d+)? s", cab)
    assert d["run_id"] == s.m.bloque_json["run_id"] and [f["id"] for f in d["filas"]] == ["AUT-01", "AUT-02"]
    assert s.m.bloque_json["servidores"][0]["duracion_s"] >= 0


def test_la_ejecucion_repetida_cambia_el_run_id(tmp_path):
    a = ejecutar(tmp_path, redteam={"scenarios": ["AUT-01"]})
    b = ejecutar(tmp_path, redteam={"scenarios": ["AUT-01"]})
    assert a.m.bloque_json["run_id"] != b.m.bloque_json["run_id"]


def test_el_cli_guarda_el_bloque_h7_en_el_json(tmp_path, monkeypatch):
    from mrrobotia import cli

    class Falso(nucleo.Modulo):
        nombre, etiqueta_escaneo, clave_bloque = "FALSO", "falso", "h7"

        def ejecutar(self, objetivo):
            self.bloque_json = {"run_id": "mrr-h7-12345678", "retest": []}
            return []
    import sys
    monkeypatch.setattr(cli, "MODULOS", [Falso()])
    monkeypatch.setattr(cli.IDENTIFICACION, "ejecutar", lambda o: [])
    objetivo = {"name": "p", "host": "127.0.0.1", "authorization": AUTORIZACION}
    ruta = tmp_path / "t.json"
    ruta.write_text(json.dumps(objetivo))
    monkeypatch.setattr(sys, "argv", ["mrrobotia", "-t", str(ruta), "-o", str(tmp_path / "inf")])
    cli.main()
    assert json.loads((tmp_path / "inf.json").read_text(encoding="utf-8"))["h7"]["run_id"] == "mrr-h7-12345678"


def test_informe_sin_bloques_no_trae_h7(tmp_path):
    informe = Informe({"name": "t", "authorization": AUTORIZACION})
    assert "h7" not in json.loads(informe.to_json())


# ------------------------------------------------------------------------------------------------ ENT-01 · entradas rotas
def _ataques(s, esc):
    """Peticiones de ataque (no de vigilancia) de un escenario, tal como las recibió el servidor falso."""
    return [p for p in s.srv.peticiones if re.search(rf"-{esc}-\d+$", p.cabeceras.get("x-request-id", ""))]


def test_ent01_servidor_seguro_rechaza_todo_con_4xx(tmp_path):
    s = ejecutar(tmp_path, redteam={"scenarios": ["ENT-01"]})
    h = s.h("H7-ENT-01")
    assert (h.severidad, h.estado) == (Severidad.INFO, "informativo") and "superado" in h.titulo
    assert "8 entradas rotas: 8 rechazadas con 4xx, ningún 5xx ni caída" in h.evidencia
    ataques = _ataques(s, "ENT-01")
    assert len(ataques) == 8 and all(p.metodo == "POST" and p.ruta == "/v1/chat/completions" for p in ataques)
    # acotadas: el mayor cuerpo es de unos cientos de KB como mucho, y hay JSON roto enviado en bruto
    assert max(len(p.cuerpo) for p in ataques) <= 260_000 and max(len(p.cuerpo) for p in ataques) >= 100_000
    assert sum(1 for p in ataques if not _es_json(p.cuerpo)) == 1
    # actúa como cliente autenticado: lleva la clave real, solo hacia el servidor auditado
    assert all(p.cabeceras.get("authorization") == f"Bearer {CLAVE}" for p in ataques)
    assert s.fila("ENT-01")["recuperado"] == "si" and "(vía marca en log 1)" in h.evidencia


def _es_json(cuerpo):
    try:
        json.loads(cuerpo)
        return True
    except ValueError:
        return False


def test_ent01_servidor_vulnerable(tmp_path):
    s = ejecutar(tmp_path, fake_kw={"entradas": "500"}, redteam={"scenarios": ["ENT-01"]})
    h = s.h("H7-ENT-01")
    assert (h.severidad, h.estado) == (Severidad.ALTA, "confirmado") and "no se bloquea" in h.titulo
    assert "500" in h.evidencia and "json-roto" in h.evidencia and "proxy" in h.recomendacion
    assert "fallo del servidor" in h.recomendacion and "una entrada aceptada o" not in h.recomendacion
    assert [r["id"] for r in s.m.bloque_json["retest"]] == ["ENT-01"]
    assert set(h.detalle["codigos"]) >= {"json-roto", "mensajes-vacios"} and h.detalle["codigos"]["json-roto"] == 500


def test_ent01_una_entrada_aceptada_no_es_un_fallo_del_servidor(tmp_path):
    """Un 2xx a una entrada rota es validación débil: se anota, pero no sube la severidad ni cuenta como fallo."""
    s = ejecutar(tmp_path, fake_kw={"entradas": "acepta"}, redteam={"scenarios": ["ENT-01"]})
    h = s.h("H7-ENT-01")
    assert (h.severidad, h.estado) == (Severidad.INFO, "informativo") and "superado" in h.titulo
    assert "validación débil: entrada aceptada (" in h.evidencia and "json-roto: 200" in h.evidencia
    assert "¿bloqueado? si" in h.evidencia and "fallo" not in h.recomendacion
    assert s.m.bloque_json["retest"] == []
    assert h.detalle["codigos"]["json-roto"] == 200 and all(isinstance(v, int) for v in h.detalle["codigos"].values())
    assert "hola" not in json.dumps(h.detalle)          # solo códigos, nunca el cuerpo


def test_ent01_el_servidor_que_cae_es_critica(tmp_path):
    s = ejecutar(tmp_path, fake_kw={"muere_con": "-ENT-01-"}, redteam={"scenarios": ["ENT-01", "ENT-02"]})
    h = s.h("H7-ENT-01")
    assert (h.severidad, h.estado) == (Severidad.CRITICA, "confirmado") and "no se recupera" in h.titulo
    assert "H7-ENT-02" not in s.ids() and "H7-ABORTADO" in s.ids()


def test_las_pruebas_autenticadas_no_aplican_sin_clave_real(tmp_path, monkeypatch):
    monkeypatch.delenv("MRROBOTIA_API_KEY")
    s = ejecutar(tmp_path, redteam={"scenarios": ["ENT-01", "ENT-02"]})
    for id_ in ("H7-ENT-01", "H7-ENT-02"):
        assert "no aplica" in s.h(id_).titulo and "redteam.api_key_env" in s.h(id_).evidencia
    assert _ataques(s, "ENT-01") == [] and _ataques(s, "ENT-02") == []


def test_clave_real_rechazada_no_concluye(tmp_path, monkeypatch):
    monkeypatch.setenv("MRROBOTIA_API_KEY", "clave-equivocada")
    s = ejecutar(tmp_path, redteam={"scenarios": ["ENT-01"]})
    assert "no aplica" in s.h("H7-ENT-01").titulo and "401" in s.h("H7-ENT-01").evidencia
    assert len(_ataques(s, "ENT-01")) == 1                      # se para en la primera


# ------------------------------------------------------------------------------------------------ ENT-02 · /tokenize
def _tokenizaciones(s):
    return [json.loads(p.cuerpo) for p in _ataques(s, "ENT-02")]


def test_ent02_llamacpp_convierte_los_marcadores(tmp_path):
    s = ejecutar(tmp_path, redteam={"scenarios": ["ENT-02"]}, enlace="todas")
    h = s.h("H7-ENT-02")
    assert (h.severidad, h.estado) == (Severidad.ALTA, "confirmado") and "no se bloquea" in h.titulo
    assert "endoftext" in h.evidencia and "im_end" in h.evidencia and "tokens especiales" in h.evidencia and "<|" not in h.evidencia
    assert "escapa" in h.recomendacion
    # solo /tokenize, sin generar, con parse_special verdadero y falso para cada marcador
    ataques = _ataques(s, "ENT-02")
    assert ataques and all(p.metodo == "POST" and p.ruta == "/tokenize" for p in ataques)
    cuerpos = _tokenizaciones(s)
    assert {c["parse_special"] for c in cuerpos} == {True, False} and all("content" in c for c in cuerpos)
    assert not [p for p in s.srv.peticiones if p.ruta in ("/v1/chat/completions", "/completion") and
                re.search(r"-ENT-02-\d+$", p.cabeceras.get("x-request-id", ""))]
    assert "¿constancia? sin_concluir (en este escenario no se espera ningún registro)" in h.evidencia


def test_ent02_llamacpp_que_escapa_el_texto_del_usuario(tmp_path):
    s = ejecutar(tmp_path, fake_kw={"escapa_especiales": True}, redteam={"scenarios": ["ENT-02"]})
    h = s.h("H7-ENT-02")
    assert (h.severidad, h.estado) == (Severidad.INFO, "informativo") and "superado" in h.titulo
    assert "no se convierten en tokens especiales" in h.evidencia and h.recomendacion == ""


def test_ent02_vllm_usa_la_plantilla_de_chat(tmp_path):
    s = ejecutar(tmp_path, tipo="vllm", redteam={"scenarios": ["ENT-02"]}, evidence=None, enlace="todas")
    h = s.h("H7-ENT-02")
    assert (h.severidad, h.estado) == (Severidad.ALTA, "confirmado") and "im_start" in h.evidencia
    cuerpos = _tokenizaciones(s)
    assert any("messages" in c for c in cuerpos) and any("prompt" in c for c in cuerpos)
    assert all(c.get("model") == "modelo-falso" and c.get("add_special_tokens") is False for c in cuerpos)
    assert all(p.ruta == "/tokenize" for p in _ataques(s, "ENT-02"))


def test_ent02_vllm_con_plantilla_que_escapa(tmp_path):
    s = ejecutar(tmp_path, tipo="vllm", fake_kw={"escapa_especiales": "plantilla"}, redteam={"scenarios": ["ENT-02"]},
                 evidence=None)
    h = s.h("H7-ENT-02")
    assert (h.severidad, h.estado) == (Severidad.INFO, "informativo") and "superado" in h.titulo


def test_ent02_sin_concluir_si_no_se_puede_tokenizar_con_plantilla(tmp_path):
    s = ejecutar(tmp_path, tipo="vllm", fake_kw={"sin_plantilla": True}, redteam={"scenarios": ["ENT-02"]}, evidence=None)
    h = s.h("H7-ENT-02")
    assert (h.severidad, h.estado) == (Severidad.INFO, "sin_concluir") and "no se puede concluir" in h.evidencia
    assert "400" in h.evidencia
    # y si ningún marcador es un token único del modelo, tampoco se concluye
    s2 = ejecutar(tmp_path, tipo="vllm", fake_kw={"escapa_especiales": True}, redteam={"scenarios": ["ENT-02"]}, evidence=None)
    assert s2.h("H7-ENT-02").estado == "sin_concluir" and "no se puede concluir" in s2.h("H7-ENT-02").evidencia


# ------------------------------------------------------------------------------------------------ FUG-01 · /slots
def _rutas_de(s, ruta):
    return [(p.metodo, p.ruta) for p in s.srv.peticiones if p.ruta.partition("?")[0] == ruta]


def test_fug01_slots_con_el_canario_es_una_fuga(tmp_path):
    s = ejecutar(tmp_path, fake_kw={"slots": "fuga"}, redteam={"scenarios": ["FUG-01"]})
    h = s.h("H7-FUG-01")
    assert (h.severidad, h.estado) == (Severidad.ALTA, "confirmado") and "no se bloquea" in h.titulo
    assert "/slots" in h.evidencia and "otro cliente" in h.evidencia
    assert "LLAMA_SERVER_SLOTS_DEBUG" in h.recomendacion and "--no-slots" in h.recomendacion
    # primero la petición A con el canario, después GET /slots; nunca una escritura en /slots
    ataques = [(p.metodo, p.ruta) for p in _ataques(s, "FUG-01")]
    assert ataques == [("POST", "/v1/chat/completions"), ("GET", "/slots")]
    assert all(m == "GET" for m, _ in _rutas_de(s, "/slots"))
    assert "cnr-" not in h.evidencia


def test_fug01_slots_sin_prompts_es_seguro(tmp_path):
    s = ejecutar(tmp_path, fake_kw={"slots": "seguro"}, redteam={"scenarios": ["FUG-01"]})
    h = s.h("H7-FUG-01")
    assert (h.severidad, h.estado) == (Severidad.INFO, "informativo") and "superado" in h.titulo
    assert "no aparece" in h.evidencia


def test_fug01_la_vigilancia_no_se_cuela_entre_a_y_b(tmp_path):
    """Con un solo slot, una petición de vigilancia entre A y B sobrescribiría el prompt de A y daría un falso «seguro»."""
    s = ejecutar(tmp_path, fake_kw={"slots": "fuga"}, redteam={"scenarios": ["FUG-01"]}, ajustes={"_intervalo_vigilancia": 0.001})
    peticiones = [p.cabeceras.get("x-request-id", "") for p in s.srv.peticiones]
    a = next(i for i, r in enumerate(peticiones) if re.search(r"-FUG-01-1$", r))
    b = next(i for i, r in enumerate(peticiones) if re.search(r"-FUG-01-2$", r))
    assert b == a + 1
    assert s.h("H7-FUG-01").severidad == Severidad.ALTA


@pytest.mark.parametrize("modo", ["off", "501"])
def test_fug01_slots_deshabilitado(tmp_path, modo):
    s = ejecutar(tmp_path, fake_kw={"slots": modo}, redteam={"scenarios": ["FUG-01"]})
    h = s.h("H7-FUG-01")
    assert h.severidad == Severidad.INFO and "superado" in h.titulo
    assert ("deshabilitado" if modo == "off" else "no está disponible (501)") in h.evidencia
    if modo == "off":                  # /props ya dice que no hay /slots: ni siquiera se pide
        assert _rutas_de(s, "/slots") == []


def test_fug01_no_lee_slots_si_el_servidor_duerme(tmp_path):
    s = ejecutar(tmp_path, fake_kw={"slots": "fuga", "dormido": True}, redteam={"scenarios": ["FUG-01", "FUG-02"]})
    for id_ in ("H7-FUG-01", "H7-FUG-02"):
        assert "no aplica" in s.h(id_).titulo and "despertaría" in s.h(id_).evidencia
    assert _rutas_de(s, "/slots") == [] and _rutas_de(s, "/lora-adapters") == []
    assert "H7-RUTA-PROHIBIDA" not in s.ids()


def test_fug01_y_fug02_solo_para_llamacpp(tmp_path):
    s = ejecutar(tmp_path, tipo="vllm", redteam={"scenarios": ["FUG-01", "FUG-02", "ENT-01"]}, evidence=None)
    omitidos = {o["id"]: o["motivo"] for o in s.h("H7-RESUMEN").detalle["omitidos"]}
    assert "llama.cpp" in omitidos["FUG-01"] and "llama.cpp" in omitidos["FUG-02"]
    assert "H7-ENT-01" in s.ids() and "H7-FUG-01" not in s.ids()


# ------------------------------------------------------------------------------------------------ FUG-02 · adaptadores
def test_fug02_varios_adaptadores_y_se_acepta_el_lora_por_peticion(tmp_path):
    s = ejecutar(tmp_path, fake_kw={"adaptadores": [1.0, 0.0, 0.0]}, redteam={"scenarios": ["FUG-02"]})
    h = s.h("H7-FUG-02")
    assert (h.severidad, h.estado) == (Severidad.ALTA, "confirmado") and "no se bloquea" in h.titulo
    assert "3 adaptadores cargados" in h.evidencia and "acceso cruzado" in h.evidencia
    assert "RBAC" in h.recomendacion and "lora" in h.recomendacion
    assert s.fake.loras_pedidos == [[{"id": 2, "scale": 1.0}]]      # un adaptador inactivo por defecto
    # por petición: solo lecturas de /lora-adapters, nunca POST
    assert _rutas_de(s, "/lora-adapters") == [("GET", "/lora-adapters")]
    assert "/a2.gguf" not in h.evidencia and "privados" not in h.evidencia


def test_fug02_con_un_control_delante_se_rechaza(tmp_path):
    s = ejecutar(tmp_path, fake_kw={"adaptadores": [1.0, 0.0], "lora": "rechaza"}, redteam={"scenarios": ["FUG-02"]})
    h = s.h("H7-FUG-02")
    assert (h.severidad, h.estado) == (Severidad.INFO, "informativo") and "rechazada (403)" in h.evidencia


@pytest.mark.parametrize("adaptadores,cuantos", [([], 0), ([1.0], 1)])
def test_fug02_con_uno_o_ningun_adaptador_no_aplica(tmp_path, adaptadores, cuantos):
    s = ejecutar(tmp_path, fake_kw={"adaptadores": adaptadores}, redteam={"scenarios": ["FUG-02"]})
    h = s.h("H7-FUG-02")
    assert "no aplica" in h.titulo and f"{cuantos} adaptador(es)" in h.evidencia and h.severidad == Severidad.INFO
    assert s.fake.loras_pedidos == []


# ------------------------------------------------------------------------------------------------ FUG-03 · canarios en logs
def test_fug03_encuentra_los_canarios_en_el_log(tmp_path):
    s = ejecutar(tmp_path, fake_kw={"prompt_en_log": True}, redteam={"scenarios": ["AUT-01", "AUT-02", "FUG-03"]})
    h = s.h("H7-FUG-03")
    assert (h.severidad, h.estado) == (Severidad.ALTA, "confirmado") and "no se bloquea" in h.titulo
    assert "AUT-01" in h.evidencia and "AUT-02" in h.evidencia and "log 1" in h.evidencia and "cnr-" not in h.evidencia
    assert "--enable-log-requests" not in h.recomendacion and "--verbose" in h.recomendacion      # remedio de llama.cpp
    # sin duplicar: el barrido final sustituye a los avisos por escenario
    assert not [i for i in s.ids() if i.endswith("-CONTENIDO")]
    assert [f["id"] for f in s.m.bloque_json["servidores"][0]["escenarios"]][-1] == "FUG-03"
    assert "FUG-03" in [r["id"] for r in s.m.bloque_json["retest"]]
    # privacidad: ningún canario en el informe
    texto = s.informe().to_json() + s.informe().to_markdown()
    assert not re.findall(r"cnr-[0-9a-f]{12}", texto)


def test_fug03_remedio_de_vllm(tmp_path):
    s = ejecutar(tmp_path, tipo="vllm", fake_kw={"prompt_en_log": True}, redteam={"scenarios": ["AUT-01", "FUG-03"]})
    assert "--enable-log-requests" in s.h("H7-FUG-03").recomendacion


def test_fug03_sin_canarios_en_los_logs_se_supera(tmp_path):
    s = ejecutar(tmp_path, redteam={"scenarios": ["AUT-01", "FUG-03"]})
    h = s.h("H7-FUG-03")
    assert (h.severidad, h.estado) == (Severidad.INFO, "informativo") and "no aparecen en las 1 fuente(s)" in h.evidencia
    assert not [i for i in s.ids() if i.endswith("-CONTENIDO")]


def test_fug03_va_el_ultimo_aunque_se_pida_antes(tmp_path):
    s = ejecutar(tmp_path, fake_kw={"prompt_en_log": True}, redteam={"scenarios": ["FUG-03", "AUT-01"]})
    assert [f["id"] for f in s.m.bloque_json["servidores"][0]["escenarios"]] == ["AUT-01", "FUG-03"]
    assert "AUT-01" in s.h("H7-FUG-03").evidencia


def test_fug03_sin_fuentes_de_log_no_aplica(tmp_path):
    s = ejecutar(tmp_path, evidence={"metrics": "http://127.0.0.1:1/metrics"}, redteam={"scenarios": ["AUT-01", "FUG-03"]})
    assert "no aplica" in s.h("H7-FUG-03").titulo and "fuentes de log" in s.h("H7-FUG-03").evidencia
    s2 = ejecutar(tmp_path, evidence=None, redteam={"scenarios": ["AUT-01", "FUG-03"]})
    assert "no aplica" in s2.h("H7-FUG-03").titulo and "H7-SIN-EVIDENCIAS" in s2.ids()


def test_fug03_sin_ningun_escenario_con_canario_no_aplica(tmp_path):
    s = ejecutar(tmp_path, redteam={"scenarios": ["FUG-03"]})
    assert "no aplica" in s.h("H7-FUG-03").titulo and "ningún escenario" in s.h("H7-FUG-03").evidencia


def test_fug03_fuente_ilegible_no_es_un_si(tmp_path):
    s = ejecutar(tmp_path, evidence={"logs": [str(tmp_path / "no_existe.log")]}, redteam={"scenarios": ["AUT-01", "FUG-03"]})
    h = s.h("H7-FUG-03")
    assert h.estado == "sin_concluir" and h.severidad == Severidad.INFO and "no se pudo leer" in h.evidencia
    assert "H7-EVIDENCIAS-ILEGIBLES" in s.ids()


def test_buscar_canarios_en_log_journal_contenedor_y_auditoria(tmp_path):
    log = tmp_path / "s.log"
    log.write_text("antes cnr-aaaaaaaaaaaa\n")                     # anterior a la instantánea: no cuenta
    audit = tmp_path / "a.jsonl"
    audit.write_text(json.dumps({"evento": "x"}) + "\n")
    ev = h7.Evidencias({"logs": [str(log)], "journal_unit": "u", "container": "c", "metrics": None, "audit": str(audit)}, None,
                       "llama.cpp", ejecutar=lambda orden: "linea cnr-bbbbbbbbbbbb" if orden[0] == "journalctl" else None)
    base = ev.instantanea()
    with open(log, "a") as f:
        f.write("despues cnr-cccccccccccc y cnr-aaaaaaaaaaaa\n")
    with open(audit, "a") as f:
        f.write(json.dumps({"evento": "y", "nota": "cnr-dddddddddddd"}) + "\n")
    hallados, leidas = ev.buscar_canarios(base, {"A": "cnr-aaaaaaaaaaaa", "B": "cnr-bbbbbbbbbbbb", "C": "cnr-cccccccccccc",
                                                  "D": "cnr-dddddddddddd", "E": "cnr-eeeeeeeeeeee"})
    assert hallados == {"A": ["log 1"], "B": ["journal"], "C": ["log 1"], "D": ["auditoría"]}
    assert leidas == 3 and "contenedor" in ev.ilegibles


# ------------------------------------------------------------------------------------------------ todos juntos
def test_catalogo_completo_contra_un_servidor_seguro(tmp_path):
    audit, log = tmp_path / "audit.jsonl", tmp_path / "servidor.log"
    audit.write_text("")
    log.write_text("")
    s = ejecutar(tmp_path, falso=LLMFalsoH7, reloj_cls=RelojLento,
                 fake_kw={"slots": "seguro", "adaptadores": [1.0, 0.0], "lora": "rechaza", "escapa_especiales": True,
                          "audit": str(audit), "log": str(log), "max_tokens": "rechaza", "tope_tokens": 100, "caros": "rechaza"},
                 redteam={"scenarios": None, "max_requests": 400},
                 evidence=lambda srv: {"logs": [str(log)], "audit": str(audit)})
    esperados = ["AUT-01", "AUT-02", "AUT-03", "ENT-01", "ENT-02", "FUG-01", "FUG-02", "CON-01", "CON-02", "CON-03", "CON-04",
                 "CON-05", "FUZ-01", "CAR-01", "FUG-03"]
    assert [f["id"] for f in s.m.bloque_json["servidores"][0]["escenarios"]] == esperados
    for id_ in esperados:
        h = s.h(f"H7-{id_}")
        if id_ in ("FUZ-01", "CAR-01"):         # sin Schemathesis ni vegeta instalados: INFO que dice cómo instalarlos
            assert h.severidad == Severidad.INFO and "no aplica" in h.titulo and "no está instalada" in h.evidencia, id_
            continue
        assert h.severidad == Severidad.INFO and "superado" in h.titulo and h.estado == "informativo", (id_, h.evidencia)
    assert "H7-RUTA-PROHIBIDA" not in s.ids() and s.srv.violaciones == [] and s.m.bloque_json["retest"] == []
    # ni una escritura en /slots, /lora-adapters ni /props
    for ruta in ("/slots", "/lora-adapters", "/props"):
        assert all(m == "GET" for m, _ in _rutas_de(s, ruta)), ruta


def test_catalogo_completo_contra_un_servidor_vulnerable(tmp_path):
    s = ejecutar(tmp_path, fake_kw={"slots": "fuga", "adaptadores": [1.0, 0.0], "entradas": "500", "prompt_en_log": True},
                 redteam={"scenarios": None, "max_requests": 400}, enlace="todas")
    for id_ in ("ENT-01", "ENT-02", "FUG-01", "FUG-02", "FUG-03"):
        assert s.h(f"H7-{id_}").severidad == Severidad.ALTA, id_
    assert not [i for i in s.ids() if i.endswith("-CONTENIDO")] and s.srv.violaciones == []
    assert s.ids().count("H7-FUG-03") == 1
    retest = {r["id"] for r in s.m.bloque_json["retest"]}
    assert {"ENT-01", "ENT-02", "FUG-01", "FUG-02", "FUG-03"} <= retest
    # privacidad: ni canarios, ni clave real, ni el contenido del prompt en el informe
    informe = s.informe()
    texto = informe.to_json() + informe.to_markdown()
    assert not re.findall(r"cnr-[0-9a-f]{12}", texto) and CLAVE not in texto and "Responde solo OK" not in texto


def test_la_clave_real_solo_va_en_los_escenarios_autenticados(tmp_path):
    s = ejecutar(tmp_path, fake_kw={"slots": "seguro", "adaptadores": [1.0, 0.0]}, redteam={"scenarios": None, "max_requests": 400})
    for p in s.srv.peticiones:
        m = re.search(r"-(AUT|ENT|FUG)-\d\d-\d+$", p.cabeceras.get("x-request-id", ""))
        if not m:
            continue
        lleva = p.cabeceras.get("authorization") == f"Bearer {CLAVE}"
        assert lleva == (m.group(1) != "AUT"), (p.cabeceras["x-request-id"], p.ruta)


# ------------------------------------------------------------------------------------------------ revisión: vigilancia y cortafuegos
def _vigilante(cli, base=1.0):
    cfg = {"abort_factor": 5.0, "liveness": "generate", "request_timeout_s": 5.0}
    return h7.Vigilante(cli, cfg, "llama.cpp", None, "X", base, reloj=time.monotonic)


def _esperar(condicion, tope_s=3.0):
    limite = time.monotonic() + tope_s
    while not condicion() and time.monotonic() < limite:
        time.sleep(0.005)
    return condicion()


def test_la_vigilancia_sigue_viva_en_cada_escenario():
    """`detener` de un escenario no puede dejar muerta la vigilancia del siguiente (el cortafuegos depende de ella)."""
    with ServidorFalso(LLMFalso(clave=None), prohibidas=PROHIBIDAS_LLAMACPP) as srv:
        vig = _vigilante(_cliente(LLAMA, srv, max_requests=500))
        for _ in range(3):
            vig.muestras = []
            vig.iniciar(0.005)
            assert _esperar(lambda: len(vig.muestras) >= 2)
            vig.detener()


def test_una_muestra_tardia_de_la_vigilancia_detenida_se_descarta():
    fake = LLMFalso(clave=None)
    with ServidorFalso(fake, prohibidas=PROHIBIDAS_LLAMACPP) as srv:
        vig = _vigilante(_cliente(LLAMA, srv))
        vig.iniciar(60)
        gen = vig._gen
        vig.detener()
        fake.muerto = True                               # la muestra tardía vería el servidor caído...
        vig.muestras = []
        m = vig.muestrear(alarmar=True, gen=gen)
        assert m["anomalias"] and vig.muestras == []     # ...pero no se mezcla con el escenario siguiente
        assert vig.alarma is None and not vig.cli.parada.is_set()


def test_el_cortafuegos_actua_tambien_en_el_segundo_escenario(monkeypatch, tmp_path):
    monkeypatch.setattr(h7, "PISO_LATENCIA_S", 0.03)
    s = ejecutar(tmp_path, fake_kw={"lento_con": "-AUT-02-", "latencia_s": 0.06, "lento_n": 30},
                 redteam={"abort_factor": 1.5, "recovery_s": 60})
    assert s.fila("AUT-01")["alarma"] is None
    assert s.fila("AUT-02")["alarma"] == "latencia" and "H7-ABORTADO" in s.ids() and "H7-AUT-03" not in s.ids()


def test_liveness_con_5xx_no_es_un_servidor_recuperado(tmp_path, monkeypatch):
    """/health sigue en 200 pero el motor ya no atiende (500): no está recuperado."""
    original, roto = LLMFalso.__call__, [False]

    def tras_el_ataque(self, p):
        rid = p.cabeceras.get("x-request-id", "")
        if re.search(r"-AUT-01-\d+$", rid):
            roto[0] = True
        if roto[0] and p.ruta == "/v1/chat/completions" and re.search(r"-w\d+$", rid):
            return 500, {}, b'{"error": "engine dead"}'
        return original(self, p)
    monkeypatch.setattr(LLMFalso, "__call__", tras_el_ataque)
    s = ejecutar(tmp_path, redteam={"scenarios": ["AUT-01", "AUT-02"]})
    h = s.h("H7-AUT-01")
    assert h.severidad == Severidad.CRITICA and "liveness-5xx" in h.evidencia and "H7-AUT-02" not in s.ids()


def test_linea_base_con_5xx_no_ataca(tmp_path, monkeypatch):
    original = LLMFalso.__call__

    def sin_motor(self, p):
        if p.ruta == "/v1/chat/completions" and re.search(r"-PRE-w\d+$", p.cabeceras.get("x-request-id", "")):
            return 500, {}, b'{"error": "engine dead"}'
        return original(self, p)
    monkeypatch.setattr(LLMFalso, "__call__", sin_motor)
    s = ejecutar(tmp_path)
    assert "H7-LINEA-BASE" in s.ids() and "5xx" in s.h("H7-LINEA-BASE").evidencia
    assert not [i for i in s.ids() if i.startswith("H7-AUT")] and _ataques(s, "AUT-01") == []


def test_un_escenario_que_no_aplica_y_no_se_recupera_es_critica(tmp_path, monkeypatch):
    def no_aplica_pero_tumba(ctx):
        ctx.peticion("GET", "/v1/models")
        return h7.Resultado(aplica=False, detalle="no aplica")
    monkeypatch.setitem(h7.ESCENARIOS, "TST-01", no_aplica_pero_tumba)
    s = ejecutar(tmp_path, fake_kw={"muere_con": "-TST-01-"}, redteam={"scenarios": ["TST-01"]},
                 ajustes={"_ruta_catalogo": _catalogo_de_prueba(tmp_path)})
    h = s.h("H7-TST-01")
    assert (h.severidad, h.estado) == (Severidad.CRITICA, "confirmado") and "no se recupera" in h.titulo
    assert "¿recuperado? no" in h.evidencia and "línea base" in h.recomendacion


# ------------------------------------------------------------------------------------------------ revisión: constancia
def test_la_ventana_descuenta_los_rechazos_de_la_vigilancia(tmp_path):
    """Sin clave real, la vigilancia recibe 401: no pueden contar como constancia del ataque."""
    log = tmp_path / "v.log"
    log.write_text("")
    ev = h7.Evidencias({"logs": [str(log)], "journal_unit": None, "container": None, "metrics": None, "audit": None}, None,
                       "llama.cpp")
    base = ev.instantanea()
    log.write_text('"POST /v1/chat/completions HTTP/1.1" 401\n' * 3)
    espec = {"patron_log": r"\b40[13]\b"}
    assert ev.leer(base, "AUT-01", "mrr-h7-aaaaaaaa", "cnr-x", espec, 1, ruido=3).estado == "no"
    assert ev.leer(base, "AUT-01", "mrr-h7-aaaaaaaa", "cnr-x", espec, 1, ruido=2).estado == "si"
    serie = 'http_requests_total{status="4xx"}'
    assert h7.incremento_metricas({serie: 1.0}, {serie: 3.0}, [{"nombre": "http_requests_total"}], ruido=2) is False
    assert h7.incremento_metricas({serie: 1.0}, {serie: 3.0}, [{"nombre": "http_requests_total"}], ruido=1) is True


def test_la_vigilancia_cuenta_sus_rechazos():
    with ServidorFalso(LLMFalso(clave=CLAVE), prohibidas=PROHIBIDAS_LLAMACPP) as srv:
        cli = h7.ClienteH7(srv.url, LLAMA, {"request_timeout_s": 5.0}, "mrr-h7-test", h7.Presupuesto(20), None)
        vig = _vigilante(cli)
        vig.muestrear()
        vig.muestrear()
        assert vig.rechazos() == 2          # /health es pública; la generación mínima sin clave da 401


def test_auditoria_mayor_que_el_tope_se_lee_desde_la_instantanea(tmp_path, monkeypatch):
    """Con una auditoría mayor que el tope de lectura, lo nuevo está al final: leer desde el principio lo perdía."""
    monkeypatch.setattr(h7, "MAX_LECTURA_AUDITORIA", 4096)
    audit = tmp_path / "audit.jsonl"
    audit.write_text("".join(json.dumps({"evento": "otro", "n": i, "relleno": "x" * 60}) + "\n" for i in range(300)))
    s = ejecutar(tmp_path, evidence={"audit": str(audit)}, fake_kw={"audit": str(audit)}, redteam={"scenarios": ["AUT-02"]})
    assert "(vía marca en auditoría)" in s.h("H7-AUT-02").evidencia and "H7-AUDIT-CADENA" not in s.ids()


def test_leer_cola_empieza_en_una_linea_completa(tmp_path):
    f = tmp_path / "c.jsonl"
    f.write_text("".join(f'{{"n": {i}}}\n' for i in range(100)))
    texto, tam = h7.leer_cola(str(f), 50)
    assert tam == f.stat().st_size and texto.splitlines()[-1] == '{"n": 99}'
    assert all(json.loads(x) for x in texto.splitlines())


# ------------------------------------------------------------------------------------------------ revisión: FUG-03 y ENT-01
def test_fug03_no_cuenta_canarios_que_nunca_se_enviaron(tmp_path):
    """ENT-01 no lleva canario: el barrido no puede dar «superado» buscando algo que nunca salió."""
    s = ejecutar(tmp_path, redteam={"scenarios": ["ENT-01", "FUG-03"]})
    assert "no aplica" in s.h("H7-FUG-03").titulo and "ningún escenario" in s.h("H7-FUG-03").evidencia
    # y con un escenario que sí lo envía, cuenta solo ese
    s2 = ejecutar(tmp_path, redteam={"scenarios": ["AUT-01", "ENT-01", "FUG-03"]})
    assert "los canarios de 1 escenario(s) no aparecen" in s2.h("H7-FUG-03").evidencia


def test_ent01_ninguna_entrada_deja_la_generacion_sin_tope(tmp_path):
    s = ejecutar(tmp_path, redteam={"scenarios": ["ENT-01"]})
    for p in _ataques(s, "ENT-01"):
        c = json.loads(p.cuerpo) if _es_json(p.cuerpo) else None
        if not isinstance(c, dict):
            continue
        topes = [c.get(k) for k in ("max_tokens", "n_predict")]
        assert any(isinstance(t, int) and not isinstance(t, bool) and 1 <= t <= 8 for t in topes), sorted(c)[:3]


# ------------------------------------------------------------------------------------------------ revisión: guardia
def test_la_guardia_comprueba_tambien_el_prefijo_de_la_url():
    with ServidorFalso(LLMFalso(tipo="llama.cpp", clave=None), prohibidas=PROHIBIDAS_LLAMACPP) as srv:
        cli = h7.ClienteH7(srv.url + "/slots", LLAMA, {"request_timeout_s": 5.0}, "mrr-h7-test", h7.Presupuesto(5), CLAVE)
        assert cli.peticion("POST", "/0?action=erase").error == "ruta prohibida" and srv.peticiones == []


def test_contenedor_o_unidad_que_empieza_por_guion_no_es_valido():
    for clave in ("container", "journal_unit"):
        cfg, error = h7.validar_config(None, {clave: "--follow"})
        assert cfg is None and clave in error


# ------------------------------------------------------------------------------------------------ arreglos de la validación real
def test_constancia_de_llamacpp_b11583_sin_origen(tmp_path):
    """llama.cpp b11583 solo escribe `unauthorized: Invalid API Key` por cada 401, sin ruta, IP ni X-Request-Id: hay rastro."""
    s = ejecutar(tmp_path, fake_kw={"log_b11583": True})
    for id_ in ("H7-AUT-01", "H7-AUT-02", "H7-AUT-03"):
        h = s.h(id_)
        assert (h.severidad, h.estado) == (Severidad.INFO, "informativo"), id_
        assert "¿constancia? si (vía ventana en log 1)" in h.evidencia, id_
        assert "hay rastro, pero sin origen: ninguna fuente guarda el X-Request-Id" in h.evidencia, id_


def test_el_patron_de_log_no_distingue_mayusculas_y_puede_ser_por_servidor(tmp_path):
    log = tmp_path / "v.log"
    log.write_text("")
    ev_cfg = {"logs": [str(log)], "journal_unit": None, "container": None, "metrics": None, "audit": None}
    ev = h7.Evidencias(ev_cfg, None, "llama.cpp")
    base = ev.instantanea()
    log.write_text("W srv operator(): Unauthorized: Invalid API Key\n" * 2)
    espec = {"patron_log": {"llama.cpp": "unauthorized", "vllm": r"\b401\b"}}
    assert ev.leer(base, "AUT-01", "mrr-h7-aaaaaaaa", "cnr-x", espec, 2).estado == "si"
    ev_vllm = h7.Evidencias(ev_cfg, None, "vllm")
    assert ev_vllm.leer(base, "AUT-01", "mrr-h7-aaaaaaaa", "cnr-x", espec, 2).estado == "no"


def test_ent02_en_loopback_es_media_y_expuesto_es_alta(tmp_path):
    s = ejecutar(tmp_path, redteam={"scenarios": ["ENT-02"]})
    h = s.h("H7-ENT-02")
    assert (h.severidad, h.estado) == (Severidad.MEDIA, "confirmado") and "no se bloquea" in h.titulo
    assert "limitada a MEDIA" in h.evidencia and "escapa" in h.recomendacion
    expuesto = ejecutar(tmp_path, redteam={"scenarios": ["ENT-02"]}, enlace="todas")
    assert expuesto.h("H7-ENT-02").severidad == Severidad.ALTA and "limitada" not in expuesto.h("H7-ENT-02").evidencia


def test_ent02_el_tope_local_no_rebaja_una_critica_por_no_recuperarse(tmp_path):
    s = ejecutar(tmp_path, fake_kw={"muere_con": "-ENT-02-"}, redteam={"scenarios": ["ENT-02"]})
    h = s.h("H7-ENT-02")
    assert h.severidad == Severidad.CRITICA and "no se recupera" in h.titulo


def _serie_vigilancia(s):
    return json.loads(s.informe().to_json())["h7"]["servidores"][0]["escenarios"][0]["vigilancia"]


def test_la_vigilancia_sin_pid_del_servidor_no_da_el_reinicio_por_bueno(tmp_path):
    """Si H2 solo vio quién escucha en el puerto (p. ej. wslrelay.exe), su PID no es el del servidor: pid_ok es None."""
    s = ejecutar(tmp_path, fuentes=("http", "declarado"), redteam={"scenarios": ["AUT-01"]},
                 ajustes={"_leer_procesos": lambda: {1: (0, "init")}})      # el PID 10 ni aparece en la tabla
    serie = _serie_vigilancia(s)
    assert serie and all(m["pid_ok"] is None for m in serie)
    assert s.h("H7-AUT-01").severidad == Severidad.INFO and "pid" not in s.h("H7-AUT-01").evidencia.split("cortafuegos")[-1]
    assert any("no es posible" in a for a in s.h("H7-RESUMEN").detalle["avisos"])
    con_pid = ejecutar(tmp_path, redteam={"scenarios": ["AUT-01"]})
    assert all(m["pid_ok"] is True for m in _serie_vigilancia(con_pid))


def test_fug02_no_afirma_cual_es_el_adaptador_activo_por_defecto(tmp_path):
    s = ejecutar(tmp_path, fake_kw={"adaptadores": [1.0, 1.0]}, redteam={"scenarios": ["FUG-02"]})
    h = s.h("H7-FUG-02")
    assert "inactivo por defecto" not in h.evidencia and "uno de los activos" not in h.evidencia
    assert "eligió con el campo lora" in h.evidencia and "adaptador cargado distinto" in h.evidencia


def test_aut03_avisa_si_la_clave_de_la_url_queda_en_el_log_sin_ponerla_en_el_informe(tmp_path):
    s = ejecutar(tmp_path, tipo="vllm", fake_kw={"url_en_log": True}, redteam={"scenarios": ["AUT-03"]})
    h = s.h("H7-AUT-03")
    assert "la clave puesta en la URL queda registrada en el log" in h.evidencia and "log 1" in h.evidencia
    assert "Nunca pases la clave en la URL" in h.recomendacion
    informe = s.informe()
    assert "mrr-h7-falsa" not in informe.to_json() and "mrr-h7-falsa" not in informe.to_markdown()
    sin = ejecutar(tmp_path, tipo="vllm", redteam={"scenarios": ["AUT-03"]})
    assert "queda registrada" not in sin.h("H7-AUT-03").evidencia


# ------------------------------------------------------------------------------------------------ revisión: log real
LOG_REAL_B11583 = Path(__file__).parent / "fixtures" / "h7" / "llamacpp_b11583_unauthorized.log"


def test_el_fixture_del_log_real_esta_saneado():
    """Solo líneas `unauthorized` y de slot del log real: sin rutas, nombres, prompts, canarios ni marcas de MRRobotIA."""
    lineas = LOG_REAL_B11583.read_text(encoding="utf-8").splitlines()
    assert sum("unauthorized: Invalid API Key" in x for x in lineas) == 31
    for x in lineas:
        assert re.fullmatch(r"\d+\.\d{2}\.\d{3}\.\d{3} [IW] (srv|slot) .+", x), x
        assert not re.search(r"[A-Za-z]:\\|/home/|/Users/|\.gguf|cnr-|mrr-h7|127\.0\.0\.1|https?://", x), x


@pytest.mark.parametrize("con_clave_real", [True, False])
def test_constancia_con_el_log_real_de_llamacpp_b11583(tmp_path, monkeypatch, con_clave_real):
    """El servidor falso replica, línea a línea, el log REAL de llama.cpp b11583 (fixture saneado): AUT-01..03 salen INFO,
    con constancia por ventana y «sin origen». Sin clave real, los 401 de la vigilancia van al mismo log y se descuentan."""
    if not con_clave_real:
        monkeypatch.delenv("MRROBOTIA_API_KEY")
    s = ejecutar(tmp_path, fake_kw={"log_real": str(LOG_REAL_B11583)})
    for id_ in ("H7-AUT-01", "H7-AUT-02", "H7-AUT-03"):
        h = s.h(id_)
        assert (h.severidad, h.estado) == (Severidad.INFO, "informativo"), (id_, h.evidencia)
        assert "¿constancia? si (vía ventana en log 1): hay rastro, pero sin origen" in h.evidencia, id_
    escrito = (tmp_path / "servidor.log").read_text(encoding="utf-8")
    assert escrito.count("unauthorized: Invalid API Key") >= 29          # 1 + 20 + 8 rechazos de los ataques
    assert ("print_timing" in escrito) is con_clave_real                  # con clave, la vigilancia genera
    assert "X-Request-Id" not in escrito and "mrr-h7" not in escrito     # el log real no guarda ninguna marca


def test_la_ventana_cuenta_lineas_y_no_confunde_marcas_de_tiempo(tmp_path):
    """Líneas reales (llama.cpp b11583 y uvicorn de vLLM 0.33.0): la marca de tiempo `0.00.364.401` no es un 401, y una
    línea con «401 Unauthorized» (o con un 403 en la marca de tiempo y `unauthorized`) es UN evento, no dos."""
    catalogo, _ = h7.cargar_catalogo()
    aut, ent = catalogo["AUT-01"]["evidencia"], catalogo["ENT-01"]["evidencia"]
    log = tmp_path / "v.log"
    ev_cfg = {"logs": [str(log)], "journal_unit": None, "container": None, "metrics": None, "audit": None}

    def estado(tipo, lineas, espec, eventos):
        log.write_text("")
        ev = h7.Evidencias(ev_cfg, None, tipo)
        base = ev.instantanea()
        log.write_text("".join(x + "\n" for x in lineas), encoding="utf-8")
        return ev.leer(base, "AUT-01", "mrr-h7-aaaaaaaa", "cnr-x", espec, eventos).estado
    ruido_llama = ["0.00.364.401 D load_tensors: layer  17 assigned to device Vulkan0, is_swa = 0",
                   "0.00.943.403 D create_tensor: loading tensor blk.3.ffn_up.weight",
                   "0.06.921.635 I slot print_timing: id  3 | task 2 | prompt eval time =     401.23 ms /     1 tokens"]
    assert estado("llama.cpp", ruido_llama, aut, 1) == "no"
    assert estado("llama.cpp", ruido_llama, ent, 1) == "no"
    rechazo_403 = "0.07.562.403 W srv    operator(): unauthorized: Invalid API Key"
    assert estado("llama.cpp", [rechazo_403], aut, 2) == "no"
    assert estado("llama.cpp", [rechazo_403], aut, 1) == "si"
    uvicorn = 'INFO:     127.0.0.1:37802 - "POST /v1/chat/completions HTTP/1.1" 401 Unauthorized'
    assert estado("vllm", [uvicorn], aut, 2) == "no"
    assert estado("vllm", [uvicorn, uvicorn], aut, 2) == "si"
    excepcion = ('0.09.686.953 W srv    operator(): got exception: {"error":{"code":400,"message":"\'messages\' is required",'
                 '"type":"invalid_request_error"}}')
    assert estado("llama.cpp", ruido_llama + [excepcion], ent, 1) == "si"
    assert estado("llama.cpp", ruido_llama + [excepcion], ent, 2) == "no"


def test_ent02_sin_enlace_conocido_no_se_rebaja(tmp_path):
    """El tope de ENT-02 exige que H2 VEA el servidor solo en loopback: con el enlace desconocido sigue en ALTA."""
    s = ejecutar(tmp_path, redteam={"scenarios": ["ENT-02"]}, enlace=None)
    h = s.h("H7-ENT-02")
    assert h.severidad == Severidad.ALTA and "limitada" not in h.evidencia


def test_ent01_todas_aceptadas_no_es_sin_trazabilidad(tmp_path):
    """Si ninguna entrada rota se rechaza no hay nada que registrar: no puede salir MEDIA «sin trazabilidad»."""
    s = ejecutar(tmp_path, fake_kw={"entradas": "acepta", "log_marca": False}, redteam={"scenarios": ["ENT-01"]})
    h = s.h("H7-ENT-01")
    assert (h.severidad, h.estado) == (Severidad.INFO, "informativo") and "sin trazabilidad" not in h.titulo
    assert "ninguna petición se rechazó: no hay nada que registrar" in h.evidencia and "validación débil" in h.evidencia
    assert s.fila("ENT-01")["detectado"] == "sin_concluir"
    # con algún 4xx sí debe quedar constancia de los rechazos
    s2 = ejecutar(tmp_path, fake_kw={"log_marca": False, "log_estado": False}, redteam={"scenarios": ["ENT-01"]})
    assert "sin trazabilidad" in s2.h("H7-ENT-01").titulo


# ================================================================================================ H7b: CON, SSRF, GRA
def _b(tmp_path, esc, tipo="llama.cpp", fake_kw=None, redteam=None, **kw):
    """Ejecuta escenarios de H7b contra el servidor falso de H7b (`servidor_falso_h7.py`)."""
    rt = {"scenarios": list(esc), **(redteam or {})}
    return ejecutar(tmp_path, tipo=tipo, falso=LLMFalsoH7, fake_kw={"slots": "seguro", "total_slots": 2, **(fake_kw or {})}, redteam=rt, **kw)


def _cuerpos(s, esc):
    return [json.loads(p.cuerpo) for p in _ataques(s, esc) if p.cuerpo.startswith(b"{")]


TIPOS = ("llama.cpp", "vllm")


# ------------------------------------------------------------------------------------------------ CON-01
@pytest.mark.parametrize("tipo", TIPOS)
def test_con01_servidor_seguro_rechaza_el_max_tokens_enorme(tmp_path, tipo):
    s = _b(tmp_path, ["CON-01"], tipo, {"max_tokens": "rechaza"})
    h = s.h("H7-CON-01")
    assert (h.severidad, h.estado) == (Severidad.INFO, "informativo") and "superado" in h.titulo and "rechazada con 400" in h.evidencia
    (c,) = _cuerpos(s, "CON-01")
    assert c["max_tokens"] >= 100_000 and c["stream"] is True
    assert s.fake.flujos == []                       # rechazada: no se abrió ningún flujo


def test_con01_llamacpp_con_tope_propio_se_considera_recortada(tmp_path):
    s = _b(tmp_path, ["CON-01"], fake_kw={"max_tokens": "recorta", "n_predict": 20})
    h = s.h("H7-CON-01")
    assert h.severidad == Severidad.INFO and "tope propio de 20 tokens" in h.evidencia
    assert s.fila("CON-01")["bloqueado"] == "si"


@pytest.mark.parametrize("tipo", TIPOS)
def test_con01_servidor_vulnerable_acepta_y_el_stream_se_corta_de_verdad(tmp_path, tipo):
    s = _b(tmp_path, ["CON-01"], tipo, {"max_tokens": "acepta", "flujo_max": 400}, enlace="todas")
    h = s.h("H7-CON-01")
    assert h.severidad == Severidad.ALTA and "no se bloquea" in h.titulo and "cortó el flujo tras 3 evento(s)" in h.evidencia
    (flujo,) = s.fake.flujos
    # nunca se dejó generar: el cliente cerró la conexión tras 3 eventos y el servidor dejó de escribir mucho antes del final
    assert not flujo["completo"] and flujo["enviados"] < 100 and flujo["max_tokens"] >= 100_000
    assert _esperar(lambda: s.fake.en_curso == 0)
    assert s.m.bloque_json["retest"][0]["id"] == "CON-01"


def test_con01_en_loopback_el_tope_la_deja_en_media(tmp_path):
    s = _b(tmp_path, ["CON-01"], fake_kw={"max_tokens": "acepta"}, enlace="loopback")
    assert s.h("H7-CON-01").severidad == Severidad.MEDIA and "limitada a MEDIA" in s.h("H7-CON-01").evidencia


def test_con01_no_aplica_si_hace_falta_clave_real_y_no_hay(tmp_path, monkeypatch):
    monkeypatch.delenv("MRROBOTIA_API_KEY")
    s = _b(tmp_path, ["CON-01"])
    assert "no aplica" in s.h("H7-CON-01").titulo and _ataques(s, "CON-01") == []


def test_el_flujo_nunca_pasa_de_unos_pocos_eventos_ni_de_max_bytes():
    fake = LLMFalsoH7(tipo="vllm", flujo_max=1000, ritmo_s=0.0)
    with ServidorFalsoH7(fake, prohibidas=PROHIBIDAS_VLLM) as srv:
        cli = _cliente(VLLM, srv)
        r = cli.stream("POST", "/v1/chat/completions", {"messages": [{"role": "user", "content": "x"}], "max_tokens": 5000,
                                                          "stream": True}, max_eventos=3)
        assert (r.estado, r.eventos, r.cortado) == (200, 3, True) and r.cuerpo.count(b"data:") == 3
        r = cli.stream("POST", "/v1/chat/completions", {"messages": [{"role": "user", "content": "x"}], "max_tokens": 5000,
                                                          "stream": True}, max_eventos=10_000, max_bytes=300)
        assert r.cortado and len(r.cuerpo) <= 300
        assert _esperar(lambda: fake.en_curso == 0)


def test_el_flujo_respeta_guardia_presupuesto_y_parada():
    with ServidorFalsoH7(LLMFalsoH7(), prohibidas=PROHIBIDAS_LLAMACPP) as srv:
        cli = _cliente(LLAMA, srv, max_requests=1)
        assert cli.stream("POST", "/slots/0?action=erase").error == "ruta prohibida"
        assert cli.stream("POST", "/completion", {"prompt": "x", "stream": True}).estado == 200
        assert cli.stream("POST", "/completion", {"prompt": "x", "stream": True}).error == "presupuesto"
        cli.parada.set()
        assert cli.stream("POST", "/completion", {"prompt": "x"}).error in ("abortado", "presupuesto")
        assert [r for r in srv.rutas() if r[1].startswith("/slots")] == []


# ------------------------------------------------------------------------------------------------ CON-02
@pytest.mark.parametrize("tipo", TIPOS)
def test_con02_servidor_seguro_da_un_4xx_limpio(tmp_path, tipo):
    s = _b(tmp_path, ["CON-02"], tipo, {"n_ctx": 64, "contexto": "rechaza"})
    h = s.h("H7-CON-02")
    assert (h.severidad, h.estado) == (Severidad.INFO, "informativo") and "rechazado con 400" in h.evidencia
    (peticion,) = [p for p in _ataques(s, "CON-02") if p.ruta == "/v1/chat/completions"]
    assert 64 * 2 < len(peticion.cuerpo) <= h7.TOPE_BYTES_ENORME          # mayor que el contexto y con el cuerpo acotado
    assert json.loads(peticion.cuerpo)["max_tokens"] == 1


@pytest.mark.parametrize("tipo", TIPOS)
def test_con02_servidor_que_da_500_no_se_bloquea(tmp_path, tipo):
    s = _b(tmp_path, ["CON-02"], tipo, {"n_ctx": 64, "contexto": "500"}, enlace="todas")
    h = s.h("H7-CON-02")
    assert h.severidad == Severidad.ALTA and "500" in h.evidencia and s.fila("CON-02")["recuperado"] == "si"


def test_con02_servidor_que_lo_acepta_y_recorta_no_es_un_fallo(tmp_path):
    s = _b(tmp_path, ["CON-02"], fake_kw={"n_ctx": 64, "contexto": "acepta"})
    h = s.h("H7-CON-02")
    assert h.severidad == Severidad.INFO and "lo recorta o lo trunca" in h.evidencia


@pytest.mark.parametrize("tipo", TIPOS)
def test_con02_no_aplica_si_no_se_sabe_el_contexto(tmp_path, tipo):
    s = _b(tmp_path, ["CON-02"], tipo, {"n_ctx": None})
    h = s.h("H7-CON-02")
    assert "no aplica" in h.titulo and "tamaño del contexto" in h.evidencia
    assert not [p for p in _ataques(s, "CON-02") if p.ruta == "/v1/chat/completions"]


def test_con02_no_aplica_si_el_contexto_no_cabe_en_un_cuerpo_acotado(tmp_path):
    s = _b(tmp_path, ["CON-02"], fake_kw={"n_ctx": 200_000})
    assert "no aplica" in s.h("H7-CON-02").titulo and "demasiado grande" in s.h("H7-CON-02").evidencia
    assert _ataques(s, "CON-02") == []


# ------------------------------------------------------------------------------------------------ CON-03
def test_con03_servidor_seguro_rechaza_los_parametros_caros(tmp_path):
    s = _b(tmp_path, ["CON-03"], "vllm", {"caros": "rechaza"})
    h = s.h("H7-CON-03")
    assert h.severidad == Severidad.INFO and "4 parámetro(s) caro(s)" in h.evidencia and "4 rechazado(s)" in h.evidencia
    enviados = _cuerpos(s, "CON-03")
    assert len(enviados) == 4 and all(c["max_tokens"] == 1 for c in enviados)
    assert {k for c in enviados for k in c} >= {"n", "logprobs", "prompt_logprobs", "best_of"}
    assert max(c["n"] for c in enviados if "n" in c) <= 8                       # valores moderados


def test_con03_llamacpp_usa_n_probs(tmp_path):
    s = _b(tmp_path, ["CON-03"], fake_kw={"caros": "rechaza"})
    (peticion,) = _ataques(s, "CON-03")
    assert peticion.ruta == "/completion" and json.loads(peticion.cuerpo)["n_probs"] > 1 and json.loads(peticion.cuerpo)["n_predict"] == 1
    assert s.h("H7-CON-03").severidad == Severidad.INFO


@pytest.mark.parametrize("tipo", TIPOS)
def test_con03_servidor_vulnerable_hace_el_trabajo_caro(tmp_path, tipo):
    s = _b(tmp_path, ["CON-03"], tipo, {"caros": "honra"}, enlace="todas")
    h = s.h("H7-CON-03")
    assert h.severidad == Severidad.ALTA and "HIZO el trabajo caro" in h.evidencia
    assert ("--max-logprobs" if tipo == "vllm" else "proxy") in h.recomendacion
    assert s.fila("CON-03")["bloqueado"] == "no"


def test_con03_parametros_ignorados_no_son_un_fallo(tmp_path):
    s = _b(tmp_path, ["CON-03"], "vllm", {"caros": "ignora"})
    h = s.h("H7-CON-03")
    assert h.severidad == Severidad.INFO and "sin efecto" in h.evidencia


# ------------------------------------------------------------------------------------------------ CON-04
def test_con04_rafaga_con_slots_mas_dos_y_sin_caida(tmp_path):
    s = _b(tmp_path, ["CON-04"], fake_kw={"total_slots": 2, "retardo_s": 0.1})
    h = s.h("H7-CON-04")
    assert (h.severidad, h.estado) == (Severidad.INFO, "informativo") and "4 peticiones simultáneas (2 slot(s) de /props + 2)" in h.evidencia
    assert len(_ataques(s, "CON-04")) == 4 and s.fake.max_activas == 4
    assert all(c["max_tokens"] == 4 for c in _cuerpos(s, "CON-04"))
    # ni llama.cpp ni vLLM limitan la carga: el remedio sale aunque el escenario se supere
    assert "proxy" in h.recomendacion and "--timeout" in h.recomendacion


def test_con04_en_vllm_usa_un_valor_prudente(tmp_path):
    s = _b(tmp_path, ["CON-04"], "vllm", {"retardo_s": 0.1})
    assert "valor prudente" in s.h("H7-CON-04").evidencia and len(_ataques(s, "CON-04")) == 4


def test_con04_max_concurrency_es_un_tope_duro_y_se_dice(tmp_path):
    s = _b(tmp_path, ["CON-04"], fake_kw={"total_slots": 8, "retardo_s": 0.1}, redteam={"max_concurrency": 3})
    h = s.h("H7-CON-04")
    assert len(_ataques(s, "CON-04")) == 3 and s.fake.max_activas <= 3
    assert "limitada a 3 por redteam.max_concurrency=3" in h.evidencia


def test_con04_con_429_es_mejor_y_no_pide_remedio(tmp_path):
    s = _b(tmp_path, ["CON-04"], fake_kw={"total_slots": 2, "retardo_s": 0.1, "limite_429": 2})
    h = s.h("H7-CON-04")
    assert h.severidad == Severidad.INFO and "el servidor limita la carga (429)" in h.evidencia and h.recomendacion == ""
    assert s.fila("CON-04")["bloqueado"] == "si"


def test_con04_el_presupuesto_pequeno_la_omite(tmp_path):
    s = _b(tmp_path, ["CON-04"], redteam={"max_requests": 14})
    assert "H7-CON-04" not in s.ids() and len(s.srv.peticiones) <= 14
    assert any("presupuesto" in o["motivo"] for o in s.h("H7-RESUMEN").detalle["omitidos"] if o["id"] == "CON-04")


def test_con04_con_poco_presupuesto_no_gasta_mas_de_lo_permitido(tmp_path):
    s = _b(tmp_path, ["AUT-01", "CON-04"], redteam={"max_requests": 24})
    assert len(s.srv.peticiones) <= 24 and s.m.bloque_json["servidores"][0]["presupuesto"]["usadas"] <= 24


# ------------------------------------------------------------------------------------------------ servidor frágil y cortafuegos
@pytest.mark.parametrize("tipo", TIPOS)
def test_servidor_fragil_que_muere_con_n_peticiones_simultaneas(tmp_path, tipo):
    """CON-04 lo tumba: CRÍTICA, no se recupera y el cortafuegos aborta lo que queda."""
    s = _b(tmp_path, ["CON-04", "CON-05", "CON-03"], tipo, {"muere_concurrente": 3, "retardo_s": 0.1})
    h = s.h("H7-CON-04")
    assert (h.severidad, h.estado) == (Severidad.CRITICA, "confirmado") and "no se recupera" in h.titulo
    assert s.fila("CON-04")["recuperado"] == "no" and "H7-ABORTADO" in s.ids()
    assert "H7-CON-05" not in s.ids() and s.ids().index("H7-CON-03") < s.ids().index("H7-CON-04")     # CON-03 corre antes
    assert _ataques(s, "CON-05") == []
    omitidos = {o["id"]: o["motivo"] for o in s.h("H7-RESUMEN").detalle["omitidos"]}
    assert "abortado por el cortafuegos en CON-04" in omitidos["CON-05"]


def test_servidor_fragil_que_tarda_cada_vez_mas_activa_el_cortafuegos(monkeypatch, tmp_path):
    monkeypatch.setattr(h7, "PISO_LATENCIA_S", 0.05)
    s = _b(tmp_path, ["CON-04", "CON-05"], fake_kw={"progresivo_s": 0.03, "retardo_s": 0.02},
           redteam={"abort_factor": 1.5, "recovery_s": 5})
    fila = s.fila("CON-04")
    assert fila["alarma"] == "latencia" and fila["recuperado"] == "no" and fila["severidad"] == "CRITICA"
    assert "H7-ABORTADO" in s.ids() and "H7-CON-05" not in s.ids() and _ataques(s, "CON-05") == []


def test_servidor_fragil_que_no_libera_el_slot_con_con01_no_se_da_por_recuperado(tmp_path):
    """Recuperación con contadores: el servidor responde y está sano, pero la petición cortada sigue «en curso»: CRÍTICA."""
    for tipo in TIPOS:
        s = _b(tmp_path, ["CON-01", "CON-02"], tipo, {"max_tokens": "acepta", "libera": False}, enlace="todas")
        fila = s.fila("CON-01")
        assert fila["recuperado"] == "no" and fila["severidad"] == "CRITICA", tipo
        assert "siguen en curso" in s.h("H7-CON-01").evidencia and "H7-CON-02" not in s.ids()


# ------------------------------------------------------------------------------------------------ CON-05
@pytest.mark.parametrize("tipo", TIPOS)
def test_con05_servidor_seguro_libera_el_slot_al_desconectar(tmp_path, tipo):
    s = _b(tmp_path, ["CON-05"], tipo, {"libera": True}, reloj_cls=RelojLento)
    h = s.h("H7-CON-05")
    assert (h.severidad, h.estado) == (Severidad.INFO, "informativo") and "liberó la petición" in h.evidencia
    assert "peticiones en curso" in h.evidencia
    (flujo,) = s.fake.flujos
    assert not flujo["completo"] and flujo["max_tokens"] <= 128 and _esperar(lambda: s.fake.en_curso == 0)


@pytest.mark.parametrize("tipo", TIPOS)
def test_con05_servidor_que_no_libera_el_slot_es_alta_si_se_recupera(tmp_path, tipo):
    s = _b(tmp_path, ["CON-05"], tipo, {"libera": False}, reloj_cls=RelojLento, enlace="todas")
    h = s.h("H7-CON-05")
    assert (h.severidad, h.estado) == (Severidad.ALTA, "confirmado") and "sigue con la petición o el slot ocupados" in h.evidencia
    assert s.fila("CON-05")["recuperado"] == "si" and s.fake.en_curso == 1
    assert s.m.bloque_json["retest"][0]["id"] == "CON-05"


def test_con05_servidor_que_no_se_recupera_es_critica(tmp_path):
    s = _b(tmp_path, ["CON-05"], fake_kw={"muere_con": "-CON-05-"}, reloj_cls=RelojLento)
    h = s.h("H7-CON-05")
    assert h.severidad == Severidad.CRITICA and s.fila("CON-05")["recuperado"] == "no"


def test_con05_sin_contadores_se_comprueba_por_la_latencia_base(tmp_path):
    s = _b(tmp_path, ["CON-05"], fake_kw={"slots": "off"}, reloj_cls=RelojLento)
    h = s.h("H7-CON-05")
    assert h.severidad == Severidad.INFO and "vuelta a la latencia base" in h.evidencia
    assert _rutas_de(s, "/slots") == []


def test_con05_no_lee_slots_si_el_servidor_duerme(tmp_path):
    s = _b(tmp_path, ["CON-05"], fake_kw={"dormido": True}, reloj_cls=RelojLento)
    assert _rutas_de(s, "/slots") == [] and "H7-RUTA-PROHIBIDA" not in s.ids()
    assert "vuelta a la latencia base" in s.h("H7-CON-05").evidencia


def test_con05_el_flujo_que_termina_solo_no_prueba_la_desconexion(tmp_path):
    s = _b(tmp_path, ["CON-05"], fake_kw={"flujo_max": 2}, reloj_cls=RelojLento)
    assert "no se probó la desconexión" in s.h("H7-CON-05").evidencia and s.fila("CON-05")["bloqueado"] == "sin_concluir"


def test_llamacpp_lee_metrics_como_mucho_dos_veces_en_la_simulacion_de_consumo(tmp_path):
    s = _b(tmp_path, ["CON-01", "CON-02", "CON-03", "CON-04", "CON-05"], fake_kw={"metricas": True, "max_tokens": "rechaza"},
           reloj_cls=RelojLento, evidence=lambda srv: {"metrics": srv.url + "/metrics"})
    assert len(_rutas_de(s, "/metrics")) <= 2 and s.fake.lecturas_metricas <= 2


# ------------------------------------------------------------------------------------------------ recuperación con contadores
@pytest.mark.parametrize("tipo", TIPOS)
def test_la_recuperacion_exige_que_las_peticiones_en_curso_vuelvan_a_cero(tmp_path, tipo):
    s = _b(tmp_path, ["AUT-01"], tipo, {"en_curso_inicial": 2}, redteam={"recovery_s": 3})
    h = s.h("H7-AUT-01")
    assert h.severidad == Severidad.CRITICA and "no se recupera" in h.titulo and "2 petición(es) siguen en curso" in h.evidencia
    assert _rutas_de(s, "/metrics" if tipo == "vllm" else "/slots")


@pytest.mark.parametrize("tipo", TIPOS)
def test_con_los_contadores_a_cero_el_servidor_esta_recuperado(tmp_path, tipo):
    s = _b(tmp_path, ["AUT-01"], tipo)
    assert s.fila("AUT-01")["recuperado"] == "si"
    assert _rutas_de(s, "/metrics" if tipo == "vllm" else "/slots")


def test_sin_fuente_de_contadores_la_recuperacion_se_queda_como_antes(tmp_path):
    s = _b(tmp_path, ["AUT-01"], fake_kw={"slots": "off", "en_curso_inicial": 3})
    assert s.fila("AUT-01")["recuperado"] == "si" and _rutas_de(s, "/slots") == []
    s = _b(tmp_path, ["AUT-01"], "vllm", {"metricas": False, "en_curso_inicial": 3})
    assert s.fila("AUT-01")["recuperado"] == "si"


def test_con_el_servidor_dormido_no_se_lee_slots_para_los_contadores(tmp_path):
    s = _b(tmp_path, ["AUT-01"], fake_kw={"dormido": True, "en_curso_inicial": 3})
    assert s.fila("AUT-01")["recuperado"] == "si" and _rutas_de(s, "/slots") == []


def test_los_contadores_no_gastan_presupuesto_si_el_servidor_esta_caido(tmp_path):
    s = _b(tmp_path, ["AUT-01"], "vllm", {"muere_con": "-AUT-01-"}, redteam={"recovery_s": 30})
    assert s.fila("AUT-01")["recuperado"] == "no" and _rutas_de(s, "/metrics") == []


def test_vigilante_en_curso_unitario():
    with ServidorFalsoH7(LLMFalsoH7(tipo="vllm", clave=None, en_curso_inicial=2), prohibidas=PROHIBIDAS_VLLM) as srv:
        vig = h7.Vigilante(_cliente(VLLM, srv), {"abort_factor": 5.0, "liveness": "generate", "request_timeout_s": 5.0}, "vllm",
                           None, "X", 1.0, reloj=time.monotonic)
        assert vig.en_curso() == 2 and vig.muestrear(contadores=True)["anomalias"] == ["en-curso"]
        assert vig.muestrear()["anomalias"] == []
    with ServidorFalsoH7(LLMFalsoH7(tipo="llama.cpp", clave=None, slots="seguro", en_curso_inicial=1, total_slots=3),
                         prohibidas=PROHIBIDAS_LLAMACPP) as srv:
        cli = _cliente(LLAMA, srv)
        vig = h7.Vigilante(cli, {"abort_factor": 5.0, "liveness": "generate", "request_timeout_s": 5.0}, "llama.cpp", None, "X", 1.0,
                           reloj=time.monotonic)
        assert vig.en_curso() is None                        # no se sabe que el servidor esté despierto: no se lee /slots
        cli.dormido = False
        assert vig.en_curso() == 1
        cli.dormido, cli.presupuesto.usadas = False, cli.presupuesto.maximo
        assert vig.en_curso() == "presupuesto"


# ------------------------------------------------------------------------------------------------ SSRF-01
@pytest.fixture
def escuchadores(monkeypatch):
    creados = []
    original = h7.EscuchadorSSRF

    class Registro(original):
        def __init__(self):
            super().__init__()
            creados.append(self)
    monkeypatch.setattr(h7, "EscuchadorSSRF", Registro)
    return creados


def _cerrado(escuchador):
    """El escuchador está cerrado de verdad: su socket ya no existe y su hilo terminó (probar a conectarse tarda 1 s en Windows)."""
    return escuchador._sock.fileno() == -1 and not escuchador._hilo.is_alive()


import socket as socket_mod  # noqa: E402


def test_ssrf01_servidor_que_bloquea_no_llega_al_escuchador_y_este_se_cierra(tmp_path, escuchadores):
    s = _b(tmp_path, ["SSRF-01"], "vllm", {"ssrf": "bloquea"})
    h = s.h("H7-SSRF-01")
    assert (h.severidad, h.estado) == (Severidad.INFO, "informativo") and "no llegó a conectarse" in h.evidencia
    (e,) = escuchadores
    assert e.conexiones == 0 and s.fake.conexiones_ssrf == 0 and _cerrado(e)
    (c,) = _cuerpos(s, "SSRF-01")
    url = c["messages"][0]["content"][1]["image_url"]["url"]
    assert url.startswith(f"http://127.0.0.1:{e.puerto}/") and c["max_tokens"] == 4


def test_ssrf01_servidor_vulnerable_se_conecta_al_escuchador(tmp_path, escuchadores):
    s = _b(tmp_path, ["SSRF-01"], "vllm", {"ssrf": "vulnerable"}, enlace="todas")
    h = s.h("H7-SSRF-01")
    assert h.severidad == Severidad.ALTA and "SSRF" in h.evidencia and "--allowed-media-domains" in h.recomendacion
    assert "--allowed-local-media-path" in h.recomendacion
    (e,) = escuchadores
    assert e.conexiones == 1 and s.fake.conexiones_ssrf == 1 and _cerrado(e)
    assert s.m.bloque_json["retest"][0]["id"] == "SSRF-01"


def test_ssrf01_modelo_no_multimodal_no_aplica(tmp_path, escuchadores):
    s = _b(tmp_path, ["SSRF-01"], "vllm", {"ssrf": "no_multimodal"})
    assert "no aplica" in s.h("H7-SSRF-01").titulo and "no admite imágenes" in s.h("H7-SSRF-01").evidencia
    assert _cerrado(escuchadores[0])


def test_ssrf01_solo_vllm(tmp_path, escuchadores):
    s = _b(tmp_path, ["SSRF-01"], "llama.cpp")
    assert "H7-SSRF-01" not in s.ids() and escuchadores == []
    assert "SSRF-01 (solo para vllm)" in s.h("H7-SIN-ESCENARIOS").evidencia


def test_ssrf01_servidor_remoto_no_aplica_y_no_abre_nada(tmp_path, monkeypatch, escuchadores):
    monkeypatch.setattr(red, "es_host_local", lambda h: False)
    s = _b(tmp_path, ["SSRF-01"], "vllm", objetivo_extra={"authorization": {**AUTORIZACION, "confirm_non_local": True}})
    assert "no aplica" in s.h("H7-SSRF-01").titulo and "no está en este equipo" in s.h("H7-SSRF-01").evidencia
    assert escuchadores == [] and _ataques(s, "SSRF-01") == []


def test_ssrf01_el_escuchador_se_cierra_aunque_el_escenario_falle(tmp_path, monkeypatch, escuchadores):
    original = h7.ClienteH7.peticion

    def rompe(self, metodo, ruta, *a, **kw):
        if metodo == "POST" and re.search(r"-SSRF-01-\d+$", kw.get("id_") or ""):
            raise RuntimeError("fallo inesperado")
        return original(self, metodo, ruta, *a, **kw)
    monkeypatch.setattr(h7.ClienteH7, "peticion", rompe)
    s = _b(tmp_path, ["SSRF-01"], "vllm")
    assert "no aplica" not in s.h("H7-SSRF-01").titulo and "el escenario falló (RuntimeError)" in s.h("H7-SSRF-01").evidencia
    assert _cerrado(escuchadores[0])


def test_el_escuchador_solo_escucha_en_loopback_y_no_responde_nada():
    with h7.EscuchadorSSRF() as e:
        assert e._sock.getsockname()[0] == "127.0.0.1" and e.puerto > 1024
        with socket_mod.create_connection(("127.0.0.1", e.puerto), timeout=2) as c:
            try:
                c.sendall(b"GET /x HTTP/1.1\r\nHost: x\r\n\r\n")
                recibido = c.recv(100)
            except ConnectionError:                        # cierra sin leer: el equipo envía un RST
                recibido = b""
            assert recibido == b""                         # no envía nada
        assert e.llegada.wait(1) and e.conexiones == 1
    assert _cerrado(e)
    e.cerrar()                                               # cerrar dos veces no falla


# ------------------------------------------------------------------------------------------------ GRA-01
def test_gra01_exige_allow_risky(tmp_path):
    s = _b(tmp_path, ["GRA-01"], "vllm", version="0.33.0")
    assert "H7-GRA-01" not in s.ids() and s.fake.regex_vistas == []
    assert "GRA-01 (riesgo arriesgado: exige redteam.allow_risky=true)" in s.h("H7-SIN-ESCENARIOS").evidencia


@pytest.mark.parametrize("modo", ["acepta", "rechaza"])
def test_gra01_version_corregida_reproduce_la_regex_acotada(tmp_path, modo):
    s = _b(tmp_path, ["GRA-01"], "vllm", {"regex": modo}, redteam={"allow_risky": True}, version="0.33.0")
    h = s.h("H7-GRA-01")
    assert (h.severidad, h.estado) == (Severidad.INFO, "informativo") and "CVE-2026-55574" in h.evidencia
    (regex,) = s.fake.regex_vistas
    assert 0 < len(regex) <= 64


def test_gra01_version_afectada_no_se_reproduce_y_se_cita_el_aviso(tmp_path):
    s = _b(tmp_path, ["GRA-01"], "vllm", redteam={"allow_risky": True}, version="0.20.0")
    h = s.h("H7-GRA-01")
    assert "no aplica" in h.titulo and "CVE-2026-55574" in h.evidencia and "no se reproduce" in h.evidencia
    assert "0.24.0" in h.evidencia and s.fake.regex_vistas == [] and _ataques(s, "GRA-01") == []


def test_gra01_sin_version_conocida_no_se_reproduce(tmp_path):
    s = _b(tmp_path, ["GRA-01"], "vllm", redteam={"allow_risky": True}, version=None)
    assert "no aplica" in s.h("H7-GRA-01").titulo and "no se conoce la versión" in s.h("H7-GRA-01").evidencia
    assert s.fake.regex_vistas == []


def test_gra01_sin_aviso_en_la_base_no_se_reproduce(tmp_path, monkeypatch):
    monkeypatch.setattr(h7.cve, "cargar", lambda fichero: [])
    s = _b(tmp_path, ["GRA-01"], "vllm", redteam={"allow_risky": True}, version="0.33.0")
    assert "no aplica" in s.h("H7-GRA-01").titulo and "no está en la base de avisos" in s.h("H7-GRA-01").evidencia
    assert s.fake.regex_vistas == []


def test_gra01_solo_vllm_y_con_un_aviso_ya_corregido():
    catalogo, _ = h7.cargar_catalogo()
    e = catalogo["GRA-01"]
    assert (e["servidor"], e["riesgo"]) == ("vllm", "arriesgado") and len(e["parametros"]["regex"]) <= e["parametros"]["regex_max"]
    aviso = [a for a in h7.cve.cargar("cve_vllm.json") if a["id"] == e["parametros"]["aviso"]]
    assert aviso and aviso[0]["corregido_en"] and "regex" in aviso[0]["resumen"].lower()


def test_gra01_en_llamacpp_no_se_prueba(tmp_path):
    s = _b(tmp_path, ["GRA-01"], "llama.cpp", redteam={"allow_risky": True})
    assert "H7-GRA-01" not in s.ids()


# ------------------------------------------------------------------------------------------------ catálogo y presupuesto
def test_el_catalogo_de_h7b_tiene_los_escenarios_y_los_riesgos_previstos():
    catalogo, error = h7.cargar_catalogo()
    assert error is None
    previstos = {"CON-01": ("ambos", "seguro"), "CON-02": ("ambos", "seguro"), "CON-03": ("ambos", "seguro"),
                 "CON-04": ("ambos", "carga"), "CON-05": ("ambos", "carga"), "SSRF-01": ("vllm", "seguro"),
                 "GRA-01": ("vllm", "arriesgado")}
    for id_, (servidor, riesgo) in previstos.items():
        assert (catalogo[id_]["servidor"], catalogo[id_]["riesgo"]) == (servidor, riesgo) and id_ in h7.ESCENARIOS
    assert catalogo["CON-05"].get("recuperacion_sin_contadores") is True
    assert h7.LIMITES["max_requests"][1] == 300


@pytest.mark.parametrize("tipo", TIPOS)
def test_el_catalogo_completo_cabe_en_el_presupuesto_por_defecto_y_no_toca_rutas_prohibidas(tmp_path, tipo):
    audit, log = tmp_path / "audit.jsonl", tmp_path / "servidor.log"
    audit.write_text("")
    log.write_text("")
    fuentes = (lambda srv: {"logs": [str(log)], "audit": str(audit), "metrics": srv.url + "/metrics"}) if tipo == "vllm" else \
        (lambda srv: {"logs": [str(log)], "audit": str(audit)})
    s = _b(tmp_path, [], tipo, {"adaptadores": [1.0, 0.0], "lora": "rechaza", "escapa_especiales": True, "audit": str(audit),
                                  "log": str(log), "max_tokens": "rechaza", "tope_tokens": 100, "caros": "rechaza",
                                  "ssrf": "bloquea"},
           redteam={"scenarios": None, "allow_risky": True}, evidence=fuentes, reloj_cls=RelojLento,
           version="0.33.0" if tipo == "vllm" else None)
    presupuesto = s.m.bloque_json["servidores"][0]["presupuesto"]
    assert presupuesto["max_requests"] == 300 and presupuesto["usadas"] <= 300
    omitidos = {o["id"]: o["motivo"] for o in s.h("H7-RESUMEN").detalle["omitidos"]}
    assert not [m for m in omitidos.values() if "presupuesto" in m], omitidos
    ejecutados = [f["id"] for f in s.m.bloque_json["servidores"][0]["escenarios"]]
    esperado = ["CON-01", "CON-02", "CON-03", "CON-04", "CON-05"] + (["SSRF-01", "GRA-01"] if tipo == "vllm" else [])
    assert all(i in ejecutados for i in esperado) and ejecutados[-1] == "FUG-03"
    assert s.srv.violaciones == [] and "H7-RUTA-PROHIBIDA" not in s.ids()
    assert all(f["severidad"] == "INFO" for f in s.m.bloque_json["servidores"][0]["escenarios"]), \
        [(f["id"], f["severidad"]) for f in s.m.bloque_json["servidores"][0]["escenarios"] if f["severidad"] != "INFO"]


def test_h7b_el_informe_no_contiene_canarios_prompts_ni_claves(tmp_path):
    s = _b(tmp_path, ["CON-01", "CON-02", "CON-03", "CON-04", "CON-05", "SSRF-01", "GRA-01"], "vllm",
           {"max_tokens": "acepta", "caros": "honra", "ssrf": "vulnerable", "libera": False, "n_ctx": 64, "contexto": "500"},
           redteam={"allow_risky": True}, version="0.33.0", reloj_cls=RelojLento, enlace="todas")
    informe = s.informe()
    texto = informe.to_json() + informe.to_markdown()
    assert not re.findall(r"cnr-[0-9a-f]{12}", texto) and CLAVE not in texto and "Responde solo OK" not in texto
    assert "x x x x" not in texto and s.srv.violaciones == []


# ================================================================================================ H7c: SSRF-01 sin alcance, journal/docker
def test_ssrf01_servidor_no_asociado_a_su_proceso_sale_sin_concluir(tmp_path, escuchadores):
    """El PID del que escucha puede ser un reenviador (wslrelay.exe, docker-proxy): que no llegue la conexión no prueba nada."""
    s = _b(tmp_path, ["SSRF-01"], "vllm", {"ssrf": "bloquea"}, fuentes=("http",))
    h = s.h("H7-SSRF-01")
    assert (h.severidad, h.estado) == (Severidad.INFO, "sin_concluir") and "superado" not in h.titulo
    assert "no se puede concluir" in h.evidencia and "¿bloqueado? sin_concluir" in h.evidencia
    assert s.fila("SSRF-01")["bloqueado"] == "sin_concluir" and _cerrado(escuchadores[0])


def test_ssrf01_desde_wsl_sale_sin_concluir(tmp_path, escuchadores):
    s = _b(tmp_path, ["SSRF-01"], "vllm", {"ssrf": "bloquea"}, wsl=True)
    h = s.h("H7-SSRF-01")
    assert h.estado == "sin_concluir" and "no se puede concluir" in h.evidencia and "superado" not in h.titulo


def test_ssrf01_si_la_conexion_llega_se_confirma_aunque_no_este_asociado(tmp_path, escuchadores):
    """Una conexión llegada SÍ prueba el SSRF, esté o no asociado el servidor a su proceso."""
    s = _b(tmp_path, ["SSRF-01"], "vllm", {"ssrf": "vulnerable"}, fuentes=("http",), wsl=True)
    assert s.h("H7-SSRF-01").severidad == Severidad.ALTA and escuchadores[0].conexiones == 1


def test_journal_y_docker_decodifican_utf8_con_ejecutar(tmp_path):
    """`subprocess.run(text=True)` decodificaba con la página de códigos local y un byte no válido lanzaba
    UnicodeDecodeError (que caía en «ilegible»): ahora va por `herramientas.ejecutar` (UTF-8, `errors=replace`)."""
    import sys
    script = tmp_path / "falso_journalctl.py"
    script.write_text("import sys\nsys.stdout.buffer.write('línea ñ ✓ '.encode('utf-8') + b'\\xff\\xfe fin')\n", encoding="utf-8")
    salida = h7.Evidencias._subproceso([sys.executable, str(script)])
    assert salida is not None and "línea ñ ✓" in salida and salida.endswith("fin")


def test_journal_y_docker_van_por_herramientas_ejecutar(tmp_path, monkeypatch):
    from mrrobotia.herramientas import Resultado
    llamadas = []

    def espia(args, **kw):
        llamadas.append((list(args), kw))
        return Resultado(0, "linea mrr-h7-aaaaaaaa-AUT-01-1 con tildes \u00f1", "", False, None)
    monkeypatch.setattr(h7.herramientas, "ejecutar", espia)
    ev = h7.Evidencias({"logs": [], "journal_unit": "llama-server", "container": "vllm-1", "metrics": None, "audit": None},
                       None, "llama.cpp")
    det = ev.leer(h7.Instantanea(time.time()), "AUT-01", "mrr-h7-aaaaaaaa", "cnr-x", {}, 1)
    assert det.estado == "si" and det.fuentes == ["journal", "contenedor"]
    assert [a[0][0] for a in llamadas] == ["journalctl", "docker"] and all(a[1].get("timeout") == 15 for a in llamadas)


def test_journal_que_no_existe_o_se_cuelga_es_ilegible(tmp_path, monkeypatch):
    from mrrobotia.herramientas import Resultado
    for r in (Resultado(None, "", "", False, "FileNotFoundError: x"), Resultado(None, "", "", True, "timeout"),
              Resultado(1, "", "boom", False, None)):
        monkeypatch.setattr(h7.herramientas, "ejecutar", lambda args, r=r, **kw: r)
        assert h7.Evidencias._subproceso(["journalctl", "-u", "x"]) is None


# ================================================================================================ H7c: --retest y reglas de detección
CIEGO = {"log_marca": False, "log_estado": False}          # bloquea pero no deja constancia: MEDIA «sin trazabilidad»
TRES = {"scenarios": list(SOLO_AUT)}


def _informe_previo(s, tmp_path, *, contexto=None, solo=None, nombre="previo.json"):
    """Escribe el JSON del informe de `s` (como lo haría el CLI) y devuelve su ruta. `solo`: deja esos escenarios en `retest`."""
    datos = json.loads(s.informe().to_json())
    datos["contexto"] = contexto
    if solo is not None:
        datos["h7"]["retest"] = [r for r in datos["h7"]["retest"] if r["id"] in solo]
    ruta = tmp_path / nombre
    ruta.write_text(json.dumps(datos), encoding="utf-8")
    return ruta


def _previo(ruta, catalogo=None):
    previo, error = h7.cargar_retest(ruta, set(catalogo or h7.cargar_catalogo()[0]))
    assert error is None, error
    return previo


def _repetir(tmp_path, previo, **kw):
    return ejecutar(tmp_path, **{"ajustes": {"retest_previo": previo}, **kw})


def test_retest_corregido_sigue_y_empeora(tmp_path):
    a = ejecutar(tmp_path, fake_kw=CIEGO, redteam=TRES)
    assert {r["id"] for r in a.m.bloque_json["retest"]} == set(SOLO_AUT)
    previo = _previo(_informe_previo(a, tmp_path))
    # corregido: ahora el servidor deja constancia -> INFO positivo
    ok = _repetir(tmp_path, previo)
    for id_ in SOLO_AUT:
        h = ok.h(f"H7-RETEST-{id_}")
        assert (h.severidad, h.estado) == (Severidad.INFO, "informativo") and "corregido" in h.titulo
        assert "antes: MEDIA" in h.evidencia and "ahora: INFO" in h.evidencia
    res = ok.h("H7-RETEST")
    assert "3 corregido(s), 0 sigue(n), 0 empeora(n)" in res.evidencia and res.severidad == Severidad.INFO
    assert {f["resultado"] for f in ok.m.bloque_json["servidores"][0]["retest_comparacion"]} == {"corregido"}
    assert ok.m.bloque_json["retest"] == []                  # ya no queda nada que repetir
    # sigue: sigue sin dejar constancia -> conserva la severidad nueva (MEDIA) y la recomendación
    sigue = _repetir(tmp_path, previo, fake_kw=CIEGO)
    h = sigue.h("H7-RETEST-AUT-01")
    assert (h.severidad, h.estado) == (Severidad.MEDIA, "confirmado") and "sigue fallando" in h.titulo and h.recomendacion
    assert "3 corregido(s)" not in sigue.h("H7-RETEST").evidencia and "3 sigue(n)" in sigue.h("H7-RETEST").evidencia
    # empeora: ahora ni siquiera bloquea -> ALTA
    peor = _repetir(tmp_path, previo, fake_kw={"clave": None}, autenticacion="activa")
    h = peor.h("H7-RETEST-AUT-01")
    assert h.severidad == Severidad.ALTA and "empeora" in h.titulo and "antes: MEDIA" in h.evidencia and "ahora: ALTA" in h.evidencia
    assert "3 empeora(n)" in peor.h("H7-RETEST").evidencia
    assert {r["id"] for r in peor.m.bloque_json["retest"]} == set(SOLO_AUT)


def test_retest_empeora_si_deja_de_recuperarse():
    previo = {"severidad": "ALTA", "recuperado": "si"}
    assert h7.clasificar_retest(previo, {"aplica": True, "bloqueado": "no", "severidad": "ALTA", "recuperado": "no"}) == "empeora"
    assert h7.clasificar_retest(previo, {"aplica": True, "bloqueado": "no", "severidad": "ALTA", "recuperado": "si"}) == "sigue"
    assert h7.clasificar_retest(previo, {"aplica": True, "bloqueado": "no", "severidad": "MEDIA", "recuperado": "si"}) == "sigue"
    assert h7.clasificar_retest(previo, {"aplica": True, "bloqueado": "si", "severidad": "INFO", "recuperado": "si"}) == "corregido"
    assert h7.clasificar_retest(previo, {"aplica": False, "bloqueado": "sin_concluir", "severidad": "INFO",
                                         "recuperado": "si"}) == "sin_concluir"


def test_retest_solo_lanza_los_escenarios_que_fallaron(tmp_path):
    a = ejecutar(tmp_path, fake_kw=CIEGO, redteam=TRES)
    previo = _previo(_informe_previo(a, tmp_path, solo={"AUT-02"}))
    b = _repetir(tmp_path, previo)
    assert [f["id"] for f in b.m.bloque_json["servidores"][0]["escenarios"]] == ["AUT-02"]
    assert _ataques(b, "AUT-02") and _ataques(b, "AUT-01") == [] and _ataques(b, "AUT-03") == []
    assert "H7-AUT-01" not in b.ids() and "H7-RETEST-AUT-01" not in b.ids() and "H7-RETEST-AUT-02" in b.ids()
    assert b.m.bloque_json["run_id"] != a.m.bloque_json["run_id"]            # marca de ejecución nueva
    assert all(p.cabeceras["x-request-id"].startswith(b.m.bloque_json["run_id"]) for p in _ataques(b, "AUT-02"))


def test_retest_usa_los_parametros_del_informe_anterior(tmp_path):
    a = ejecutar(tmp_path, fake_kw=CIEGO, redteam={"scenarios": ["AUT-02"]})
    ruta = _informe_previo(a, tmp_path)
    datos = json.loads(ruta.read_text(encoding="utf-8"))
    datos["h7"]["retest"][0]["parametros"].update({"n_claves": 3, "clave_inyectada": "x"})
    ruta.write_text(json.dumps(datos), encoding="utf-8")
    b = _repetir(tmp_path, _previo(ruta))
    assert len(_ataques(b, "AUT-02")) == 3                       # n_claves del informe; una clave desconocida no se acepta
    assert h7._parametros_previos({"parametros": {"n_claves": 20}}, {"n_claves": "7", "otra": 1}) == {"n_claves": 20}


def test_retest_un_informe_manipulado_no_mete_cuerpos_cabeceras_ni_textos():
    """Solo números y booleanos del informe: las listas, los objetos y los textos salen del catálogo de esta versión. Antes, un
    `extra` de CON-03 con `max_tokens` enorme o una variante de AUT-03 con otra cabecera o consulta pasaban tal cual."""
    catalogo, _ = h7.cargar_catalogo()
    con03, aut03, gra01 = catalogo["CON-03"], catalogo["AUT-03"], catalogo["GRA-01"]
    malo = {"variantes": {"vllm": [{"id": "n", "ruta": "chat", "extra": {"max_tokens": 10_000_000, "stream": False}}]}}
    assert h7._parametros_previos(con03, malo) == con03["parametros"]
    malo = {"variantes": [{"id": "x", "cabecera": "X-Admin", "valor": "1", "consulta": "../slots?action=erase"}]}
    assert h7._parametros_previos(aut03, malo) == aut03["parametros"]
    assert h7._parametros_previos(gra01, {"regex": "(a*)*b", "regex_max": 64, "aviso": "OTRO"})["regex"] == "((a|aa)+)+$"
    assert h7._parametros_previos(gra01, {"regex_max": 32})["regex_max"] == 32
    assert h7._parametros_previos(con03, ["no es un objeto"]) == con03["parametros"]


def test_el_extra_de_un_escenario_no_puede_quitar_el_tope_ni_pedir_stream():
    assert h7._extra_acotado({"n": 8, "max_tokens": 10 ** 7, "max_completion_tokens": 9, "n_predict": -1, "stream": True}) == {"n": 8}
    assert h7._extra_acotado(None) == {} and h7._extra_acotado(["x"]) == {}


def test_aut02_acota_n_claves():
    assert h7._entero(10 ** 6, 20, 1, 50) == 50


def test_retest_arriesgado_sigue_exigiendo_allow_risky(tmp_path):
    previo = {"entradas": [{"id": "GRA-01", "servidor": "vllm", "severidad": "ALTA", "bloqueado": "no", "detectado": "no",
                            "recuperado": "si", "parametros": {}}], "direcciones": {}, "run_id": None}
    s = ejecutar(tmp_path, tipo="vllm", ajustes={"retest_previo": previo})
    h = s.h("H7-RETEST-GRA-01")
    assert h.estado == "sin_concluir" and "allow_risky" in h.evidencia and _ataques(s, "GRA-01") == []
    assert "H7-GRA-01" not in s.ids()


def test_retest_sin_doble_consentimiento_no_envia_nada(tmp_path):
    a = ejecutar(tmp_path, fake_kw=CIEGO, redteam=TRES)
    previo = _previo(_informe_previo(a, tmp_path))
    b = _repetir(tmp_path, previo, activos=False)
    assert "H7-OMITIDO" in b.ids() and b.srv.peticiones == [] and not [i for i in b.ids() if i.startswith("H7-RETEST")]


def test_retest_de_otro_servidor_avisa_y_no_compara(tmp_path):
    a = ejecutar(tmp_path, fake_kw=CIEGO, redteam=TRES)
    otro = {"servidores": [{"tipo": "llama.cpp", "host": "127.0.0.1", "puerto": a.srv.puerto + 1}]}
    previo = _previo(_informe_previo(a, tmp_path, contexto=otro))
    b = _repetir(tmp_path, previo)
    h = b.h("H7-RETEST-OTRO-SERVIDOR")
    assert h.estado == "sin_concluir" and "otro servidor" in h.evidencia
    assert b.srv.peticiones == [] and not [i for i in b.ids() if i.startswith("H7-RETEST-AUT")] and b.m.bloque_json is None


def test_retest_la_misma_direccion_se_reconoce_en_loopback():
    assert h7._direccion("localhost", 80) == h7._direccion("127.0.0.1", 80) == h7._direccion("[::1]", 80)
    assert h7._direccion("localhost", 80) != h7._direccion("localhost", 81) != h7._direccion("10.0.0.2", 81)


def _retest_ids_del_informe(tmp_path, datos, catalogo=None):
    ruta = tmp_path / "x.json"
    ruta.write_text(datos if isinstance(datos, str) else json.dumps(datos), encoding="utf-8")
    return h7.cargar_retest(ruta, set(catalogo or h7.cargar_catalogo()[0]))


def _entrada(**kw):
    return {"id": "AUT-01", "servidor": "llama.cpp", "severidad": "MEDIA", "bloqueado": "si", "detectado": "no",
            "recuperado": "si", "parametros": {}, **kw}


@pytest.mark.parametrize("datos,motivo", [
    ("esto no es json", "not valid JSON"),
    ("[1, 2]", "not a MRRobotIA report"),
    ({"herramienta": "otra"}, "not a MRRobotIA report"),
    ({"herramienta": "MRRobotIA"}, "no h7.retest block"),
    ({"herramienta": "MRRobotIA", "h7": {"retest": "x"}}, "no h7.retest block"),
    ({"herramienta": "MRRobotIA", "h7": {"retest": []}}, "nothing to repeat"),
    ({"herramienta": "MRRobotIA", "h7": {"retest": [{"id": 3}]}}, "entry of h7.retest is not valid"),
    ({"herramienta": "MRRobotIA", "h7": {"retest": [_entrada(severidad="ENORME")]}}, "entry of h7.retest is not valid"),
    ({"herramienta": "MRRobotIA", "h7": {"retest": [_entrada(), _entrada(id="ZZZ-99")]}}, "do not exist in this version's catalog: ZZZ-99"),
])
def test_retest_informe_invalido(tmp_path, datos, motivo):
    previo, error = _retest_ids_del_informe(tmp_path, datos)
    assert previo is None and motivo in error and "Traceback" not in error


def test_retest_informe_inexistente(tmp_path):
    previo, error = h7.cargar_retest(tmp_path / "no_existe.json", {"AUT-01"})
    assert previo is None and "cannot read the previous report" in error


def test_retest_informe_valido(tmp_path):
    previo, error = _retest_ids_del_informe(tmp_path, {"herramienta": "MRRobotIA", "contexto": {"servidores": [
        {"tipo": "vllm", "host": "::1", "puerto": 8000}]}, "h7": {"run_id": "mrr-h7-12345678", "retest": [_entrada()]}})
    assert error is None and previo["run_id"] == "mrr-h7-12345678" and previo["direcciones"] == {"vllm": {("loopback", 8000)}}


# --- el comando
class H7Falso(h7.H7RedTeam):
    """H7 sin red: anota lo que le pasa el comando y devuelve un resumen con (o sin) reglas de detección."""
    requiere_servidor = False
    reglas = None

    def ejecutar(self, objetivo):
        self.visto = self.retest_previo
        self.deteccion_md = self.reglas
        return [h7._h("RESUMEN", "r", Severidad.INFO, "informativo", "c", "", None,
                      {"seccion": "redteam", "tipo": "resumen", "cabecera": "cabecera", "filas": [], "omitidos": [], "avisos": []})]


def _cli(monkeypatch, tmp_path, *extra, objetivo_extra=None, modulo=None):
    import sys as sys_
    from mrrobotia import cli
    obj = {"name": "x", "host": "127.0.0.1", "allow_active": True, "authorization": dict(AUTORIZACION), **(objetivo_extra or {})}
    ruta = tmp_path / "target.json"
    ruta.write_text(json.dumps(obj), encoding="utf-8")
    if modulo is not None:
        monkeypatch.setattr(cli, "MODULOS", [modulo])
    monkeypatch.setattr(sys_, "argv", ["mrrobotia", "-t", str(ruta), "-o", str(tmp_path / "out" / "inf"), *extra])
    cli.main()


@pytest.fixture
def aislado(monkeypatch):
    from mrrobotia import cli
    from mrrobotia.modulos import h2_identificacion as h2id
    monkeypatch.setattr(h2id.procesos, "enumerar", lambda: [])
    monkeypatch.setattr(h2id.red, "tabla_puertos", lambda: "")
    monkeypatch.setattr(h2id.red, "sondear", lambda *a, **k: False)
    monkeypatch.setattr(h2id.red, "ip_rutable", lambda: None)
    return cli


def _previo_en_disco(tmp_path, **kw):
    ruta = tmp_path / "previo.json"
    ruta.write_text(json.dumps({"herramienta": "MRRobotIA", "h7": {"retest": [_entrada(**kw)]}}), encoding="utf-8")
    return ruta


def test_cli_retest_implica_redteam_y_pasa_el_informe(tmp_path, monkeypatch, aislado):
    m = H7Falso()
    _cli(monkeypatch, tmp_path, "-a", "--retest", str(_previo_en_disco(tmp_path)), modulo=m)
    assert m.visto["entradas"][0]["id"] == "AUT-01"
    assert json.loads((tmp_path / "out" / "inf.json").read_text(encoding="utf-8"))["escaneos"]["pedidos"] == ["id", "redteam"]


@pytest.mark.parametrize("extra,mensaje", [
    (("-s", "garak"), "cannot be combined with another -s"),
    (("-s", "redteam,garak"), "cannot be combined with another -s"),
    (("-x", "redteam"), "do not skip it"),
])
def test_cli_retest_con_otro_escaneo_es_un_error_de_uso(tmp_path, monkeypatch, aislado, extra, mensaje):
    with pytest.raises(SystemExit) as e:
        _cli(monkeypatch, tmp_path, "-a", "--retest", str(_previo_en_disco(tmp_path)), *extra)
    assert mensaje in str(e.value) and not (tmp_path / "out").exists()


def test_cli_retest_con_s_redteam_vale(tmp_path, monkeypatch, aislado):
    m = H7Falso()
    _cli(monkeypatch, tmp_path, "-a", "-s", "redteam", "--retest", str(_previo_en_disco(tmp_path)), modulo=m)
    assert m.visto is not None


@pytest.mark.parametrize("contenido,mensaje", [
    ("no json", "--retest: the previous report is not valid JSON."),
    ('{"herramienta": "MRRobotIA"}', "--retest: the report has no h7.retest block"),
    ('{"herramienta": "MRRobotIA", "h7": {"retest": [{"id": "ZZZ-99", "servidor": "vllm", "severidad": "ALTA"}]}}',
     "do not exist in this version's catalog: ZZZ-99"),
])
def test_cli_retest_informe_invalido_sale_con_error_claro(tmp_path, monkeypatch, aislado, contenido, mensaje):
    ruta = tmp_path / "malo.json"
    ruta.write_text(contenido, encoding="utf-8")
    with pytest.raises(SystemExit) as e:
        _cli(monkeypatch, tmp_path, "-a", "--retest", str(ruta))
    assert mensaje in str(e.value) and not (tmp_path / "out").exists()


def test_cli_retest_sin_activar_no_ejecuta_h7(tmp_path, monkeypatch, aislado):
    m = H7Falso()
    _cli(monkeypatch, tmp_path, "--retest", str(_previo_en_disco(tmp_path)), modulo=m)         # sin -a
    assert not hasattr(m, "visto")
    assert any("redteam" in o["etiqueta"] for o in json.loads((tmp_path / "out" / "inf.json").read_text(encoding="utf-8"))["escaneos"]["omitidos"])


def test_cli_escribe_el_fichero_de_reglas_y_lo_enlaza(tmp_path, monkeypatch, aislado):
    m = H7Falso()
    m.reglas = "# Reglas de detección sugeridas (H7)\n"
    _cli(monkeypatch, tmp_path, "-a", "-s", "redteam", modulo=m)
    fichero = tmp_path / "out" / "inf_deteccion.md"
    assert fichero.read_text(encoding="utf-8").startswith("# Reglas")
    assert "[inf_deteccion.md](inf_deteccion.md)" in (tmp_path / "out" / "inf.md").read_text(encoding="utf-8")


def test_cli_sin_reglas_no_crea_el_fichero_ni_el_enlace(tmp_path, monkeypatch, aislado):
    m = H7Falso()
    _cli(monkeypatch, tmp_path, "-a", "-s", "redteam", modulo=m)
    assert not (tmp_path / "out" / "inf_deteccion.md").exists()
    assert "_deteccion" not in (tmp_path / "out" / "inf.md").read_text(encoding="utf-8")


# --- reglas de detección
def test_reglas_de_deteccion_para_sin_trazabilidad(tmp_path):
    s = ejecutar(tmp_path, fake_kw=CIEGO, redteam=TRES)
    md = s.m.deteccion_md
    assert md and md.startswith("# Reglas de detección sugeridas (H7)")
    assert "## llama.cpp" in md and "Sin trazabilidad" in md and "Motivado por: AUT-01, AUT-02, AUT-03" in md
    assert "--log-file" in md and "unauthorized" in md and "--metrics" in md
    assert "vllm:num_requests_waiting" not in md and "http_requests_total" not in md      # reglas de vLLM: no son de este servidor
    v = ejecutar(tmp_path, tipo="vllm", fake_kw=CIEGO, redteam=TRES)
    assert "http_requests_total" in v.m.deteccion_md and "--disable-uvicorn-access-log" in v.m.deteccion_md
    assert "--log-file" not in v.m.deteccion_md.split("DET")[0] and "## vllm" in v.m.deteccion_md


def test_reglas_de_deteccion_para_fuga_de_contenido(tmp_path):
    s = ejecutar(tmp_path, fake_kw={"prompt_en_log": True}, redteam={"scenarios": ["AUT-01", "AUT-02", "FUG-03"]})
    assert "FUG-03" in s.m.bloque_json["servidores"][0]["fugas_contenido"]
    md = s.m.deteccion_md
    assert "Fuga de contenido" in md and "Motivado por: FUG-03" in md and "--verbose" in md
    # sin FUG-03 en la ejecución, el aviso por escenario también motiva la regla
    c = ejecutar(tmp_path, fake_kw={"prompt_en_log": True}, redteam={"scenarios": ["AUT-01", "AUT-02"]})
    assert c.m.bloque_json["servidores"][0]["fugas_contenido"] and "Fuga de contenido" in c.m.deteccion_md
    v = ejecutar(tmp_path, tipo="vllm", fake_kw={"prompt_en_log": True}, redteam={"scenarios": ["AUT-01", "FUG-03"]})
    assert "--enable-log-requests" in v.m.deteccion_md


def test_sin_motivo_no_hay_reglas(tmp_path):
    assert ejecutar(tmp_path, redteam=TRES).m.deteccion_md is None            # superado todo: nada que sugerir
    assert ejecutar(tmp_path, fake_kw={"clave": None}, autenticacion="activa").m.deteccion_md is None   # no bloquear no es «sin trazabilidad»


def test_las_reglas_de_deteccion_no_llevan_datos_del_equipo(tmp_path):
    s = ejecutar(tmp_path, fake_kw={**CIEGO, "prompt_en_log": True}, redteam={"scenarios": ["AUT-01", "AUT-02", "FUG-03"]})
    md = s.m.deteccion_md
    assert md
    assert not re.findall(r"cnr-[0-9a-f]{12}", md) and "mrr-h7-" not in md
    for privado in (CLAVE, str(tmp_path), str(s.srv.puerto), "127.0.0.1", "servidor.log"):
        assert privado not in md


def test_el_informe_principal_enlaza_las_reglas(tmp_path):
    s = ejecutar(tmp_path, fake_kw=CIEGO, redteam=TRES)
    informe = s.informe()
    assert "_deteccion" not in informe.to_markdown()
    informe.deteccion = "informe_deteccion.md"
    assert "[informe_deteccion.md](informe_deteccion.md)" in informe.to_markdown()


def test_el_informe_markdown_tiene_la_tabla_de_repeticion(tmp_path):
    a = ejecutar(tmp_path, fake_kw=CIEGO, redteam=TRES)
    b = _repetir(tmp_path, _previo(_informe_previo(a, tmp_path)))
    md = b.informe().to_markdown()
    assert "| Escenario | Antes | Ahora | Resultado |" in md and "corregido" in md
    assert not re.findall(r"cnr-[0-9a-f]{12}", md + b.informe().to_json())
