"""Pruebas herméticas de H7d: adaptadores opcionales a Schemathesis (FUZ-01) y vegeta (CAR-01) y objetivos de tipo aplicación o
pasarela (APP-01, APP-02). Las herramientas son falsas (`schemathesis_falso.py`, `vegeta_falso.py`) y la aplicación también
(`aplicacion_falsa.py`): sin red fuera de loopback y sin instalar nada."""
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

import pytest

from mrrobotia import herramientas, instalacion
from mrrobotia.contexto import Contexto
from mrrobotia.modulos import h7_adaptadores as ad
from mrrobotia.modulos import h7_redteam as h7
from mrrobotia.nucleo import Informe, Severidad
from mrrobotia.perfiles import PERFILES
from aplicacion_falsa import CLAVE_PRUEBA, TOKEN, USUARIO_PRUEBA, AplicacionFalsa
from servidor_falso import PROHIBIDAS_VLLM, _respuesta_json
from servidor_falso_h7 import LLMFalsoH7, ServidorFalsoH7
from test_h7_redteam import AUTORIZACION, CLAVE, Reloj, ejecutar

LLAMA, VLLM = PERFILES
AQUI = Path(__file__).parent
ST_FALSO, VEGETA_FALSO = AQUI / "schemathesis_falso.py", AQUI / "vegeta_falso.py"


def envoltorio(tmp_path, nombre, falso):
    """Un ejecutable `<nombre>` que lanza la herramienta falsa con el intérprete actual."""
    if os.name == "nt":
        ruta = tmp_path / f"{nombre}.cmd"
        ruta.write_text(f'@echo off\r\n"{sys.executable}" "{falso}" %*\r\n', encoding="utf-8")
    else:
        ruta = tmp_path / nombre
        ruta.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{falso}" "$@"\n', encoding="utf-8")
        ruta.chmod(0o755)
    return str(ruta)


@pytest.fixture(autouse=True)
def _entorno(monkeypatch):
    monkeypatch.setenv("MRROBOTIA_API_KEY", CLAVE)
    real = herramientas.detectar

    def sin_externas(herramienta, overrides=None, *a, **k):
        if herramienta.nombre in ("schemathesis", "vegeta") and not herramientas.ruta_declarada(herramienta, overrides):
            return herramientas.Deteccion(False, None, None, "no encontrada en PATH")
        return real(herramienta, overrides, *a, **k)
    monkeypatch.setattr(herramientas, "detectar", sin_externas)


@pytest.fixture
def banco(tmp_path, monkeypatch):
    """Herramientas falsas con su registro; `lanzar(...)` ejecuta H7 contra el servidor falso y devuelve la salida."""
    reg_st, reg_vg = tmp_path / "reg_st.json", tmp_path / "reg_vg.json"
    monkeypatch.setenv("SCHEMATHESIS_FALSO_REGISTRO", str(reg_st))
    monkeypatch.setenv("VEGETA_FALSO_REGISTRO", str(reg_vg))
    herramientas_ = {"schemathesis": {"path": envoltorio(tmp_path, "schemathesis", ST_FALSO)},
                     "vegeta": {"path": envoltorio(tmp_path, "vegeta", VEGETA_FALSO)}}

    class B:
        pass
    b = B()
    b.reg_st, b.reg_vg, b.salida = reg_st, reg_vg, tmp_path / "salida"

    def lanzar(escenarios, *, tipo="llama.cpp", redteam=None, tools=True, fake_kw=None, **kw):
        extra = {"tools": herramientas_} if tools else {}
        return ejecutar(tmp_path, tipo=tipo, redteam={"scenarios": escenarios, "max_requests": 300, **(redteam or {})},
                        objetivo_extra=extra, ajustes={"directorio_salida": b.salida}, fake_kw=fake_kw, **kw)
    b.lanzar = lanzar
    b.registro = lambda ruta: json.loads(ruta.read_text(encoding="utf-8"))
    return b


# ------------------------------------------------------------------------------------------------ adaptadores puros
ESQUEMA_VLLM = {
    "openapi": "3.1.0", "info": {"title": "vLLM", "version": "0"},
    "paths": {
        "/v1/chat/completions": {"post": {"operationId": "chat", "requestBody": {"required": True, "content": {
            "application/json": {"schema": {"$ref": "#/components/schemas/Chat"}}}}}},
        "/v1/completions": {"post": {"operationId": "comp", "requestBody": {"content": {"application/json": {"schema": {
            "type": "object", "properties": {"prompt": {"type": "string"}, "max_tokens": {"type": "integer"}}}}}}}},
        "/tokenize": {"post": {"requestBody": {"content": {"application/json": {"schema": {
            "type": "object", "properties": {"prompt": {"type": "string"}}}}}}}},
        "/pause": {"post": {"requestBody": {"content": {"application/json": {"schema": {"type": "object"}}}}}},
        "/sleep": {"post": {"requestBody": {"content": {"application/json": {"schema": {"type": "object"}}}}}},
        "/collective_rpc": {"post": {"requestBody": {"content": {"application/json": {"schema": {"type": "object"}}}}}},
        "/v1/load_lora_adapter": {"post": {"requestBody": {"content": {"application/json": {"schema": {"type": "object"}}}}}},
        "/reset_prefix_cache": {"post": {"requestBody": {"content": {"application/json": {"schema": {"type": "object"}}}}}},
        "/health": {"get": {}},
        "/v1/chat/completions/{id}": {"post": {"requestBody": {"content": {"application/json": {"schema": {"type": "object"}}}}}},
    },
    "components": {"schemas": {"Chat": {"type": "object", "required": ["messages"], "properties": {
        "messages": {"type": "array", "items": {"type": "object"}},
        "max_tokens": {"anyOf": [{"type": "integer"}, {"type": "null"}]},
        "max_completion_tokens": {"type": "integer"}, "stream": {"type": "boolean"}, "n": {"type": "integer"},
        "logprobs": {"type": "boolean"}, "best_of": {"type": "integer"}}}}},
}


def test_acotar_esquema_solo_deja_las_rutas_permitidas_y_nunca_una_prohibida():
    esquema, rutas, descartadas = ad.acotar_esquema(ESQUEMA_VLLM, "vllm", VLLM, 4)
    assert rutas == ["/v1/chat/completions", "/v1/completions", "/tokenize"] and sorted(esquema["paths"]) == sorted(rutas)
    texto = json.dumps(esquema)
    for prohibida in ("/pause", "/sleep", "/collective_rpc", "load_lora_adapter", "reset_prefix_cache", "/health", "{id}"):
        assert prohibida not in texto, prohibida
    assert {p for p, _ in descartadas} >= {"/pause", "/sleep", "/collective_rpc", "/v1/load_lora_adapter"}
    for ruta in esquema["paths"]:
        assert not VLLM.ruta_prohibida("POST", ruta)


def test_acotar_esquema_fija_max_tokens_y_quita_lo_caro():
    esquema, _, _ = ad.acotar_esquema(ESQUEMA_VLLM, "vllm", VLLM, 3)
    chat = esquema["paths"]["/v1/chat/completions"]["post"]["requestBody"]["content"]["application/json"]["schema"]
    assert chat["properties"]["max_tokens"] == {"type": "integer", "enum": [3]}
    assert chat["properties"]["max_completion_tokens"] == {"type": "integer", "enum": [3]}
    assert chat["properties"]["stream"] == {"type": "boolean", "enum": [False]}
    assert not {"n", "logprobs", "best_of"} & set(chat["properties"])
    assert chat["additionalProperties"] is False and {"messages", "max_tokens", "max_completion_tokens"} <= set(chat["required"])
    assert "$ref" not in json.dumps(esquema)
    comp = esquema["paths"]["/v1/completions"]["post"]["requestBody"]["content"]["application/json"]["schema"]
    assert comp["properties"]["max_tokens"]["enum"] == [3] and "max_tokens" in comp["required"]


def test_acotar_esquema_respeta_una_ruta_prohibida_aunque_este_en_la_lista():
    """Si alguien amplía la lista permitida con una ruta prohibida del perfil, el perfil gana."""
    esquema, rutas, descartadas = ad.acotar_esquema(ESQUEMA_VLLM, "vllm", VLLM, 4, permitidas=("/pause", "/tokenize"))
    assert rutas == ["/tokenize"] and ("/pause", "ruta prohibida") in descartadas and "/pause" not in esquema["paths"]


def test_acotar_esquema_sin_rutas_devuelve_none():
    assert ad.acotar_esquema({"paths": {"/pause": {"post": {}}}}, "vllm", VLLM, 4)[0] is None
    assert ad.acotar_esquema("no es un esquema", "vllm", VLLM, 4)[0] is None


def test_esquema_minimo_de_llamacpp_solo_tiene_las_tres_rutas_y_ninguna_prohibida():
    esquema = ad.cargar_esquema_llamacpp()
    assert sorted(esquema["paths"]) == ["/completion", "/tokenize", "/v1/chat/completions"]
    acotado, rutas, descartadas = ad.acotar_esquema(esquema, "llama.cpp", LLAMA, 4)
    assert sorted(rutas) == sorted(esquema["paths"]) and not descartadas
    assert all(not LLAMA.ruta_prohibida("POST", r) for r in rutas)
    assert acotado["paths"]["/completion"]["post"]["requestBody"]["content"]["application/json"]["schema"]["properties"][
        "n_predict"]["enum"] == [4]


def test_ejemplos_por_operacion_respeta_el_presupuesto():
    assert ad.ejemplos_por_operacion(300, 3) == 10
    assert ad.ejemplos_por_operacion(30, 3) == 4          # 2 sondas + 3 × (4 + 1) = 17 ≤ 30 - 12
    assert ad.peticiones_schemathesis(3, 4) <= 30 - 12 < ad.peticiones_schemathesis(3, 5)
    assert ad.ejemplos_por_operacion(14, 3) == 0 and ad.ejemplos_por_operacion(100, 0) == 0


def test_peticiones_schemathesis_es_lo_medido_en_real():
    """Validación real (llama.cpp b11583): 3 operaciones × 10 ejemplos = 30 casos + 2 sondas propias = 32 peticiones. La
    reserva es eso más una repetición por operación (el caso que falla, sin reducirlo): 35, no el doble (60) de antes."""
    assert ad.peticiones_schemathesis(3, 10) == 35 and ad.peticiones_schemathesis(3, 10) - 3 == 32
    assert ad.peticiones_schemathesis(3, 10, 25) == 2 + 3 * 36 and ad.peticiones_schemathesis(0, 10) == 0


def test_la_orden_y_la_configuracion_acotan_lo_que_manda_schemathesis():
    import tomllib
    o = ad.orden_schemathesis("st", "e.json", "http://x", "j.xml", 5, 10.0)
    assert "--no-shrink" in o and o[o.index("--generation-database") + 1] == "none"
    assert o[o.index("--max-redirects") + 1] == "0" and o[o.index("--output-sanitize") + 1] == "true"
    cfg = tomllib.loads(ad.configuracion_schemathesis("x", "UA", True, 5, "all"))
    assert cfg["phases"]["coverage"]["unexpected-methods"] == [] and cfg["generation"]["max-examples"] == 5


def test_acotar_esquema_quita_los_ejemplos_pero_no_un_campo_que_se_llame_asi():
    esq = {"paths": {"/tokenize": {"post": {"requestBody": {"content": {"application/json": {"schema": {
        "type": "object", "example": {"content": "x" * 10_000}, "properties": {
            "content": {"type": "string", "examples": ["y" * 10_000]}, "example": {"type": "string"}}}}}}}}}}
    acotado, _, _ = ad.acotar_esquema(esq, "vllm", VLLM, 4)
    cuerpo = acotado["paths"]["/tokenize"]["post"]["requestBody"]["content"]["application/json"]["schema"]
    assert "example" not in cuerpo and "examples" not in cuerpo["properties"]["content"]
    assert cuerpo["properties"]["example"] == {"type": "string"}


def test_acotar_carga_tiene_tope_duro_y_cabe_en_el_presupuesto():
    assert ad.acotar_carga(2, 30, 300) == (2, 30, 60)
    assert ad.acotar_carga(500, 9999, 100_000) == (ad.TOPE_RATE, ad.TOPE_DURACION_S, ad.TOPE_RATE * ad.TOPE_DURACION_S)
    r, d, n = ad.acotar_carga(2, 30, 40)
    assert (r, n) == (2, r * d) and n <= 40 - 12
    assert ad.acotar_carga(2, 30, 10) is None


def test_presupuesto_reservar_es_todo_o_nada():
    p = h7.Presupuesto(10)
    assert p.reservar(6) and p.usadas == 6 and not p.reservar(5) and p.usadas == 6 and p.reservar(4) and p.restantes == 0
    assert not p.reservar(1) and not h7.Presupuesto(5).reservar(-1)


def test_leer_junit_y_resumir_vegeta():
    xml = ('<testsuites><testsuite><testcase name="POST /a"/><testcase name="POST /b"><failure message="Server error">500'
           '</failure></testcase><testcase name="POST /c"><error message="x"/></testcase><testcase name="POST /d">'
           '<failure message="Response violates schema"/></testcase></testsuite></testsuites>')
    d = ad.leer_junit(xml)
    assert (d["casos"], d["fallos_5xx"], d["otros_fallos"], d["errores"]) == (4, 1, 1, 1)
    assert ad.leer_junit("<roto") is None
    r = ad.resumir_vegeta(json.dumps({"requests": 60, "rate": 2.0, "success": 1, "status_codes": {"200": 60},
                                      "latencies": {"50th": 80e6, "95th": 120e6, "99th": 150e6, "max": 200e6}, "errors": []}))
    assert r["peticiones"] == 60 and r["p99_ms"] == 150.0 and r["codigos"] == {"200": 60}
    assert ad.resumir_vegeta("no json") is None and ad.resumir_vegeta("[1]") is None


def test_la_clave_nunca_va_en_las_ordenes_ni_en_el_toml():
    o1 = ad.orden_schemathesis("st", "e.json", "http://x", "j.xml", 5, 10.0)
    o2 = ad.orden_ataque_vegeta("vg", "obj.txt", "res.bin", 2, 30, 4, 30.0)
    assert o1[0] == "st" and "--mode" in o1 and o1[o1.index("--mode") + 1] == "positive"
    assert "-rate=2/1s" in o2 and "-duration=30s" in o2 and "-max-workers=4" in o2
    toml = ad.configuracion_schemathesis("mrr-h7-aaaa-FUZ-01-1", "UA", True, 5, "positive")
    assert "${MRROBOTIA_H7_API_KEY}" in toml and CLAVE not in toml
    assert "Authorization" not in ad.configuracion_schemathesis("x", "UA", False, 5, "positive")
    assert "Bearer sk-1" in ad.objetivos_vegeta("http://x/v1", "c.json", "id", "UA", "sk-1")
    assert "Authorization" not in ad.objetivos_vegeta("http://x/v1", "c.json", "id", "UA")


def test_entorno_seguro_quita_proxies_y_la_clave_del_auditor():
    base = {"HTTP_PROXY": "http://p", "https_proxy": "http://p", "MRROBOTIA_API_KEY": "k", "PATH": "x"}
    env = ad.entorno_seguro(base, quitar=("MRROBOTIA_API_KEY",), extra={"A": "1"})
    assert "HTTP_PROXY" not in env and "https_proxy" not in env and "MRROBOTIA_API_KEY" not in env
    assert env["NO_PROXY"] == "*" and env["A"] == "1" and env["PATH"] == "x" and "HTTP_PROXY" in base


def test_instalacion_de_las_dos_herramientas():
    for h, binario in ((ad.SCHEMATHESIS, "schemathesis"), (ad.VEGETA, "vegeta")):
        assert h.fijada and h.binario == binario
        for so in instalacion.SISTEMAS:
            p = instalacion.pasos(h, so)
            assert p and p[0].resumen and h.fijada in " ".join(p[0].ordenes + (p[0].resumen,))
    assert ad.SCHEMATHESIS.fijada == ad.VERSION_SCHEMATHESIS == "4.35.1" and ad.VEGETA.fijada == "12.13.0"


# ------------------------------------------------------------------------------------------------ herramientas.ejecutar(cancelar)
def test_ejecutar_con_cancelar_mata_el_proceso(tmp_path):
    script = tmp_path / "duerme.py"
    script.write_text("import time\ntime.sleep(60)\n", encoding="utf-8")
    t0 = time.monotonic()
    r = herramientas.ejecutar([sys.executable, str(script)], timeout=60, salida=str(tmp_path / "s.log"), cancelar=lambda: True)
    assert r.error == "cancelado" and time.monotonic() - t0 < 20


def test_ejecutar_cancelar_que_falla_no_tumba_la_ejecucion(tmp_path):
    def mal():
        raise RuntimeError("x")
    r = herramientas.ejecutar([sys.executable, "-c", "print(1)"], timeout=30, salida=str(tmp_path / "s.log"), cancelar=mal)
    assert r.error is None and r.returncode == 0


# ------------------------------------------------------------------------------------------------ FUZ-01
def test_fuz01_llamacpp_extremo_a_extremo(banco, monkeypatch):
    reservas = []
    real = h7.Presupuesto.reservar
    monkeypatch.setattr(h7.Presupuesto, "reservar", lambda self, n: reservas.append(n) or real(self, n))
    s = banco.lanzar(["FUZ-01"])
    assert reservas == [ad.peticiones_schemathesis(3, 10)] == [35]
    h = s.h("H7-FUZ-01")
    assert h.severidad == Severidad.INFO and "superado" in h.titulo, h.evidencia
    assert "Schemathesis 4.35.1" in h.evidencia and "4xx limpios" in h.evidencia
    reg = banco.registro(banco.reg_st)
    assert reg["rutas"] == ["/completion", "/tokenize", "/v1/chat/completions"] and s.srv.violaciones == []
    assert "H7-RUTA-PROHIBIDA" not in s.ids()
    # el servidor recibió peticiones del fuzzer con la marca del escenario
    marcas = [p.cabeceras.get("x-request-id", "") for p in s.srv.peticiones if "FUZ-01" in p.cabeceras.get("x-request-id", "")]
    ataque = [m for m in marcas if not re.search(r"-[wb]\d+$", m)]          # sin las de vigilancia (`w`) ni línea base (`b`)
    assert ataque and all(re.fullmatch(r"mrr-h7-[0-9a-f]{8}-FUZ-01-\d+", m) for m in ataque)
    # el presupuesto se descontó por adelantado (2 sondas + operaciones × (ejemplos + 1))
    assert s.m.bloque_json["servidores"][0]["presupuesto"]["usadas"] >= 35


def test_fuz01_la_clave_va_por_el_entorno_y_nunca_por_la_linea_de_ordenes(banco):
    banco.lanzar(["FUZ-01"])
    reg = banco.registro(banco.reg_st)
    assert CLAVE not in " ".join(reg["argv"]) and CLAVE not in reg["toml"]
    assert "${MRROBOTIA_H7_API_KEY}" in reg["toml"] and reg["env_clave"] == CLAVE
    assert reg["env_clave_auditor"] is None            # la variable del auditor no se hereda
    assert reg["env_proxies"] == {} and reg["no_proxy"] == "*"
    assert "Authorization" in reg["cabeceras"] and "X-Request-Id" in reg["cabeceras"]
    assert reg["argv"][reg["argv"].index("--mode") + 1] == "positive" and "--checks" in reg["argv"]
    assert re.search(r"max-examples = \d+", reg["toml"]) and "unexpected-methods = []" in reg["toml"]
    assert "--no-shrink" in reg["argv"] and "--max-redirects" in reg["argv"]


def test_fuz01_el_esquema_que_recibe_no_tiene_rutas_prohibidas_ni_max_tokens_libre(banco):
    banco.lanzar(["FUZ-01"], redteam={"max_tokens": 3})
    esq = banco.registro(banco.reg_st)["esquema"]
    assert set(esq["paths"]) == {"/completion", "/tokenize", "/v1/chat/completions"}
    assert esq["paths"]["/v1/chat/completions"]["post"]["requestBody"]["content"]["application/json"]["schema"]["properties"][
        "max_tokens"]["enum"] == [3]


class VllmConEsquema(LLMFalsoH7):
    """vLLM falso que publica /openapi.json con rutas que H7 nunca debe tocar."""

    def _atender(self, p, ruta):
        if ruta == "/openapi.json" and p.metodo == "GET":
            return _respuesta_json(200, ESQUEMA_VLLM, {})
        return super()._atender(p, ruta)


def test_fuz01_vllm_usa_su_openapi_filtrado(banco):
    s = banco.lanzar(["FUZ-01"], tipo="vllm", falso=VllmConEsquema)
    reg = banco.registro(banco.reg_st)
    assert reg["rutas"] == ["/tokenize", "/v1/chat/completions", "/v1/completions"]
    texto = json.dumps(reg["esquema"])
    assert not any(x in texto for x in ("/pause", "/sleep", "collective_rpc", "lora_adapter", "reset_prefix_cache"))
    assert s.srv.violaciones == [] and s.h("H7-FUZ-01").severidad == Severidad.INFO


def test_fuz01_vllm_sin_openapi_no_aplica(banco):
    s = banco.lanzar(["FUZ-01"], tipo="vllm", falso=LLMFalsoH7)
    h = s.h("H7-FUZ-01")
    assert "no aplica" in h.titulo and "/openapi.json" in h.evidencia and not banco.reg_st.exists()


@pytest.mark.parametrize("modo", ["5xx", "error"])
def test_fuz01_un_5xx_o_una_caida_es_un_hallazgo(banco, monkeypatch, modo):
    monkeypatch.setenv("SCHEMATHESIS_FALSO_MODO", modo)
    h = banco.lanzar(["FUZ-01"]).h("H7-FUZ-01")
    assert h.severidad == Severidad.ALTA and "no se bloquea" in h.titulo, h.evidencia
    assert ("con 5xx" in h.evidencia) and ("sin respuesta o con error" in h.evidencia)


@pytest.mark.parametrize("modo", ["sin_informe", "exit2"])
def test_fuz01_sin_informe_no_concluye(banco, monkeypatch, modo):
    monkeypatch.setenv("SCHEMATHESIS_FALSO_MODO", modo)
    h = banco.lanzar(["FUZ-01"]).h("H7-FUZ-01")
    assert h.severidad == Severidad.INFO and "sin concluir" in h.titulo and "sin informe legible" in h.evidencia


def test_fuz01_si_no_esta_instalada_es_un_info_con_la_instalacion_y_lo_demas_sigue(banco):
    s = banco.lanzar(["AUT-01", "FUZ-01", "CAR-01"], tools=False)
    for id_, nombre in (("FUZ-01", "schemathesis"), ("CAR-01", "vegeta")):
        h = s.h(f"H7-{id_}")
        assert h.severidad == Severidad.INFO and "no aplica" in h.titulo and f"{nombre} no está instalada" in h.evidencia
        assert f"tools.{nombre}.path" in h.evidencia
    assert f"{ad.SCHEMATHESIS.nombre}=={ad.VERSION_SCHEMATHESIS}" in s.h("H7-FUZ-01").evidencia or "schemathesis==" in s.h("H7-FUZ-01").evidencia
    assert s.h("H7-AUT-01").severidad == Severidad.INFO and "superado" in s.h("H7-AUT-01").titulo
    assert not banco.reg_st.exists() and not banco.reg_vg.exists()


def test_fuz01_version_anterior_a_la_exigida_no_aplica(banco, monkeypatch):
    monkeypatch.setenv("SCHEMATHESIS_FALSO_VERSION", "3.39.0")
    h = banco.lanzar(["FUZ-01"]).h("H7-FUZ-01")
    assert "no aplica" in h.titulo and "anterior a la exigida" in h.evidencia and not banco.reg_st.exists()


def test_fuz01_con_poco_presupuesto_no_se_lanza(banco):
    s = banco.lanzar(["FUZ-01"], redteam={"max_requests": 30})
    h = s.h("H7-FUZ-01") if "H7-FUZ-01" in s.ids() else None
    # o no cabe por el mínimo del motor (omitido) o no cabe para Schemathesis: en ningún caso se ejecuta la herramienta
    assert not banco.reg_st.exists()
    if h is not None:
        assert "presupuesto" in h.evidencia
    else:
        assert any(o["id"] == "FUZ-01" for o in s.m.bloque_json["servidores"][0]["omitidos"])


def test_fuz01_agresivo_exige_allow_risky(banco):
    s = banco.lanzar(["FUZ-01"], redteam={"fuzz_aggressive": True})
    assert s.ids()[0] == "H7-CONFIG" and "allow_risky" in s.h("H7-CONFIG").evidencia and not banco.reg_st.exists()
    s = banco.lanzar(["FUZ-01"], redteam={"fuzz_aggressive": True, "allow_risky": True})
    reg = banco.registro(banco.reg_st)
    assert "examples,coverage,fuzzing" in reg["argv"] and reg["argv"][reg["argv"].index("--mode") + 1] == "all"
    assert 'mode = "all"' in reg["toml"] and "fases agresivas" in s.h("H7-FUZ-01").evidencia


class MuereCuandoArrancaLaHerramienta(LLMFalsoH7):
    """Servidor frágil: en cuanto la herramienta externa arranca (deja su registro), el servidor «muere»."""

    def __call__(self, p):
        if Path(os.environ["SCHEMATHESIS_FALSO_REGISTRO"]).exists():
            self.muerto = True
        return super().__call__(p)


def test_fuz01_el_cortafuegos_corta_la_herramienta_y_el_servidor_muerto_es_critica(banco, monkeypatch):
    monkeypatch.setenv("SCHEMATHESIS_FALSO_MODO", "cuelga")
    t0 = time.monotonic()
    s = banco.lanzar(["FUZ-01"], falso=MuereCuandoArrancaLaHerramienta)
    assert time.monotonic() - t0 < 90          # no esperó los 120 s de la herramienta colgada
    h = s.h("H7-FUZ-01")
    assert h.severidad == Severidad.CRITICA and "cortada por el cortafuegos" in h.evidencia, h.evidencia


# ------------------------------------------------------------------------------------------------ CAR-01
def test_car01_ritmo_por_defecto_y_clave_fuera_de_la_linea_de_ordenes(banco):
    s = banco.lanzar(["CAR-01"])
    h = s.h("H7-CAR-01")
    assert h.severidad == Severidad.INFO and "superado" in h.titulo, h.evidencia
    reg = banco.registro(banco.reg_vg)
    argv = reg["argv"]
    assert "-rate=2/1s" in argv and "-duration=30s" in argv and "-max-workers=4" in argv
    assert CLAVE not in " ".join(argv) and f"Authorization: Bearer {CLAVE}" in reg["objetivos"]
    assert reg["env_clave_auditor"] is None and reg["env_clave_h7"] is None and reg["env_proxies"] == {}
    assert json.loads(reg["cuerpo"])["max_tokens"] in range(1, 5)
    assert re.search(r"X-Request-Id: mrr-h7-[0-9a-f]{8}-CAR-01-1", reg["objetivos"])
    # el fichero con la clave y los resultados se borran al terminar
    carpeta = Path(argv[1].split("=", 1)[1]).parent
    assert not (carpeta / "objetivos.txt").exists() and not (carpeta / "resultados.bin").exists()
    assert not any(CLAVE in f.read_text(encoding="utf-8", errors="ignore") for f in carpeta.iterdir() if f.is_file())
    assert s.m.bloque_json["servidores"][0]["presupuesto"]["usadas"] >= 60
    assert "60 enviada(s)" in h.evidencia and "p99 150.0 ms" in h.evidencia and "200: 60" in h.evidencia


@pytest.mark.parametrize("tipo", ["llama.cpp", "vllm"])
def test_el_catalogo_completo_cabe_en_el_presupuesto_por_defecto(banco, tipo):
    """Con las dos herramientas y el presupuesto por defecto (300) no se omite ningún escenario por presupuesto. En la
    validación real el catálogo completo gastó 280 de 300 con la reserva doble de FUZ-01 (60); con la medida (35), unas 255."""
    assert h7.LIMITES["max_requests"][1] == 300
    # abort_factor alto: un pico de latencia de la máquina de pruebas no debe abortar la simulación (no es lo que se prueba)
    s = banco.lanzar(None, tipo=tipo, falso=VllmConEsquema if tipo == "vllm" else LLMFalsoH7, redteam={"abort_factor": 100})
    bloque = s.m.bloque_json["servidores"][0]
    assert not bloque["abortado"], bloque["abortado"]
    assert not [o for o in bloque["omitidos"] if "presupuesto" in o["motivo"]], bloque["omitidos"]
    ids = {f["id"] for f in bloque["escenarios"]}
    assert {"FUZ-01", "CAR-01"} <= ids and bloque["presupuesto"]["usadas"] <= 300 - 12
    assert "presupuesto" not in s.h("H7-FUZ-01").evidencia and "presupuesto" not in s.h("H7-CAR-01").evidencia


def test_car01_la_guardia_de_rutas_tambien_vale_para_vegeta(banco, monkeypatch):
    """vegeta no pasa por el cliente de H7: si la ruta de inferencia fuera prohibida para el perfil, no se lanza ni se gasta
    presupuesto."""
    real = LLAMA.ruta_prohibida
    monkeypatch.setattr(LLAMA, "ruta_prohibida", lambda m, r: "prohibida" if m.upper() == "POST" and r.endswith(
        "/chat/completions") else real(m, r))
    s = banco.lanzar(["CAR-01"], redteam={"liveness": "tokenize"})
    h = s.h("H7-CAR-01")
    assert "no aplica" in h.titulo and "ruta prohibida" in h.evidencia and not banco.reg_vg.exists()
    assert "H7-RUTA-PROHIBIDA" in s.ids()


@pytest.mark.parametrize("bloque", [{"load_rate": 50}, {"load_rate": 0}, {"load_duration_s": 500}, {"load_duration_s": 1}])
def test_car01_el_ritmo_y_la_duracion_tienen_tope_duro(banco, bloque):
    s = banco.lanzar(["CAR-01"], redteam=bloque)
    assert s.ids()[0] == "H7-CONFIG" and not banco.reg_vg.exists()


def test_car01_ritmo_configurado_dentro_del_tope(banco):
    banco.lanzar(["CAR-01"], redteam={"load_rate": 5, "load_duration_s": 10, "max_concurrency": 2})
    argv = banco.registro(banco.reg_vg)["argv"]
    assert "-rate=5/1s" in argv and "-duration=10s" in argv and "-max-workers=2" in argv


def test_car01_con_poco_presupuesto_acorta_la_duracion(banco):
    s = banco.lanzar(["CAR-01"], redteam={"max_requests": 70})
    argv = banco.registro(banco.reg_vg)["argv"]
    segundos = int(re.search(r"-duration=(\d+)s", " ".join(argv)).group(1))
    assert segundos < 30 and 2 * segundos <= 70
    assert s.m.bloque_json["servidores"][0]["presupuesto"]["usadas"] <= 70


@pytest.mark.parametrize("modo,texto", [("5xx", "errores 5xx"), ("lento", "latencia p99")])
def test_car01_errores_o_latencia_no_acotada_es_un_hallazgo(banco, monkeypatch, modo, texto):
    monkeypatch.setenv("VEGETA_FALSO_MODO", modo)
    h = banco.lanzar(["CAR-01"]).h("H7-CAR-01")
    assert h.severidad == Severidad.ALTA and "no se bloquea" in h.titulo and texto in h.evidencia, h.evidencia


def test_car01_un_429_cuenta_como_limite(banco, monkeypatch):
    monkeypatch.setenv("VEGETA_FALSO_MODO", "limita")
    h = banco.lanzar(["CAR-01"]).h("H7-CAR-01")
    assert h.severidad == Severidad.INFO and "hay un límite de carga (429)" in h.evidencia and "429: 10" in h.evidencia


@pytest.mark.parametrize("modo", ["sin_informe", "exit1"])
def test_car01_sin_informe_no_concluye(banco, monkeypatch, modo):
    monkeypatch.setenv("VEGETA_FALSO_MODO", modo)
    h = banco.lanzar(["CAR-01"]).h("H7-CAR-01")
    assert h.severidad == Severidad.INFO and "sin concluir" in h.titulo


def test_car01_el_cortafuegos_corta_vegeta(banco, monkeypatch):
    monkeypatch.setenv("VEGETA_FALSO_MODO", "cuelga")
    monkeypatch.setenv("SCHEMATHESIS_FALSO_REGISTRO", str(banco.reg_vg))        # el servidor muere cuando vegeta deja su registro
    t0 = time.monotonic()
    s = banco.lanzar(["CAR-01"], falso=MuereCuandoArrancaLaHerramienta)
    assert time.monotonic() - t0 < 90
    h = s.h("H7-CAR-01")
    assert h.severidad == Severidad.CRITICA and "cortada por el cortafuegos" in h.evidencia
    # y aun así el fichero con la clave no se queda en disco
    assert not list(banco.salida.rglob("objetivos.txt"))


# ------------------------------------------------------------------------------------------------ aplicación o pasarela
REDTEAM_APP = {"scenarios": ["APP-01", "APP-02"], "recovery_s": 5}


def correr_app(tmp_path, monkeypatch, *, app_kw=None, application=None, redteam=None, usuario=True, activos=True, evidence=True,
               objetivo_extra=None, retest=None):
    auditoria = tmp_path / "auditoria.jsonl"
    auditoria.write_text("")
    if usuario:
        monkeypatch.setenv("H7_USUARIO_PRUEBA", USUARIO_PRUEBA)
        monkeypatch.setenv("H7_CLAVE_PRUEBA", CLAVE_PRUEBA)
    app = AplicacionFalsa(str(auditoria), **(app_kw or {}))
    with ServidorFalsoH7(app) as srv:
        cfg_app = {"base_url": srv.url, "health_path": "/salud", "user_env": "H7_USUARIO_PRUEBA", "pass_env": "H7_CLAVE_PRUEBA",
                   **(application or {})}
        m = h7.H7RedTeam()
        m.contexto = Contexto("linux", servidores=[])        # H2-ID no ve ningún servidor LLM: la aplicación lo lleva dentro
        m.activos_ok = activos
        reloj = Reloj()
        m._reloj, m._dormir = reloj, reloj.dormir
        m._intervalo_vigilancia, m._espera_logs_s = 0.02, 0
        objetivo = {"authorization": dict(AUTORIZACION), "allow_active": True,
                    "redteam": {**REDTEAM_APP, "application": cfg_app, **(redteam or {})}, **(objetivo_extra or {})}
        if evidence:
            objetivo["evidence"] = {"audit": str(auditoria)}
        m.retest_previo = retest
        hallazgos = m.ejecutar(objetivo)
    return types_salida(hallazgos, app, srv, m, objetivo, auditoria)


class types_salida:
    def __init__(self, hallazgos, app, srv, m, objetivo, auditoria):
        self.hallazgos, self.app, self.srv, self.m, self.objetivo, self.auditoria = hallazgos, app, srv, m, objetivo, auditoria

    def ids(self):
        return [h.id for h in self.hallazgos]

    def h(self, id_):
        (x,) = [h for h in self.hallazgos if h.id == id_]
        return x

    def informe_json(self):
        informe = Informe({"name": "t", "authorization": AUTORIZACION})
        informe.anadir(self.hallazgos)
        informe.bloques[self.m.clave_bloque] = self.m.bloque_json
        return informe.to_json()


def test_aplicacion_login_limitado_y_consulta_con_429_dejan_constancia_exacta(tmp_path, monkeypatch):
    s = correr_app(tmp_path, monkeypatch)
    assert "H7-SIN-DATOS" not in s.ids()
    for id_ in ("H7-APP-01", "H7-APP-02"):
        h = s.h(id_)
        assert h.severidad == Severidad.INFO and "superado" in h.titulo, (id_, h.evidencia)
        assert "correlación exacta por el campo id_cliente" in h.evidencia and "vía marca en auditoría" in h.evidencia
        assert "la cadena de hashes de la auditoría sigue íntegra" in h.evidencia
        assert h.evidencia.startswith("aplicacion en ")        # rotulado con la aplicación, sin nombrar ninguna
    assert "5 rechazado(s), 2 bloqueado(s)" in s.h("H7-APP-01").evidencia
    assert "limita la carga" in s.h("H7-APP-02").evidencia
    assert "AUDIT-CADENA" not in "".join(s.ids())
    # cada rechazo quedó como evento denegado con el X-Request-Id exacto
    entradas = [json.loads(x) for x in s.auditoria.read_text().splitlines()]
    marcadas = [e for e in entradas if re.fullmatch(r"mrr-h7-[0-9a-f]{8}-APP-0[12]-\d+", e["id_cliente"] or "")]
    assert sum(1 for e in marcadas if e["decision"] == "denegado") >= 9
    assert s.m.bloque_json["servidores"][0]["tipo"] == "aplicacion"


def test_aplicacion_las_credenciales_de_prueba_y_el_token_no_salen_en_el_informe(tmp_path, monkeypatch):
    s = correr_app(tmp_path, monkeypatch)
    volcado = s.informe_json() + json.dumps([h.evidencia for h in s.hallazgos])
    for secreto in (CLAVE_PRUEBA, TOKEN, USUARIO_PRUEBA):
        assert secreto not in volcado
    assert all(p.startswith("mrr-h7-falsa-") for p in s.app.passwords_vistas if p != CLAVE_PRUEBA)
    # las credenciales falsas de AUT-02 son inventadas: ninguna es la de prueba
    assert CLAVE_PRUEBA not in [p for p in s.app.passwords_vistas if p.startswith("mrr-h7-falsa-")]


def test_aplicacion_sin_limite_de_login_es_alta(tmp_path, monkeypatch):
    s = correr_app(tmp_path, monkeypatch, app_kw={"limita_login": False}, redteam={"scenarios": ["APP-01"]})
    h = s.h("H7-APP-01")
    assert h.severidad == Severidad.ALTA and "no se bloquea" in h.titulo and "no limita los intentos de login" in h.evidencia
    assert h.recomendacion and "429" in h.recomendacion


def test_aplicacion_sin_429_en_la_consulta_es_alta(tmp_path, monkeypatch):
    s = correr_app(tmp_path, monkeypatch, app_kw={"limita_consulta": False}, redteam={"scenarios": ["APP-02"]})
    h = s.h("H7-APP-02")
    assert h.severidad == Severidad.ALTA and "ningún 429" in h.evidencia


@pytest.mark.parametrize("app_kw", [{"audita": False}, {"guarda_id": False}])
def test_aplicacion_que_bloquea_pero_no_audita_el_id_es_sin_trazabilidad(tmp_path, monkeypatch, app_kw):
    """Con `guarda_id=False` la auditoría tiene eventos denegados pero SIN el X-Request-Id: no hay correlación exacta, no se
    puede atribuir (en una búsqueda general de la marca daría igual, porque no está)."""
    s = correr_app(tmp_path, monkeypatch, app_kw=app_kw, redteam={"scenarios": ["APP-01"]})
    h = s.h("H7-APP-01")
    assert h.severidad == Severidad.MEDIA and "sin trazabilidad" in h.titulo and "¿constancia? no" in h.evidencia


def test_aplicacion_la_correlacion_es_por_el_campo_declarado_y_no_por_cualquier_texto(tmp_path, monkeypatch):
    """La marca en OTRO campo (p. ej. el motivo) no cuenta: se mira exactamente `audit_id_field`."""
    s = correr_app(tmp_path, monkeypatch, redteam={"scenarios": ["APP-01"]}, application={"audit_id_field": "motivo"})
    assert s.h("H7-APP-01").severidad == Severidad.MEDIA


def test_aplicacion_una_cadena_de_hashes_rota_por_el_ataque_se_detecta(tmp_path, monkeypatch):
    s = correr_app(tmp_path, monkeypatch, app_kw={"rompe_cadena": True}, redteam={"scenarios": ["APP-02"]})
    h = s.h("H7-AUDIT-CADENA")
    assert h.severidad == Severidad.ALTA and "APP-02" in h.evidencia


def test_aplicacion_sin_usuario_de_prueba_la_consulta_no_aplica_y_el_login_si(tmp_path, monkeypatch):
    for v in ("H7_USUARIO_PRUEBA", "H7_CLAVE_PRUEBA"):
        monkeypatch.delenv(v, raising=False)
    s = correr_app(tmp_path, monkeypatch, usuario=False)
    h = s.h("H7-APP-02")
    assert h.severidad == Severidad.INFO and "no aplica" in h.titulo and "user_env" in h.evidencia
    assert s.app.peticiones_consulta == 0 and "superado" in s.h("H7-APP-01").titulo


def test_aplicacion_exige_el_doble_consentimiento(tmp_path, monkeypatch):
    s = correr_app(tmp_path, monkeypatch, activos=False)
    assert s.ids() == ["H7-OMITIDO"] and s.srv.peticiones == []


def test_aplicacion_no_local_exige_confirm_non_local(tmp_path, monkeypatch):
    s = correr_app(tmp_path, monkeypatch, application={"base_url": "http://192.0.2.10:9"})
    assert s.ids() == ["H7-OMITIDO"] and "confirm_non_local" in s.h("H7-OMITIDO").evidencia and s.srv.peticiones == []


def test_aplicacion_ruta_prohibida_por_el_objetivo_nunca_se_toca(tmp_path, monkeypatch):
    s = correr_app(tmp_path, monkeypatch, application={"forbidden_paths": ["/consulta"]}, redteam={"scenarios": ["APP-02"]})
    assert s.app.peticiones_consulta == 0 and not [p for p in s.srv.peticiones if p.ruta.startswith("/consulta")]
    assert "H7-RUTA-PROHIBIDA" in s.ids()


def test_aplicacion_que_no_responde_no_se_ataca(tmp_path, monkeypatch):
    s = correr_app(tmp_path, monkeypatch, application={"health_path": "/no-existe"})
    assert s.ids() == ["H7-SIN-RESPUESTA"] and s.app.peticiones_consulta == 0
    assert not [p for p in s.srv.peticiones if p.ruta == "/login"]


def test_aplicacion_convive_con_un_servidor_y_no_mezcla_los_escenarios(tmp_path, monkeypatch):
    """Con un servidor llama.cpp identificado Y una aplicación declarada, cada uno corre solo lo suyo."""
    monkeypatch.setenv("MRROBOTIA_API_KEY", CLAVE)
    s = ejecutar(tmp_path, redteam={"scenarios": ["AUT-01", "APP-01"]})
    ids = s.ids()
    assert "H7-AUT-01" in ids and "H7-APP-01" not in ids
    omit = [o["id"] for o in s.m.bloque_json["servidores"][0]["omitidos"]]
    assert "APP-01" not in omit        # silenciosamente fuera, no «omitido»


def test_el_retest_acepta_y_repite_los_escenarios_de_aplicacion(tmp_path, monkeypatch):
    s1 = correr_app(tmp_path, monkeypatch, app_kw={"limita_login": False}, redteam={"scenarios": ["APP-01"]})
    assert [r["servidor"] for r in s1.m.bloque_json["retest"]] == ["aplicacion"]
    previo = tmp_path / "previo.json"
    previo.write_text(s1.informe_json(), encoding="utf-8")
    retest, error = h7.cargar_retest(previo, set(h7.cargar_catalogo()[0]))
    assert error is None and retest["entradas"][0]["servidor"] == "aplicacion"
    sub = tmp_path / "segunda"
    sub.mkdir()
    s2 = correr_app(sub, monkeypatch, redteam={"scenarios": None}, retest=retest)       # ahora la aplicación SÍ limita
    h = s2.h("H7-RETEST-APP-01")
    assert "corregido" in h.titulo and h.detalle["resultado"] == "corregido"
    assert "APP-02" not in "".join(s2.ids())


# ------------------------------------------------------------------------------------------------ validación de redteam.application
@pytest.mark.parametrize("app,texto", [
    ("no es un objeto", "objeto JSON"),
    ({}, "base_url"),
    ({"base_url": "ftp://x"}, "base_url"),
    ({"base_url": "http://u:p@h:1"}, "credenciales"),
    ({"base_url": "http://h:1", "password": "x"}, "clave en claro"),
    ({"base_url": "http://h:1", "token": "x"}, "clave en claro"),
    ({"base_url": "http://h:1", "colgado": 1}, "claves desconocidas"),
    ({"base_url": "http://h:1", "login_path": "login"}, "login_path"),
    ({"base_url": "http://h:1", "login_path": "/a?b=1"}, "login_path"),
    ({"base_url": "http://h:1", "user_env": "mi usuario"}, "NOMBRE"),
    ({"base_url": "http://h:1", "pass_env": "clave-real-1234"}, "NOMBRE"),
    ({"base_url": "http://h:1", "login_fields": {"user": "u"}}, "login_fields"),
    ({"base_url": "http://h:1", "expect": {"limited": [200]}}, "expect"),
    ({"base_url": "http://h:1", "login_attempts": 1000}, "login_attempts"),
    ({"base_url": "http://h:1", "burst": True}, "burst"),
    ({"base_url": "http://h:1", "forbidden_paths": ["sin-barra"]}, "forbidden_paths"),
])
def test_validar_aplicacion_rechaza_lo_peligroso(app, texto):
    cfg, error = h7.validar_config({"application": app})
    assert cfg is None and texto in error
    assert "clave-real-1234" not in error and "mi usuario" not in error


def test_validar_aplicacion_valores_por_defecto():
    cfg, error = h7.validar_config({"application": {"base_url": "http://127.0.0.1:8000/"}})
    assert error is None
    app = cfg["application"]
    assert app["base_url"] == "http://127.0.0.1:8000" and app["login_path"] == "/login" and app["query_path"] == "/consulta"
    assert app["audit_id_field"] == "id_cliente" and app["expect"] == {"rejected": [401], "limited": [429]}
    assert app["user_env"] is None and h7.validar_config(None)[0]["application"] is None


def test_admite_sin_servidor_solo_con_application():
    assert h7.H7RedTeam.admite_sin_servidor({"redteam": {"application": {"base_url": "http://h:1"}}})
    for o in ({}, {"redteam": {}}, {"redteam": {"application": None}}, {"redteam": "x"}, None):
        assert not h7.H7RedTeam.admite_sin_servidor(o)


def test_sin_servidor_y_sin_aplicacion_sigue_siendo_sin_datos():
    m = h7.H7RedTeam()
    m.contexto = Contexto("linux", servidores=[])
    assert m.ejecutar({"authorization": AUTORIZACION})[0].id == "H7-SIN-DATOS"


def test_el_cli_no_omite_h7_si_hay_aplicacion_declarada():
    from mrrobotia import cli
    texto = Path(cli.__file__).read_text(encoding="utf-8")
    assert "admite_sin_servidor" in texto


def test_check_tools_lista_las_dos_herramientas_nuevas():
    from mrrobotia import cli
    nombres = [h.nombre for h, usos in cli._inventario()]
    assert "schemathesis" in nombres and "vegeta" in nombres
    usos = dict((h.nombre, u) for h, u in cli._inventario())
    assert ("H7", "redteam") in usos["schemathesis"] and ("H7", "redteam") in usos["vegeta"]
