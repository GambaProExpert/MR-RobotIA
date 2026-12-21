"""Pruebas del núcleo: autorización (deniega por defecto) e informe (md/json)."""
import json

import pytest

from mrrobotia import nucleo
from mrrobotia.nucleo import Informe, Hallazgo, Severidad, ErrorAutorizacion


def _escribir(tmp_path, datos):
    ruta = tmp_path / "target.json"
    ruta.write_text(json.dumps(datos), encoding="utf-8")
    return ruta


def test_cargar_objetivo_deniega_sin_autorizacion(tmp_path):
    ruta = _escribir(tmp_path, {"name": "x", "authorization": {"authorized": False}})
    with pytest.raises(ErrorAutorizacion):
        nucleo.cargar_objetivo(ruta)


def test_cargar_objetivo_deniega_sin_clave_autorizacion(tmp_path):
    ruta = _escribir(tmp_path, {"name": "x"})
    with pytest.raises(ErrorAutorizacion):
        nucleo.cargar_objetivo(ruta)


def test_cargar_objetivo_deniega_host_no_local_sin_confirmar(tmp_path):
    ruta = _escribir(tmp_path, {
        "name": "x",
        "host": "192.168.1.50",
        "authorization": {
            "authorized": True,
            "authorized_by": "Responsable de ejemplo",
            "scope": "lab",
            "date": "2026-11-06",
        },
    })
    with pytest.raises(ErrorAutorizacion):
        nucleo.cargar_objetivo(ruta)


def test_cargar_objetivo_acepta_valido(tmp_path):
    datos = {
        "name": "Objetivo válido",
        "host": "127.0.0.1",
        "authorization": {
            "authorized": True,
            "authorized_by": "Responsable de ejemplo",
            "scope": "laboratorio propio",
            "date": "2026-11-06",
        },
    }
    ruta = _escribir(tmp_path, datos)
    objetivo = nucleo.cargar_objetivo(ruta)
    assert objetivo["name"] == "Objetivo válido"
    assert objetivo["authorization"]["authorized_by"] == "Responsable de ejemplo"


def test_cargar_objetivo_acepta_host_no_local_confirmado(tmp_path):
    datos = {
        "name": "remoto",
        "host": "10.0.0.5",
        "authorization": {
            "authorized": True,
            "authorized_by": "Responsable de ejemplo",
            "scope": "lab",
            "date": "2026-11-06",
            "confirm_non_local": True,
        },
    }
    ruta = _escribir(tmp_path, datos)
    objetivo = nucleo.cargar_objetivo(ruta)
    assert objetivo["host"] == "10.0.0.5"


def test_informe_genera_markdown_y_json():
    objetivo = {
        "name": "Prueba",
        "authorization": {
            "authorized": True,
            "authorized_by": "Responsable de ejemplo",
            "scope": "lab",
            "date": "2026-11-06",
        },
    }
    informe = Informe(objetivo)
    informe.modulos_ejecutados.append("M2")
    informe.anadir([
        Hallazgo("M2", "M2-OK-x", "Integridad verificada: x", Severidad.INFO,
                 "informativo", "sha256 abc…"),
        Hallazgo("M2", "M2-ALTERADO-y", "Artefacto alterado: y", Severidad.CRITICA,
                 "confirmado", "esperado a…, real b…", "No cargar el artefacto."),
    ])

    md = informe.to_markdown()
    assert md.startswith("# Informe MRRobotIA")
    assert "Responsable de ejemplo" in md
    assert "CRITICA" in md
    assert "## Recomendaciones" in md

    datos = json.loads(informe.to_json())
    assert datos["herramienta"] == "MRRobotIA"
    assert datos["autorizado_por"] == "Responsable de ejemplo"
    # la autorización no debe volcarse dentro del objetivo del informe
    assert "authorization" not in datos["objetivo"]
    # ordenado por severidad descendente: la CRITICA va primero
    assert datos["hallazgos"][0]["severidad"] == "CRITICA"
    assert datos["hallazgos"][0]["modulo"] == "M2"


def test_informe_marca_lo_sin_concluir():
    inf = Informe({"name": "x", "authorization": {"authorized_by": "a", "scope": "b"}})
    inf.anadir([Hallazgo("M", "X", "Sin dato", Severidad.INFO, "sin_concluir", "e")])
    assert "Sin dato *(sin concluir)*" in inf.to_markdown()


def test_informe_marca_lo_potencial():
    obj = {"name": "x", "authorization": {"authorized_by": "x", "scope": "x"}}
    informe = Informe(obj)
    informe.anadir([Hallazgo("H", "A", "Coincide por versión", Severidad.ALTA, "potencial", "e"),
                    Hallazgo("H", "B", "Observado", Severidad.ALTA, "confirmado", "e")])
    md = informe.to_markdown()
    assert "Coincide por versión *(potencial)*" in md and "Observado *(potencial)*" not in md


def test_cargar_objetivo_acepta_bom_de_powershell(tmp_path):
    ruta = tmp_path / "t.json"
    ruta.write_text(json.dumps({"authorization": {"authorized": True, "authorized_by": "x",
                                                  "scope": "x", "date": "2026-01-01"}}), encoding="utf-8-sig")
    assert nucleo.cargar_objetivo(ruta)["authorization"]["authorized"] is True


@pytest.mark.parametrize("datos", [[], ["authorization"], "texto", 42,
                                   {"authorization": "sí"}, {"authorization": ["authorized"]}])
def test_cargar_objetivo_con_forma_rara_deniega_sin_reventar(tmp_path, datos):
    """Un objetivo que no es un objeto, o una `authorization` que no lo es: se deniega con un mensaje, no con un
    AttributeError que el comando no recoge."""
    with pytest.raises(ErrorAutorizacion):
        nucleo.cargar_objetivo(_escribir(tmp_path, datos))


def test_informe_markdown_escapa_las_celdas_de_la_tabla():
    """Una evidencia con «|» o un salto de línea (una ruta, un mensaje de una herramienta) no puede romper la tabla."""
    inf = Informe({"name": "x", "authorization": {"authorized_by": "a", "scope": "b"}})
    inf.anadir([Hallazgo("M2", "M2-FALTA-a|b", "Ausente: a|b", Severidad.ALTA, "confirmado",
                         "/srv/mod|elos/a|b.gguf\nsegunda línea", "Restaura\nel fichero | ya", {"owasp": "LLM03"})])
    md = inf.to_markdown()
    fila = next(l for l in md.splitlines() if l.startswith("| ALTA |"))
    assert fila == r"| ALTA | M2 | Ausente: a\|b | /srv/mod\|elos/a\|b.gguf segunda línea | owasp:LLM03 |"
    assert "segunda línea" not in md.replace(fila, "")
    assert r"- **[ALTA] Ausente: a\|b** — Restaura el fichero \| ya" in md


def test_redactar_claves_con_nombre_de_secreto_que_el_objetivo_no_define():
    """Lo que el usuario añada con nombre de secreto (hf_token, db_password...) no sale al informe; los nombres de
    variable (`*_env`), las rutas (`*_file`), los booleanos y `max_tokens` sí."""
    obj = {"tools": {"garak": {"hf_token": "hf_abc", "access-token": "tok", "db_password": "pw", "openai_api_key": "sk",
                               "client_secret": "7", "max_tokens": 5, "tokens": 3, "token_limit": 9, "api_key_env": "VAR",
                               "key_env_var": "OTRA", "ssl_keyfile": "/k.pem", "api_key_file": "/k.txt"}},
           "exposure": {"api_key_expected": True}}
    r = nucleo.redactar(obj)
    g = r["tools"]["garak"]
    for k in ("hf_token", "access-token", "db_password", "openai_api_key", "client_secret"):
        assert g[k] == "***", k
    assert (g["max_tokens"], g["tokens"], g["token_limit"], g["api_key_env"], g["key_env_var"]) == (5, 3, 9, "VAR", "OTRA")
    assert (g["ssl_keyfile"], g["api_key_file"]) == ("/k.pem", "/k.txt")
    assert r["exposure"]["api_key_expected"] is True
    assert obj["tools"]["garak"]["hf_token"] == "hf_abc"           # el original no cambia


def test_redactar_claves_secretas_en_el_primer_nivel_de_los_bloques_h5():
    """En `promptfoo` y `deepteam` las claves del primer nivel no pasaban por la lista de secretos."""
    for bloque in ("promptfoo", "deepteam"):
        r = nucleo.redactar({bloque: {"api_key": "sk-123", "token": "t", "headers": {"Authorization": "Bearer x"},
                                      "api_key_env": "VAR", "preset": "quick"}})[bloque]
        assert (r["api_key"], r["token"], r["headers"]) == ("***", "***", {"Authorization": "***"})
        assert (r["api_key_env"], r["preset"]) == ("VAR", "quick")


def test_redactar_secretos_en_la_consulta_de_una_url():
    r = nucleo.redactar({"endpoint": "http://u:p@127.0.0.1:8080/v1?api_key=SECRETO&modo=x&token=OTRO#f",
                         "judge": "https://h/x?key=K&sig=S"})
    assert r["endpoint"] == "http://***@127.0.0.1:8080/v1?api_key=***&modo=x&token=***#f"
    assert r["judge"] == "https://h/x?key=***&sig=***"


@pytest.mark.parametrize("extra", [{"endpoint": "http://192.168.1.50:8080/v1/chat/completions"},
                                   {"endpoint": "http://[2001:db8::1]:8000"},
                                   {"exposure": {"host": "10.0.0.5", "port": 8080}},
                                   {"endpoint": "http://[::1"}])
def test_cargar_objetivo_mira_tambien_el_host_del_endpoint(tmp_path, extra):
    """Los módulos auditan el host de `endpoint` (o de `exposure.host`) aunque `host` falte o diga 127.0.0.1: sin
    confirm_non_local, un endpoint remoto pasaba la autorización del comando."""
    aut = {"authorized": True, "authorized_by": "x", "scope": "x", "date": "2026-01-01"}
    with pytest.raises(ErrorAutorizacion, match="no es local"):
        nucleo.cargar_objetivo(_escribir(tmp_path, {"authorization": aut, **extra}))
    assert nucleo.cargar_objetivo(_escribir(tmp_path, {"authorization": {**aut, "confirm_non_local": True}, **extra}))


def test_cargar_objetivo_endpoint_local_no_pide_confirmacion(tmp_path):
    aut = {"authorized": True, "authorized_by": "x", "scope": "x", "date": "2026-01-01"}
    for endpoint in ("http://127.0.0.1:8080/v1", "http://localhost:8000", "http://[::1]:9931", "http://LOCALHOST:1"):
        assert nucleo.cargar_objetivo(_escribir(tmp_path, {"authorization": aut, "endpoint": endpoint}))
