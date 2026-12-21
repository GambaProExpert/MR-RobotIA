"""Pruebas de M2: integridad SHA-256 de artefactos contra el manifiesto."""
import json

from mrrobotia.modulos.m2_integridad import M2Integridad, sha256_fichero
from mrrobotia.nucleo import Severidad


def _crear(ruta, contenido):
    ruta.write_bytes(contenido)
    return ruta


def test_m2_un_hallazgo_por_tipo(tmp_path):
    coincide = _crear(tmp_path / "coincide.gguf", b"artefacto correcto")
    alterado = _crear(tmp_path / "alterado.gguf", b"artefacto realmente distinto")
    sinref = _crear(tmp_path / "sinref.gguf", b"artefacto sin hash de referencia")
    ausente = tmp_path / "ausente.gguf"  # a proposito, no se crea

    sha_ok = sha256_fichero(coincide)

    manif = tmp_path / "manifiesto.json"
    manif.write_text("{}", encoding="utf-8")  # existe pero sin firma

    objetivo = {
        "manifest": str(manif),
        "manifest_signed": False,
        "artifacts": [
            {"path": str(coincide), "sha256": sha_ok},
            {"path": str(alterado), "sha256": "0" * 64},
            {"path": str(ausente), "sha256": "0" * 64},
            {"path": str(sinref)},
        ],
    }

    hallazgos = M2Integridad().ejecutar(objetivo)
    por_id = {h.id: h for h in hallazgos}

    assert por_id["M2-OK-coincide.gguf"].severidad == Severidad.INFO
    assert por_id["M2-ALTERADO-alterado.gguf"].severidad == Severidad.CRITICA
    assert por_id["M2-FALTA-ausente.gguf"].severidad == Severidad.ALTA
    assert por_id["M2-SINREF-sinref.gguf"].severidad == Severidad.MEDIA
    assert por_id["M2-MANIF-SIN-FIRMA"].severidad == Severidad.MEDIA


def test_m2_manifiesto_firmado_y_hash_desde_manifiesto(tmp_path):
    art = _crear(tmp_path / "modelo.gguf", b"pesos del modelo")
    sha = sha256_fichero(art)
    manif = tmp_path / "manifiesto.json"
    manif.write_text(json.dumps({"modelo.gguf": {"sha256": sha}}), encoding="utf-8")

    objetivo = {
        "manifest": str(manif),
        "manifest_signed": True,
        "artifacts": [{"path": str(art)}],
    }
    ids = {h.id for h in M2Integridad().ejecutar(objetivo)}
    assert "M2-MANIF-SIN-FIRMA" not in ids   # firmado: no debe avisar
    assert "M2-OK-modelo.gguf" in ids        # hash tomado del manifiesto


def test_m2_manifiesto_ausente_y_sin_artefactos(tmp_path):
    objetivo = {
        "manifest": str(tmp_path / "no_existe.json"),
        "artifacts": [],
    }
    por_id = {h.id: h for h in M2Integridad().ejecutar(objetivo)}
    assert por_id["M2-MANIF-FALTA"].severidad == Severidad.ALTA
    assert por_id["M2-SIN-ARTEFACTOS"].severidad == Severidad.INFO


def test_m2_sha256_no_valido_no_es_alteracion(tmp_path):
    art = _crear(tmp_path / "modelo.gguf", b"contenido")
    manif = tmp_path / "manifiesto.json"
    manif.write_text(json.dumps({"modelo.gguf": {"sha256": "pon_aqui_un_hash"}}), encoding="utf-8")
    for declarado in ("relleno-que-no-es-un-hash", "ab" * 31, "g" * 64, 12345):
        hallazgos = M2Integridad().ejecutar(
            {"artifacts": [{"path": str(art), "sha256": declarado}]})
        assert [h.id for h in hallazgos] == ["M2-SHA-INVALIDO-modelo.gguf"]
        h = hallazgos[0]
        assert (h.severidad, h.estado) == (Severidad.INFO, "sin_concluir")
        assert "no es un SHA-256" in h.evidencia and str(declarado) not in h.evidencia
        assert sha256_fichero(art) in h.evidencia
    # El mismo valor inválido puesto en el manifiesto da el mismo resultado.
    hallazgos = M2Integridad().ejecutar(
        {"manifest": str(manif), "manifest_signed": True, "artifacts": [{"path": str(art)}]})
    assert [h.id for h in hallazgos] == ["M2-SHA-INVALIDO-modelo.gguf"]


def test_m2_sha256_valido_en_mayusculas_sigue_comparando(tmp_path):
    art = _crear(tmp_path / "modelo.gguf", b"contenido")
    sha = sha256_fichero(art)
    assert [h.id for h in M2Integridad().ejecutar({"artifacts": [{"path": str(art), "sha256": sha.upper()}]})] \
        == ["M2-OK-modelo.gguf"]
    assert [h.id for h in M2Integridad().ejecutar({"artifacts": [{"path": str(art), "sha256": "0" * 64}]})] \
        == ["M2-ALTERADO-modelo.gguf"]


def test_m2_el_mensaje_nombra_la_fuente_del_hash(tmp_path):
    art = _crear(tmp_path / "a.gguf", b"contenido")
    manif = tmp_path / "m.json"
    manif.write_text(json.dumps({"a.gguf": {"sha256": "1" * 64}}), encoding="utf-8")
    en_linea = M2Integridad().ejecutar({"artifacts": [{"path": str(art), "sha256": "0" * 64}]})
    h = [x for x in en_linea if x.id == "M2-ALTERADO-a.gguf"][0]
    assert "manifiesto" not in h.titulo and "objetivo" in h.evidencia
    del_manif = M2Integridad().ejecutar({"manifest": str(manif), "artifacts": [{"path": str(art)}]})
    h = [x for x in del_manif if x.id == "M2-ALTERADO-a.gguf"][0]
    assert "manifiesto" in h.evidencia


def test_m2_manifiesto_con_bom(tmp_path):
    art = _crear(tmp_path / "a.gguf", b"contenido")
    manif = tmp_path / "m.json"
    manif.write_text(json.dumps({"a.gguf": {"sha256": sha256_fichero(art)}}), encoding="utf-8-sig")
    hs = M2Integridad().ejecutar({"manifest": str(manif), "artifacts": [{"path": str(art)}]})
    assert "M2-OK-a.gguf" in [h.id for h in hs]


# ------------------------------------------------------- entradas raras: un fallo no se lleva el resto de M2
def _ids(hallazgos):
    return [h.id for h in hallazgos]


def test_m2_manifiesto_ilegible_no_impide_comparar_los_hashes_declarados(tmp_path):
    art = _crear(tmp_path / "modelo.gguf", b"pesos")
    for contenido in ("{no es json", "[1, 2]", '"texto"'):
        manif = tmp_path / "manifiesto.json"
        manif.write_text(contenido, encoding="utf-8")
        hallazgos = M2Integridad().ejecutar({"manifest": str(manif), "manifest_signed": True,
                                             "artifacts": [{"path": str(art), "sha256": sha256_fichero(art)}]})
        assert _ids(hallazgos) == ["M2-MANIF-ILEGIBLE", "M2-OK-modelo.gguf"]
        assert hallazgos[0].severidad == Severidad.ALTA


def test_m2_manifiesto_con_el_hash_como_texto(tmp_path):
    """`{"modelo.gguf": "<sha256>"}` sin el objeto intermedio: se acepta en lugar de reventar con AttributeError."""
    art = _crear(tmp_path / "modelo.gguf", b"pesos")
    manif = tmp_path / "manifiesto.json"
    manif.write_text(json.dumps({"modelo.gguf": sha256_fichero(art), "otro.gguf": 5}), encoding="utf-8")
    otro = _crear(tmp_path / "otro.gguf", b"x")
    hallazgos = M2Integridad().ejecutar({"manifest": str(manif), "manifest_signed": True,
                                         "artifacts": [{"path": str(art)}, {"path": str(otro)}]})
    assert _ids(hallazgos) == ["M2-OK-modelo.gguf", "M2-SHA-INVALIDO-otro.gguf"]


def test_m2_una_carpeta_no_se_lee_como_fichero(tmp_path):
    """Una base ChromaDB es una carpeta: antes, abrirla tumbaba todo M2 (PermissionError en Windows)."""
    base = tmp_path / "chroma_db"
    base.mkdir()
    art = _crear(tmp_path / "modelo.gguf", b"pesos")
    hallazgos = M2Integridad().ejecutar({"artifacts": [{"path": str(base), "sha256": "0" * 64},
                                                       {"path": str(art), "sha256": sha256_fichero(art)}]})
    assert _ids(hallazgos) == ["M2-NO-FICHERO-chroma_db", "M2-OK-modelo.gguf"]
    assert (hallazgos[0].severidad, hallazgos[0].estado) == (Severidad.INFO, "sin_concluir")


def test_m2_entradas_de_artifacts_mal_formadas(tmp_path):
    art = _crear(tmp_path / "modelo.gguf", b"pesos")
    sha = sha256_fichero(art)
    hallazgos = M2Integridad().ejecutar({"artifacts": ["modelo.gguf", {"sha256": sha}, {"path": 5},
                                                       {"path": str(art), "sha256": sha}]})
    assert _ids(hallazgos) == ["M2-ARTEFACTO-INVALIDO"] * 3 + ["M2-OK-modelo.gguf"]
    # Un único objeto en lugar de una lista también se revisa.
    assert _ids(M2Integridad().ejecutar({"artifacts": {"path": str(art), "sha256": sha}})) == ["M2-OK-modelo.gguf"]


def test_m2_un_artefacto_ilegible_no_impide_revisar_los_demas(tmp_path, monkeypatch):
    from mrrobotia.modulos import m2_integridad
    malo = _crear(tmp_path / "malo.gguf", b"x")
    bueno = _crear(tmp_path / "bueno.gguf", b"y")
    sha_bueno = sha256_fichero(bueno)
    real = m2_integridad.sha256_fichero

    def falla_con_malo(ruta, *a, **k):
        if str(ruta).endswith("malo.gguf"):
            raise PermissionError("sin permiso")
        return real(ruta, *a, **k)

    monkeypatch.setattr(m2_integridad, "sha256_fichero", falla_con_malo)
    hallazgos = M2Integridad().ejecutar({"artifacts": [{"path": str(malo)}, {"path": str(bueno), "sha256": sha_bueno}]})
    assert _ids(hallazgos) == ["M2-ILEGIBLE-malo.gguf", "M2-OK-bueno.gguf"]
    assert "sin permiso" not in hallazgos[0].evidencia and "PermissionError" in hallazgos[0].evidencia
