"""Pruebas de H3 (Trivy): normalización de la salida y, sobre todo, la garantía
de que el VALOR de un secreto NUNCA aparece en el informe.

No requieren Trivy instalado: la función de normalización es pura (se le pasa un
dict fabricado) y las rutas de ejecución se simulan sustituyendo
`herramientas.ejecutar`. Nada se descarga ni se ejecuta contra disco real.
"""
import json
import os
import types

from mrrobotia import herramientas
from mrrobotia.herramientas import Resultado
from mrrobotia.modulos.h3_host import H3Host, _hallazgos_desde_trivy
from mrrobotia.nucleo import Severidad


# Valor de secreto de juguete que JAMÁS debe acabar en un hallazgo.
SECRETO = "AKIASECRETVALUE123"


def _todos_los_campos(hallazgos):
    """Concatena TODOS los campos de texto de todos los hallazgos, para poder
    afirmar que una cadena prohibida no se cuela en ninguno."""
    trozos = []
    for h in hallazgos:
        trozos += [h.modulo, h.id, h.titulo, h.severidad.name, h.estado,
                   h.evidencia, h.recomendacion, repr(h.refs)]
    return "\n".join(trozos)


def test_normaliza_cve_y_secreto_sin_filtrar_el_valor():
    obj = {
        "Results": [
            {
                "Target": "deploy/package-lock.json",
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "CVE-2024-0001",
                        "PkgName": "openssl",
                        "InstalledVersion": "3.0.2",
                        "FixedVersion": "3.0.14",
                        "Severity": "CRITICAL",
                        "Title": "openssl: buffer overflow",
                    }
                ],
            },
            {
                "Target": "deploy/.env",
                "Secrets": [
                    {
                        "RuleID": "aws-access-key",
                        "Severity": "CRITICAL",
                        "StartLine": 4,
                        # Trivy trae el valor en Match/Code: NO debe propagarse.
                        "Match": SECRETO,
                        "Code": {"Lines": [{"Content": SECRETO}]},
                    }
                ],
            },
        ]
    }

    hallazgos = _hallazgos_desde_trivy(obj)
    por_id = {h.id: h for h in hallazgos}

    # El CVE se mapea con su id y severidad CRÍTICA.
    assert "H3-HOST-CVE-CVE-2024-0001" in por_id
    assert por_id["H3-HOST-CVE-CVE-2024-0001"].severidad == Severidad.CRITICA

    # El secreto se reporta por regla + fichero:línea.
    assert "H3-HOST-SECRET-aws-access-key" in por_id
    secreto = por_id["H3-HOST-SECRET-aws-access-key"]
    assert secreto.evidencia == "aws-access-key en deploy/.env:4"

    # INVARIANTE DURO: el valor del secreto no aparece en NINGÚN campo de NINGÚN hallazgo.
    assert SECRETO not in _todos_los_campos(hallazgos)


def test_sin_hallazgos_devuelve_limpio():
    hallazgos = _hallazgos_desde_trivy({"Results": []})
    assert len(hallazgos) == 1
    assert hallazgos[0].id == "H3-HOST-LIMPIO"
    assert hallazgos[0].severidad == Severidad.INFO


def test_misconfig_se_normaliza():
    obj = {
        "Results": [
            {
                "Target": "Dockerfile",
                "Misconfigurations": [
                    {
                        "ID": "DS002",
                        "AVDID": "AVD-DS-0002",
                        "Title": "Image user should not be 'root'",
                        "Severity": "HIGH",
                        "Resolution": "Add 'USER <non root user>' to the Dockerfile",
                    }
                ],
            }
        ]
    }
    por_id = {h.id: h for h in _hallazgos_desde_trivy(obj)}
    assert "H3-HOST-MISCONFIG-DS002" in por_id
    assert por_id["H3-HOST-MISCONFIG-DS002"].severidad == Severidad.ALTA
    assert "Dockerfile" in por_id["H3-HOST-MISCONFIG-DS002"].evidencia


def test_trunca_por_categoria_y_resume():
    muchas = [
        {"VulnerabilityID": f"CVE-X-{i}", "PkgName": "p", "InstalledVersion": "1",
         "FixedVersion": "2", "Severity": "LOW", "Title": "t"}
        for i in range(30)
    ]
    hallazgos = _hallazgos_desde_trivy({"Results": [{"Target": "t", "Vulnerabilities": muchas}]})
    cves = [h for h in hallazgos if h.id.startswith("H3-HOST-CVE-")]
    assert len(cves) == 25                      # recortado a MAX_POR_CATEGORIA
    assert any(h.id == "H3-HOST-RESUMEN" for h in hallazgos)


# --- Rutas de ejecución, SIN Trivy real (se sustituye herramientas.ejecutar) -----

_DET = types.SimpleNamespace(ruta="trivy", version="0.50.0", disponible=True, error=None)


def test_auditar_sin_ruta_declarada():
    """Sin host_trivy.ruta en el objetivo, un INFO 'SIN-RUTA' (no se ejecuta nada)."""
    hallazgos = H3Host()._auditar({}, _DET)
    assert len(hallazgos) == 1
    assert hallazgos[0].id == "H3-HOST-SIN-RUTA"
    assert hallazgos[0].severidad == Severidad.INFO


def test_auditar_ejecucion_ok_antepone_offline(tmp_path, monkeypatch):
    salida = json.dumps({"Results": [{
        "Target": "x", "Vulnerabilities": [{
            "VulnerabilityID": "CVE-2024-0002", "PkgName": "zlib",
            "InstalledVersion": "1.2.0", "FixedVersion": "1.3", "Severity": "HIGH",
            "Title": "zlib bug"}]}]})
    monkeypatch.setattr(herramientas, "ejecutar",
                        lambda *a, **k: Resultado(0, salida, "", False, None))

    objetivo = {"trivy_host": {"path": str(tmp_path)}}
    hallazgos = H3Host()._auditar(objetivo, _DET)
    assert hallazgos[0].id == "H3-HOST-OFFLINE"            # contexto de honestidad primero
    assert any(h.id == "H3-HOST-CVE-CVE-2024-0002" for h in hallazgos)


def test_host_no_local_sin_ruta_lo_explica():
    hallazgos = H3Host()._auditar({"host": "192.0.2.1"}, _DET)
    assert [h.id for h in hallazgos] == ["H3-HOST-NO-LOCAL"] and hallazgos[0].severidad == Severidad.INFO


def test_host_no_local_con_ruta_local_lo_aclara(tmp_path, monkeypatch):
    monkeypatch.setattr(herramientas, "ejecutar", lambda *a, **k: Resultado(0, json.dumps({"Results": []}), "", False, None))
    hallazgos = H3Host()._auditar({"host": "192.0.2.1", "trivy_host": {"path": str(tmp_path)}}, _DET)
    assert hallazgos[0].id == "H3-HOST-RUTA-LOCAL" and "ruta local" in hallazgos[0].evidencia
    assert any(h.id == "H3-HOST-LIMPIO" for h in hallazgos)


def test_host_local_no_lleva_la_aclaracion(tmp_path, monkeypatch):
    monkeypatch.setattr(herramientas, "ejecutar", lambda *a, **k: Resultado(0, json.dumps({"Results": []}), "", False, None))
    hallazgos = H3Host()._auditar({"trivy_host": {"path": str(tmp_path)}}, _DET)
    assert "H3-HOST-RUTA-LOCAL" not in [h.id for h in hallazgos]


def test_auditar_timeout(tmp_path, monkeypatch):
    monkeypatch.setattr(herramientas, "ejecutar",
                        lambda *a, **k: Resultado(None, "", "", True, "timeout"))
    objetivo = {"trivy_host": {"path": str(tmp_path)}}
    hallazgos = H3Host()._auditar(objetivo, _DET)
    assert len(hallazgos) == 1
    assert hallazgos[0].id == "H3-HOST-TIMEOUT"
    assert hallazgos[0].severidad == Severidad.MEDIA


def test_auditar_error(tmp_path, monkeypatch):
    monkeypatch.setattr(herramientas, "ejecutar",
                        lambda *a, **k: Resultado(2, "", "boom", False, None))
    objetivo = {"trivy_host": {"path": str(tmp_path)}}
    hallazgos = H3Host()._auditar(objetivo, _DET)
    assert len(hallazgos) == 1
    assert hallazgos[0].id == "H3-HOST-ERROR"
    assert hallazgos[0].severidad == Severidad.MEDIA


def test_trivy_sin_base_da_info_claro(tmp_path, monkeypatch):
    err = "FATAL	Fatal error	run error: init error: DB error: database error: --skip-db-update cannot be specified on the first run"
    monkeypatch.setattr(herramientas, "ejecutar", lambda *a, **k: Resultado(1, "", err, False, None))
    hallazgos = H3Host()._auditar({"trivy_host": {"path": str(tmp_path)}}, _DET)
    assert [h.id for h in hallazgos] == ["H3-HOST-SIN-BASE"]
    h = hallazgos[0]
    assert h.severidad == Severidad.INFO and "download-db-only" in h.recomendacion


def test_trivy_error_distinto_sigue_siendo_error(tmp_path, monkeypatch):
    monkeypatch.setattr(herramientas, "ejecutar", lambda *a, **k: Resultado(1, "", "permission denied", False, None))
    hallazgos = H3Host()._auditar({"trivy_host": {"path": str(tmp_path)}}, _DET)
    assert hallazgos[0].id == "H3-HOST-ERROR"


# --- revisión 0.17.1 ----------------------------------------------------------------------
def _trivy(monkeypatch, salida, ordenes=None):
    def ejecutar(cmd, **k):
        if ordenes is not None:
            ordenes.append(cmd)
        return Resultado(0, json.dumps(salida), "", False, None)
    monkeypatch.setattr(herramientas, "ejecutar", ejecutar)


def test_sin_paquetes_que_cruzar_no_es_limpio_sin_mas(tmp_path, monkeypatch):
    """Una carpeta sin manifiestos de dependencias (este repositorio, validado en real) daba «limpio» sin haber
    cruzado ni un paquete con la base de CVE."""
    _trivy(monkeypatch, {"SchemaVersion": 2, "ArtifactName": "."})
    hallazgos = H3Host()._auditar({"trivy_host": {"path": str(tmp_path)}}, _DET)
    por_id = {h.id: h for h in hallazgos}
    assert por_id["H3-HOST-SIN-PAQUETES"].estado == "sin_concluir"
    assert "0 con paquetes" in por_id["H3-HOST-LIMPIO"].evidencia


def test_con_manifiesto_sin_cve_si_es_limpio(tmp_path, monkeypatch):
    _trivy(monkeypatch, {"Results": [{"Target": "requirements.txt", "Class": "lang-pkgs", "Type": "pip"}]})
    ids = [h.id for h in H3Host()._auditar({"trivy_host": {"path": str(tmp_path)}}, _DET)]
    assert "H3-HOST-LIMPIO" in ids and "H3-HOST-SIN-PAQUETES" not in ids


def test_sin_escaner_de_vulnerabilidades_no_se_pide_paquetes(tmp_path, monkeypatch):
    _trivy(monkeypatch, {"Results": []})
    ids = [h.id for h in H3Host()._auditar({"trivy_host": {"path": str(tmp_path), "scanners": "secret"}}, _DET)]
    assert "H3-HOST-SIN-PAQUETES" not in ids


def test_scanners_y_severity_como_cadena_o_lista(tmp_path, monkeypatch):
    """Antes «scanners»: "vuln,secret" se convertía en «v,u,l,n,,,s,...» y «severity» como lista rompía la orden."""
    ordenes = []
    _trivy(monkeypatch, {"Results": []}, ordenes)
    H3Host()._auditar({"trivy_host": {"path": str(tmp_path), "scanners": "vuln,secret",
                                      "severity": ["CRITICAL", "HIGH"]}}, _DET)
    cmd = ordenes[0]
    assert cmd[cmd.index("--scanners") + 1] == "vuln,secret" and cmd[cmd.index("--severity") + 1] == "CRITICAL,HIGH"
    assert all(isinstance(x, str) for x in cmd)


def test_tools_nulo_y_salida_no_objeto_no_revientan(tmp_path, monkeypatch):
    _trivy(monkeypatch, {"Results": []})
    H3Host()._auditar({"trivy_host": {"path": str(tmp_path)}, "tools": None}, _DET)
    _trivy(monkeypatch, None)
    (h,) = H3Host()._auditar({"trivy_host": {"path": str(tmp_path)}}, _DET)
    assert h.id == "H3-HOST-ERROR"


def test_ruta_declarada_que_no_existe_lo_dice(tmp_path):
    (h,) = H3Host()._auditar({"trivy_host": {"path": str(tmp_path / "no_existe")}}, _DET)
    assert h.id == "H3-HOST-SIN-RUTA" and "no existe" in h.titulo and h.estado == "sin_concluir"


def test_ruta_que_empieza_por_guion_no_se_pasa_a_trivy(monkeypatch):
    """Antes iba como último argumento de `trivy fs` y podía leerse como una opción."""
    monkeypatch.setattr(herramientas, "ejecutar", lambda *a, **k: (_ for _ in ()).throw(AssertionError("trivy lanzado")))
    hallazgos = H3Host()._auditar({"trivy_host": {"path": "--config=/etc"}}, _DET)
    assert [h.id for h in hallazgos] == ["H3-HOST-ERROR"] and hallazgos[0].estado == "sin_concluir"


def test_trivy_sin_telemetria_ni_consulta_de_version(tmp_path, monkeypatch):
    """Medido en la prueba de la release: con --offline-scan Trivy 0.76.2 seguía saliendo a Internet (consulta de
    versión y telemetría). El escaneo debe llevar las dos cortadas en su entorno."""
    vistos = {}

    def ejecutar(cmd, **k):
        vistos.update(k)
        return Resultado(0, json.dumps({"Results": []}), "", False, None)
    monkeypatch.setattr(herramientas, "ejecutar", ejecutar)
    H3Host()._auditar({"trivy_host": {"path": str(tmp_path)}}, _DET)
    env = vistos["env"]
    assert env["TRIVY_SKIP_VERSION_CHECK"] == "true" and env["TRIVY_DISABLE_TELEMETRY"] == "true"
    assert env.get("PATH") == os.environ.get("PATH")          # hereda el resto del entorno
