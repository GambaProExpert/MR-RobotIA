"""Pruebas del núcleo orquestador de herramientas externas (`herramientas.py`).

NO requieren ninguna herramienta de seguridad instalada: usan el propio intérprete
de Python (`sys.executable`) como "binario externo" de prueba, con overrides de ruta.
Así se verifica el andamiaje (detección, ejecución, timeout, versión y el patrón de
`ModuloHerramienta`) de forma reproducible y offline.
"""
import sys

from mrrobotia.herramientas import (
    Herramienta, detectar, ejecutar, _version_menor, ModuloHerramienta,
)
from mrrobotia.nucleo import Hallazgo, Severidad


def test_detectar_con_override_a_python():
    """Con un override de ruta al propio Python, se detecta disponible y con versión."""
    H = Herramienta("py", "python")
    det = detectar(H, overrides={"py": {"path": sys.executable}})
    assert det.disponible is True
    assert det.ruta == sys.executable
    assert det.version is not None          # 'python --version' imprime 3.x


def test_detectar_binario_inexistente():
    """Un binario que no está en el PATH y sin override se marca como no disponible."""
    H = Herramienta("fantasma", "no_existe_xyz_123")
    det = detectar(H)
    assert det.disponible is False
    assert det.ruta is None
    assert det.version is None


def test_ejecutar_ok():
    """Un proceso que termina bien devuelve returncode 0 y su stdout capturado."""
    res = ejecutar([sys.executable, "-c", "print('ok')"])
    assert res.returncode == 0
    assert res.expiro is False
    assert "ok" in res.stdout


def test_ejecutar_timeout():
    """Si el proceso excede el timeout, se marca expiro=True sin propagar excepción."""
    res = ejecutar([sys.executable, "-c", "import time;time.sleep(5)"], timeout=1)
    assert res.expiro is True
    assert res.returncode is None


def test_version_menor():
    """Comparación de versiones por tuplas de int (1.2.0 < 1.10.0; 2.0 no < 1.9)."""
    assert _version_menor("1.2.0", "1.10.0") is True
    assert _version_menor("2.0", "1.9") is False


# --- Subclases de prueba: ejercitan el patrón de ModuloHerramienta sin red -------

class _Fake(ModuloHerramienta):
    """Herramienta que NO está instalada: debe informar, no reventar."""
    nombre = "MX"
    titulo = "t"
    herramienta = Herramienta("mx", "no_existe_xyz_123", instalar_con="pip install mx")
    activo = False

    def _auditar(self, objetivo, det):
        return []


class _Ok(ModuloHerramienta):
    """Herramienta disponible (Python): el patrón antepone el hallazgo de versión."""
    nombre = "MX"
    titulo = "t"
    herramienta = Herramienta("py", "python")
    activo = False

    def _auditar(self, objetivo, det):
        return [Hallazgo("MX", "MX-TEST", "t", Severidad.INFO, "informativo", "x")]


def test_modulo_herramienta_no_instalada():
    """Sin la herramienta, devuelve exactamente un hallazgo INFO '*-NO-INSTALADA'."""
    hallazgos = _Fake().ejecutar({})
    assert len(hallazgos) == 1
    assert hallazgos[0].id == "MX-NO-INSTALADA"
    assert hallazgos[0].severidad == Severidad.INFO


def test_modulo_herramienta_disponible_antepone_version():
    """Con la herramienta disponible, el primer hallazgo es el de trazabilidad '*-VERSION'."""
    objetivo = {"tools": {"py": {"path": sys.executable}}}
    hallazgos = _Ok().ejecutar(objetivo)
    assert len(hallazgos) == 2
    assert hallazgos[0].id == "MX-VERSION"
    assert hallazgos[1].id == "MX-TEST"


# ------------------------------------------------------------------------------ consulta de versión: reintento acotado
def _version_con_fallo_inicial(tmp_path, modo):
    """Script que falla la primera vez (se queda colgado o no imprime versión) y a la segunda da la versión."""
    marca = tmp_path / "ya"
    guion = tmp_path / "ver.py"
    guion.write_text(
        "import sys, time, pathlib\n"
        f"m = pathlib.Path({str(marca)!r})\n"
        "if not m.exists():\n"
        "    m.write_text('x')\n"
        f"    {'time.sleep(30)' if modo == 'cuelga' else 'print(\"arrancando\"); sys.exit(0)'}\n"
        "print('1.2.3')\n", encoding="utf-8")
    return guion


def test_version_se_reintenta_si_la_primera_consulta_agota_el_tiempo(tmp_path, monkeypatch):
    from mrrobotia import herramientas
    monkeypatch.setattr(herramientas, "TIMEOUT_VERSION", 2)
    guion = _version_con_fallo_inicial(tmp_path, "cuelga")
    H = Herramienta("py", "python", version_args=(str(guion),))
    det = detectar(H, overrides={"py": {"path": sys.executable}})
    assert det.version == "1.2.3"


def test_version_se_reintenta_si_la_primera_no_da_version(tmp_path):
    guion = _version_con_fallo_inicial(tmp_path, "vacia")
    H = Herramienta("py", "python", version_args=(str(guion),))
    assert detectar(H, overrides={"py": {"path": sys.executable}}).version == "1.2.3"


def test_el_reintento_esta_acotado(tmp_path, monkeypatch):
    from mrrobotia import herramientas
    monkeypatch.setattr(herramientas, "TIMEOUT_VERSION", 1)
    H = Herramienta("py", "python", version_args=("-c", "import time; time.sleep(20)"))
    det = detectar(H, overrides={"py": {"path": sys.executable}})
    assert det.disponible and det.version is None and det.error == "TimeoutExpired"


def test_el_reintento_tras_agotar_el_tiempo_usa_un_tope_corto(monkeypatch):
    """El primer intento tiene el tope completo (60 s, o 90 s con carpeta de trabajo); el reintento, el corto (20 s):
    ya encuentra las cachés calientes. Así `--check-tools` con 7 herramientas no pasa de unos 9-10 min en el peor caso."""
    import subprocess
    from mrrobotia import herramientas
    topes = []

    def agota(args, timeout, **kw):
        topes.append(timeout)
        raise subprocess.TimeoutExpired(args, timeout)

    monkeypatch.setattr(herramientas, "_ejecutar_capturando", agota)
    H = Herramienta("py", "python")
    assert detectar(H, overrides={"py": {"path": sys.executable}}).error == "TimeoutExpired"
    assert topes == [herramientas.TIMEOUT_VERSION, herramientas.TIMEOUT_REINTENTO_VERSION] == [60, 20]
    topes.clear()
    assert detectar(H, overrides={"py": {"path": sys.executable}}, cwd=".").error == "TimeoutExpired"
    assert topes == [90, 20]


# --------------------------------------------- tiempo agotado: se mata el árbol, no solo el hijo directo
def _lanzador_con_nieto(tmp_path):
    """Script que hace de lanzador (como el .exe de un entorno virtual o un .cmd de npm): arranca un nieto que hereda
    stdout y stderr, espera a que anote su PID y se queda colgado. Devuelve (guion, fichero con el PID del nieto)."""
    pid_nieto = tmp_path / "nieto.pid"
    guion = tmp_path / "lanzador.py"
    guion.write_text(
        "import os, subprocess, sys, time, pathlib\n"
        f"p = pathlib.Path({str(pid_nieto)!r})\n"
        "subprocess.Popen([sys.executable, '-c', "
        "'import os, pathlib, sys, time; pathlib.Path(sys.argv[1]).write_text(str(os.getpid())); time.sleep(20)', "
        "str(p)])\n"
        "fin = time.monotonic() + 10\n"
        "while not p.exists() and time.monotonic() < fin:\n"
        "    time.sleep(0.05)\n"
        "print('listo', flush=True)\n"
        "time.sleep(20)\n", encoding="utf-8")
    return guion, pid_nieto


def _sigue_vivo(pid):
    """¿Sigue el proceso en la tabla del sistema? Espera un poco a que el SO lo retire."""
    import time
    from mrrobotia import procesos
    for _ in range(30):
        if pid not in procesos.tabla_pid_ppid():
            return False
        time.sleep(0.1)
    return True


def test_ejecutar_con_tiempo_agotado_no_se_cuelga_por_un_nieto_y_lo_mata(tmp_path):
    """En Windows, `subprocess.run` mata el hijo y espera sin límite a que el nieto cierre las tuberías (medido: un tope
    de 2 s duraba 25 s). `ejecutar` mata el árbol entero y vuelve a tiempo."""
    import time
    from mrrobotia import procesos
    guion, pid_nieto = _lanzador_con_nieto(tmp_path)
    inicio = time.monotonic()
    res = ejecutar([sys.executable, str(guion)], timeout=4)
    assert res.expiro is True and res.returncode is None
    assert time.monotonic() - inicio < 15
    assert "listo" in res.stdout              # lo leído antes de agotarse el tiempo no se pierde
    if procesos.tabla_pid_ppid():             # sin tabla de procesos (macOS) no se puede mirar
        assert pid_nieto.exists() and not _sigue_vivo(int(pid_nieto.read_text()))


def test_la_consulta_de_version_no_se_cuelga_por_un_nieto(tmp_path, monkeypatch):
    import time
    from mrrobotia import herramientas
    monkeypatch.setattr(herramientas, "TIMEOUT_VERSION", 3)
    monkeypatch.setattr(herramientas, "TIMEOUT_REINTENTO_VERSION", 3, raising=False)
    guion, _ = _lanzador_con_nieto(tmp_path)
    H = Herramienta("py", "python", version_args=(str(guion),))
    inicio = time.monotonic()
    det = detectar(H, overrides={"py": {"path": sys.executable}})
    assert det.disponible and det.version is None and det.error == "TimeoutExpired"
    assert time.monotonic() - inicio < 20


# ----------------------------------------------------- valores raros de `tools` en el objetivo
class _ConTimeout(ModuloHerramienta):
    nombre, titulo = "MX", "t"
    herramienta = Herramienta("py", "python")

    def _auditar(self, objetivo, det):
        return []


def test_timeout_del_objetivo_solo_si_es_un_numero_positivo():
    m = _ConTimeout()
    assert m._timeout({"tools": {"py": {"timeout": 30}}}) == 30
    assert m._timeout({"tools": {"py": {"timeout": 2.5}}}) == 2.5
    for raro in ("900", 0, -5, True, None, [], float("inf"), float("nan")):
        assert m._timeout({"tools": {"py": {"timeout": raro}}}, 77) == 77


def test_tools_mal_formado_no_tumba_la_deteccion():
    """`"tools": {"py": "C:/py.exe"}`, un `path` que no es texto o un `tools` que no es un objeto: se ignora y se busca
    en el PATH; antes lanzaba AttributeError o TypeError dentro del módulo."""
    H = Herramienta("py", "no_existe_xyz_123")
    for overrides in ({"py": "C:/py.exe"}, {"py": {"path": 123}}, {"py": ["x"]}, ["py"], "texto"):
        det = detectar(H, overrides=overrides)
        assert det.disponible is False and det.error == "no encontrada en PATH"
    hallazgos = _Fake().ejecutar({"tools": ["no es un objeto"]})
    assert [h.id for h in hallazgos] == ["MX-NO-INSTALADA"]
