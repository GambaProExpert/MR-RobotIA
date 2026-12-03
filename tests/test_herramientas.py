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
