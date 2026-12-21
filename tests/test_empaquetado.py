"""El wheel debe llevar todo lo que el código lee de `datos/` y nada más."""

import fnmatch
import sys
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent
DATOS = RAIZ / "src" / "mrrobotia" / "datos"


def _patrones():
    if sys.version_info >= (3, 11):
        import tomllib
        cfg = tomllib.loads((RAIZ / "pyproject.toml").read_text(encoding="utf-8"))
        return cfg["tool"]["setuptools"]["package-data"]["mrrobotia"]
    import re
    texto = (RAIZ / "pyproject.toml").read_text(encoding="utf-8")
    bloque = texto.split("[tool.setuptools.package-data]", 1)[1].split("]", 1)[0]
    return re.findall(r'"([^"]+)"', bloque)


def test_package_data_cubre_los_datos_que_lee_el_codigo():
    patrones = _patrones()
    usados = ["cve_llamacpp.json", "cve_vllm.json", "deepteam_runner.py", "escenarios_h7.json",
              "reglas_deteccion_h7.json", "esquema_llamacpp_h7.json", "julius_sondas/LICENSE",
              "julius_sondas/NOTICE", "julius_sondas/vllm.yaml", "julius_sondas/llama-cpp.yaml"]
    for nombre in usados:
        assert (DATOS / nombre).is_file(), nombre
        assert any(fnmatch.fnmatch(f"datos/{nombre}", p) for p in patrones), nombre


def test_package_data_no_arrastra_jsonl():
    # El código no lee ningún .jsonl de datos/; un patrón así metería en el wheel ficheros de trabajo.
    assert not any(p.endswith(".jsonl") for p in _patrones())


def test_el_sdist_no_lleva_las_pruebas():
    assert "prune tests" in (RAIZ / "MANIFEST.in").read_text(encoding="utf-8")


def _sin_comentarios(texto):
    """Quita los comentarios `//` de un bloque jsonc sin tocar los `//` de dentro de las cadenas (las URL)."""
    salida, i, en_cadena = [], 0, False
    while i < len(texto):
        c = texto[i]
        if en_cadena:
            salida.append(c)
            if c == "\\":
                salida.append(texto[i + 1])
                i += 2
                continue
            en_cadena = c != '"'
        elif c == '"':
            en_cadena = True
            salida.append(c)
        elif texto.startswith("//", i):
            fin = texto.find("\n", i)
            i = len(texto) if fin < 0 else fin
            continue
        else:
            salida.append(c)
        i += 1
    return "".join(salida)


def test_el_objetivo_de_ejemplo_de_las_guias_es_json_sin_los_comentarios():
    import json
    import re
    for guia in ("docs/GUIA.md", "docs/GUIDE.md"):
        bloque = re.search(r"```jsonc\n(.*?)```", (RAIZ / guia).read_text(encoding="utf-8"), re.S).group(1)
        objetivo = json.loads(_sin_comentarios(bloque))
        assert objetivo["authorization"]["authorized"] is True, guia
