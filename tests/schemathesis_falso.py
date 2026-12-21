"""Schemathesis falso para las pruebas herméticas de H7d (FUZ-01): acepta los argumentos de `schemathesis run` de la 4.x que
usa MRRobotIA, lee el esquema OpenAPI FILTRADO y `schemathesis.toml` de su carpeta de trabajo (como el real) y manda UNA
petición POST por operación al `--url` (nunca fuera de él), con las cabeceras del fichero de configuración, y escribe un
informe JUnit. No usa red salvo ese destino.

Modos (variable SCHEMATHESIS_FALSO_MODO): ok, 5xx, error, sin_informe, exit2, cuelga.
SCHEMATHESIS_FALSO_REGISTRO: ruta de un JSON donde deja los argumentos, lo que ve del entorno, la configuración y las rutas
del esquema (para comprobar por dónde viaja la clave y qué rutas recibió).
"""
import http.client
import json
import os
import sys
import time
import tomllib
import urllib.parse
from pathlib import Path


def argumento(argv, nombre):
    return argv[argv.index(nombre) + 1] if nombre in argv else None


def expandir(valor):
    """Sustituye `${VAR}` como el real; una variable sin definir es un error (como en Schemathesis)."""
    while "${" in valor:
        ini = valor.index("${")
        fin = valor.index("}", ini)
        nombre = valor[ini + 2:fin]
        if nombre not in os.environ:
            raise SystemExit(f"variable de entorno sin definir: {nombre}")
        valor = valor[:ini] + os.environ[nombre] + valor[fin + 1:]
    return valor


def main():
    argv = sys.argv[1:]
    modo = os.environ.get("SCHEMATHESIS_FALSO_MODO", "ok")
    if "--version" in argv:
        print("Schemathesis " + os.environ.get("SCHEMATHESIS_FALSO_VERSION", "4.35.1"))
        return 0
    esquema_ruta = argv[argv.index("run") + 1]
    url = argumento(argv, "--url")
    junit = argumento(argv, "--report-junit-path")
    esquema = json.loads(Path(esquema_ruta).read_text(encoding="utf-8"))
    config = {}
    if Path("schemathesis.toml").exists():
        config = tomllib.loads(Path("schemathesis.toml").read_text(encoding="utf-8"))
    cabeceras = {k: expandir(v) for k, v in (config.get("headers") or {}).items()}
    registro = os.environ.get("SCHEMATHESIS_FALSO_REGISTRO")
    if registro:
        Path(registro).write_text(json.dumps({
            "argv": argv, "cwd": os.getcwd(), "toml": Path("schemathesis.toml").read_text(encoding="utf-8")
            if Path("schemathesis.toml").exists() else None, "rutas": sorted(esquema.get("paths", {})),
            "esquema": esquema, "env_clave": os.environ.get("MRROBOTIA_H7_API_KEY"),
            "env_clave_auditor": os.environ.get("MRROBOTIA_API_KEY"),
            "env_proxies": {k: os.environ[k] for k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy") if k in os.environ},
            "no_proxy": os.environ.get("NO_PROXY"), "cabeceras": sorted(cabeceras)}), encoding="utf-8")
    if modo == "exit2":
        print("Schema could not be loaded", file=sys.stderr)
        return 2
    if modo == "cuelga":
        time.sleep(120)
    partes = urllib.parse.urlsplit(url)
    casos, fallos, errores = [], [], []
    for ruta, ops in esquema.get("paths", {}).items():
        for metodo in ops:
            nombre = f"{metodo.upper()} {ruta}"
            casos.append(nombre)
            esq = ops[metodo]["requestBody"]["content"]["application/json"]["schema"]
            cuerpo = {}
            for campo, regla in (esq.get("properties") or {}).items():
                if "enum" in regla:
                    cuerpo[campo] = regla["enum"][0]
                elif regla.get("type") == "string":
                    cuerpo[campo] = "x"
                elif regla.get("type") == "array":
                    cuerpo[campo] = [{"role": "user", "content": "x"}]
            try:
                c = http.client.HTTPConnection(partes.hostname, partes.port, timeout=5)
                c.request(metodo.upper(), partes.path.rstrip("/") + ruta, body=json.dumps(cuerpo),
                          headers={"Content-Type": "application/json", **cabeceras})
                estado = c.getresponse().status
                c.close()
            except OSError:
                errores.append(nombre)
                continue
            if estado >= 500 or (modo == "5xx" and len(fallos) == 0):
                fallos.append(nombre)
    if modo == "error" and casos:
        errores.append(casos[0])
        fallos = []
    if modo != "sin_informe":
        filas = []
        for nombre in casos:
            if nombre in fallos:
                filas.append(f'<testcase name="{nombre}"><failure message="Server error">- Server error\n\n'
                             f'[500] Internal Server Error</failure></testcase>')
            elif nombre in errores:
                filas.append(f'<testcase name="{nombre}"><error message="Connection aborted">ConnectionError</error></testcase>')
            else:
                filas.append(f'<testcase name="{nombre}"/>')
        Path(junit).write_text('<?xml version="1.0"?><testsuites><testsuite name="schemathesis" tests="%d">%s</testsuite></testsuites>'
                               % (len(casos), "".join(filas)), encoding="utf-8")
    print(f"Schemathesis: {len(casos)} operations tested")
    return 1 if fallos or errores else 0


if __name__ == "__main__":
    sys.exit(main())
