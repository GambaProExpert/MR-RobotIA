"""vegeta falso para las pruebas herméticas de H7d (CAR-01): acepta `-version`, `attack` y `report -type=json` como vegeta 12.13.
`attack` lee el fichero de objetivos (formato `http`), manda unas pocas peticiones reales al servidor falso (sin esperar la
duración pedida) y deja un fichero de resultados; `report` imprime un JSON con la forma real, según el modo.

Modos (VEGETA_FALSO_MODO): ok, 5xx, lento, limita, sin_informe, exit1, cuelga.
VEGETA_FALSO_REGISTRO: ruta de un JSON donde deja los argumentos, el contenido del fichero de objetivos (con la cabecera
Authorization, si la hay: es lo que se prueba) y las variables de entorno que le llegaron.
"""
import http.client
import json
import os
import sys
import time
import urllib.parse
from pathlib import Path


def indicador(argv, nombre):
    for a in argv:
        if a.startswith(nombre + "="):
            return a.split("=", 1)[1]
    return None


def leer_objetivo(texto):
    lineas = [x for x in texto.splitlines() if x.strip()]
    metodo, url = lineas[0].split(" ", 1)
    cabeceras, cuerpo = {}, b""
    for linea in lineas[1:]:
        if linea.startswith("@"):
            cuerpo = Path(linea[1:]).read_bytes()
        else:
            k, v = linea.split(": ", 1)
            cabeceras[k] = v
    return metodo, url, cabeceras, cuerpo


def informe(modo, peticiones):
    codigos = {"200": peticiones}
    p50, p95, p99, mx = 80e6, 120e6, 150e6, 200e6
    if modo == "5xx":
        codigos = {"200": peticiones - 3, "500": 2, "0": 1}
    elif modo == "lento":
        p99 = mx = 60e9
    elif modo == "limita":
        codigos = {"200": peticiones - 10, "429": 10}
    exito = codigos.get("200", 0) / peticiones
    return {"latencies": {"total": 1, "mean": 1, "50th": p50, "90th": p95, "95th": p95, "99th": p99, "max": mx, "min": 1},
            "bytes_in": {"total": 1, "mean": 1}, "bytes_out": {"total": 1, "mean": 1}, "earliest": "2026-01-01T00:00:00Z",
            "latest": "2026-01-01T00:00:30Z", "end": "2026-01-01T00:00:30Z", "duration": 30e9, "wait": 1, "requests": peticiones,
            "rate": 2.0, "throughput": 2.0 * exito, "success": exito, "status_codes": codigos,
            "errors": ["Get \"x\": connection refused"] if modo == "5xx" else []}


def main():
    argv = sys.argv[1:]
    modo = os.environ.get("VEGETA_FALSO_MODO", "ok")
    if "-version" in argv:
        print("Version: " + os.environ.get("VEGETA_FALSO_VERSION", "12.13.0") + "\nCommit: abc\nRuntime: go1.25 windows/amd64\nDate: 2026")
        return 0
    registro = os.environ.get("VEGETA_FALSO_REGISTRO")
    if argv[0] == "attack":
        objetivos = Path(indicador(argv, "-targets")).read_text(encoding="utf-8")
        if registro:
            Path(registro).write_text(json.dumps({
                "argv": argv, "objetivos": objetivos, "cuerpo": leer_objetivo(objetivos)[3].decode("utf-8"),
                "env_clave_auditor": os.environ.get("MRROBOTIA_API_KEY"), "env_clave_h7": os.environ.get("MRROBOTIA_H7_API_KEY"),
                "env_proxies": {k: os.environ[k] for k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY") if k in os.environ},
                "no_proxy": os.environ.get("NO_PROXY")}), encoding="utf-8")
        if modo == "exit1":
            print("vegeta: error", file=sys.stderr)
            return 1
        if modo == "cuelga":
            time.sleep(120)
        metodo, url, cabeceras, cuerpo = leer_objetivo(objetivos)
        partes = urllib.parse.urlsplit(url)
        for _ in range(3):
            c = http.client.HTTPConnection(partes.hostname, partes.port, timeout=5)
            c.request(metodo, partes.path, body=cuerpo, headers=cabeceras)
            c.getresponse().read()
            c.close()
        Path(indicador(argv, "-output")).write_bytes(b"\x00resultados")
        return 0
    if argv[0] == "report":
        if modo == "sin_informe":
            print("no es json")
            return 0
        print(json.dumps(informe(modo, 60)))
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
