"""
H3 — Vulnerabilidades, secretos y malas configuraciones del host (Trivy).

Módulo PASIVO: Trivy (`trivy fs`) solo LEE el disco local del despliegue, no
interactúa con el servicio, así que no está condicionado a `--active`.
MRRobotIA no reimplementa el escaneo de CVEs: orquesta Trivy de forma LOCAL y
OFFLINE y normaliza su salida JSON a los `Hallazgo` del informe único. Si el host
auditado no es este equipo, solo se analiza una ruta local declarada, y se aclara.

Tres categorías de hallazgo, con su encaje en los marcos de referencia (OWASP, ATLAS, NIST):
- Vulnerabilidades (CVE) de paquetes del sistema y lenguajes → cadena de
  suministro (OWASP LLM03, ATLAS AML.T0010).
- Malas configuraciones (Dockerfile, IaC, Kubernetes…) → misma familia.
- Secretos filtrados en el código/configuración → OWASP LLM02, ATLAS AML.T0025.

INVARIANTE DE PRIVACIDAD (crítico): para los secretos SOLO se registra el
identificador de la regla y `fichero:línea`. NUNCA se vuelca el valor del secreto
(los campos `Match`/`Code` de Trivy), porque el propio informe de auditoría no
debe convertirse en una filtración.

Atacante del modelo de amenazas: A4 (cadena de suministro) y A3 (acceso a disco).
"""
from __future__ import annotations

import json
import os
from collections import Counter
from pathlib import Path

from mrrobotia import herramientas, red
from mrrobotia.herramientas import Herramienta, ModuloHerramienta
from mrrobotia.modulos.h2_identificacion import destino_declarado
from mrrobotia.nucleo import Hallazgo, Severidad

# Versión de Trivy con la que se validó el módulo y que fija la guía de instalación.
VERSION_PROBADA = "0.76.2"

# Vulnerabilidades y malas configuraciones: cadena de suministro / integridad.
REFS_SUPPLY = {"owasp": "LLM03", "atlas": "AML.T0010", "nist": "2.12"}
# Secretos expuestos: fuga de información sensible.
REFS_SECRETOS = {"owasp": "LLM02", "atlas": "AML.T0025", "nist": "2.9"}

# Traducción de la severidad de Trivy a la escala interna de MRRobotIA.
MAPA_SEV = {
    "CRITICAL": Severidad.CRITICA,
    "HIGH": Severidad.ALTA,
    "MEDIUM": Severidad.MEDIA,
    "LOW": Severidad.BAJA,
    "UNKNOWN": Severidad.INFO,
}

# Tope de hallazgos mostrados por categoría; el resto se resume en un INFO.
MAX_POR_CATEGORIA = 25


def _sev(s):
    """Severidad de Trivy → `Severidad`; tolerante (default INFO ante lo desconocido)."""
    return MAPA_SEV.get(str(s or "").upper(), Severidad.INFO)


def _recorta(texto, n=110):
    """Recorta a `n` caracteres añadiendo un '…' si sobra; nunca None."""
    texto = (texto or "").strip()
    return texto if len(texto) <= n else texto[: n - 1] + "…"


def _conteo_sev(lista):
    """Recuento legible de severidades de una lista de hallazgos (de más a menos grave)."""
    c = Counter(h.severidad.name for h in lista)
    return ", ".join(f"{c[s]} {s}" for s in ("CRITICA", "ALTA", "MEDIA", "BAJA", "INFO") if c[s])


_MARCAS_SIN_BASE = ("skip-db-update cannot be specified", "db error", "database error",
                    "failed to download", "vulnerability db", "--download-db-only", "init error")


def _falta_base_trivy(stderr):
    """¿El stderr de Trivy indica que falta la base de datos (o que no se pudo descargar)?"""
    t = (stderr or "").lower()
    return any(m in t for m in _MARCAS_SIN_BASE)


def _recorta_linea(texto, n=160):
    lineas = [l.strip() for l in (texto or "").splitlines() if l.strip()]
    return (lineas[-1] if lineas else "")[:n]


CLASES_PAQUETES = ("os-pkgs", "lang-pkgs")


def _hallazgos_desde_trivy(obj, antiguedad=None, escaneres=None):
    """Convierte el JSON de `trivy fs` en una lista de `Hallazgo`. Función PURA:
    NO toca disco ni procesos, por lo que es directamente testeable.

    `obj` es el diccionario ya parseado (`json.loads` de la salida de Trivy).
    `antiguedad` queda reservado para una futura señal de frescura de la base de
    datos; hoy el aviso de escaneo offline lo antepone `_auditar` como contexto.
    `escaneres`: los pedidos a Trivy. Si incluye `vuln` y Trivy no encontró ningún paquete
    (ni manifiesto de dependencias ni paquetes del sistema), se añade `H3-HOST-SIN-PAQUETES`
    (sin concluir): no haber CVE no significa nada si no se cruzó ningún paquete con la base.

    PRIVACIDAD: de los secretos solo se usan `RuleID`, `Target` y `StartLine`.
    Los campos `Match`/`Code` (que contienen el valor del secreto) NO se leen.
    """
    vulns, miscfgs, secrets = [], [], []
    resultados = [r for r in (obj.get("Results") or []) if isinstance(r, dict) and r.get("Target")]
    con_paquetes = sum(1 for r in resultados if r.get("Class") in CLASES_PAQUETES
                       or r.get("Vulnerabilities") or r.get("Packages"))
    de_config = sum(1 for r in resultados if r.get("Class") == "config" or r.get("Misconfigurations"))
    sin_paquetes = None
    if escaneres is not None and "vuln" in escaneres and not con_paquetes:
        sin_paquetes = Hallazgo(
            "H3-HOST", "H3-HOST-SIN-PAQUETES",
            "Trivy no encontró paquetes que cruzar con su base de vulnerabilidades",
            Severidad.INFO, "sin_concluir",
            "ningún manifiesto de dependencias (requirements.txt, poetry.lock, package-lock.json...) ni paquetes "
            "del sistema en la ruta: que no haya CVE no dice nada de las dependencias del despliegue",
            "Apunta trivy_host.path a la carpeta con los ficheros de dependencias fijadas (lock) del despliegue o, "
            "para los paquetes del sistema, analiza la imagen o el sistema de ficheros raíz con Trivy.", REFS_SUPPLY)

    for result in resultados:
        target = result.get("Target")

        for v in (result.get("Vulnerabilities") or []):
            vid = v.get("VulnerabilityID") or "?"
            fix = v.get("FixedVersion") or "—"
            evidencia = f"{v.get('PkgName')} {v.get('InstalledVersion')} ({vid}); fix {fix}"
            titulo = _recorta(v.get("Title") or f"Vulnerabilidad {vid}")
            vulns.append(Hallazgo(
                "H3-HOST", f"H3-HOST-CVE-{vid}", titulo,
                _sev(v.get("Severity")), "confirmado", evidencia,
                "actualiza el paquete a la versión con el parche", REFS_SUPPLY))

        for m in (result.get("Misconfigurations") or []):
            mid = m.get("ID") or m.get("AVDID") or "?"
            titulo_m = m.get("Title") or mid
            evidencia = _recorta(f"{target}: {titulo_m}", 200)
            recomendacion = _recorta(m.get("Resolution") or "corrige la configuración insegura.", 200)
            miscfgs.append(Hallazgo(
                "H3-HOST", f"H3-HOST-MISCONFIG-{mid}", _recorta(f"Configuración insegura: {titulo_m}"),
                _sev(m.get("Severity")), "confirmado", evidencia,
                recomendacion, REFS_SUPPLY))

        for s in (result.get("Secrets") or []):
            # SOLO regla + fichero:línea. NUNCA s["Match"] / s["Code"] (el valor).
            rule = s.get("RuleID") or "?"
            linea = s.get("StartLine", "?")
            evidencia = f"{rule} en {target}:{linea}"
            secrets.append(Hallazgo(
                "H3-HOST", f"H3-HOST-SECRET-{rule}", f"Posible secreto expuesto ({rule})",
                _sev(s.get("Severity")), "confirmado", evidencia,
                "retira el secreto del repositorio y rótalo; usa un gestor de secretos",
                REFS_SECRETOS))

    categorias = [
        ("vulnerabilidades", vulns),
        ("configuración", miscfgs),
        ("secretos", secrets),
    ]

    if not (vulns or miscfgs or secrets):
        limpio = Hallazgo(
            "H3-HOST", "H3-HOST-LIMPIO",
            "Trivy no encontró vulnerabilidades, secretos ni configuraciones inseguras por encima del umbral",
            Severidad.INFO, "informativo",
            f"{len(resultados)} objetivo(s) analizados por Trivy: {con_paquetes} con paquetes, {de_config} de "
            "configuración", "", REFS_SUPPLY)
        return [limpio] + ([sin_paquetes] if sin_paquetes else [])

    salida, truncado = [], False
    for _, lista in categorias:
        ordenada = sorted(lista, key=lambda h: -int(h.severidad))
        if len(ordenada) > MAX_POR_CATEGORIA:
            truncado = True
        salida.extend(ordenada[:MAX_POR_CATEGORIA])

    if truncado:
        partes = [f"{et}: {len(lista)} ({_conteo_sev(lista)})"
                  for et, lista in categorias if lista]
        salida.insert(0, Hallazgo(
            "H3-HOST", "H3-HOST-RESUMEN",
            "Se recortó la lista de hallazgos de Trivy",
            Severidad.INFO, "informativo", "; ".join(partes),
            f"Se muestran como máximo {MAX_POR_CATEGORIA} hallazgos por categoría; "
            "consulta el informe completo de Trivy para verlos todos.", REFS_SUPPLY))
    if sin_paquetes:
        salida.append(sin_paquetes)

    return salida


def _lista_csv(valor, defecto):
    """Lista de cadenas de un valor del objetivo que puede venir como lista o como «a,b,c»."""
    if isinstance(valor, str):
        valor = valor.split(",")
    if not isinstance(valor, (list, tuple)):
        return list(defecto)
    lista = [str(v).strip() for v in valor if str(v).strip()]
    return lista or list(defecto)


def entorno_trivy():
    """Entorno de Trivy sin red propia: aun con `--offline-scan` y `--skip-db-update`, Trivy consulta si hay versión
    nueva y avisos, y envía telemetría (medido con Trivy 0.76.2: conexiones a Cloudflare y a Google durante el escaneo).
    Se cortan por variable de entorno, que una versión antigua sin esas opciones ignora en lugar de fallar."""
    entorno = dict(os.environ)
    entorno.update({"TRIVY_SKIP_VERSION_CHECK": "true", "TRIVY_DISABLE_TELEMETRY": "true"})
    return entorno


class H3Host(ModuloHerramienta):
    """Escáner de host con Trivy: CVEs, malas configuraciones y secretos (pasivo)."""
    nombre = "H3-HOST"
    titulo = "Vulnerabilidades, secretos y configuración del host (Trivy)"
    activo = False               # Trivy solo lee disco local: PASIVO, no gated.
    etiqueta_escaneo = "vulns"
    hito = "H3"
    descripcion = "Vulnerabilidades, malas configuraciones y secretos del disco local con Trivy"
    tipo = "pasivo"
    requiere_servidor = True

    herramienta = Herramienta(
        "trivy", "trivy",
        version_args=("--version",),
        fijada=VERSION_PROBADA,
        refs=REFS_SUPPLY)
    externa = herramienta

    def _auditar(self, objetivo, det) -> list[Hallazgo]:
        cfg = objetivo.get("trivy_host", {}) or {}
        cfg = cfg if isinstance(cfg, dict) else {}
        ruta = cfg.get("path")
        local = red.es_host_local(destino_declarado(objetivo).host)
        if not ruta and not local:
            return [Hallazgo(
                "H3-HOST", "H3-HOST-NO-LOCAL",
                "No se ha analizado el disco del host con Trivy",
                Severidad.INFO, "informativo",
                "el host auditado no es este equipo y Trivy solo lee el disco local",
                "Ejecuta MRRobotIA en ese host, o declara en trivy_host.path una copia local de su despliegue.",
                REFS_SUPPLY)]
        if ruta and str(ruta).lstrip().startswith("-"):
            # La ruta va como último argumento de `trivy fs`: con «-» delante se leería como una opción.
            return [Hallazgo(
                "H3-HOST", "H3-HOST-ERROR",
                "trivy_host.path no es válida",
                Severidad.INFO, "sin_concluir", "la ruta empieza por «-»; no se ha ejecutado Trivy",
                "Corrige trivy_host.path (usa una ruta que no empiece por «-», o anteponle «./»).", REFS_SUPPLY)]
        if not ruta or not Path(ruta).exists():
            return [Hallazgo(
                "H3-HOST", "H3-HOST-SIN-RUTA",
                "La ruta declarada en trivy_host.path no existe" if ruta else
                "No se declaró una ruta local que escanear con Trivy",
                Severidad.INFO, "sin_concluir" if ruta else "informativo", str(ruta) if ruta else "",
                "Declara trivy_host.path (p. ej. el directorio del despliegue) para el "
                "escaneo de vulnerabilidades/secretos/config.", REFS_SUPPLY)]

        escaneres = _lista_csv(cfg.get("scanners"), ("vuln", "misconfig", "secret"))
        severidad = ",".join(_lista_csv(cfg.get("severity"), ("CRITICAL", "HIGH", "MEDIUM", "LOW")))
        cache = ((objetivo.get("tools") or {}).get("trivy") or {}).get("cache_dir")

        cmd = [
            det.ruta, "fs", "--quiet", "--format", "json",
            "--scanners", ",".join(escaneres),
            "--severity", severidad,
            "--skip-db-update", "--skip-java-db-update", "--offline-scan",
        ]
        if cache:
            cmd += ["--cache-dir", cache]
        cmd += [ruta]

        res = herramientas.ejecutar(cmd, timeout=self._timeout(objetivo, 900), env=entorno_trivy())

        if res.expiro:
            return [Hallazgo(
                "H3-HOST", "H3-HOST-TIMEOUT",
                "El escaneo con Trivy agotó el tiempo límite",
                Severidad.MEDIA, "informativo",
                f"timeout tras {self._timeout(objetivo, 900)} s escaneando {ruta}",
                "Aumenta tools.trivy.timeout o reduce el alcance (trivy_host.path).",
                REFS_SUPPLY)]

        if (res.error is None and res.returncode not in (0, None) and not res.stdout.strip()
                and _falta_base_trivy(res.stderr)):
            return [Hallazgo(
                "H3-HOST", "H3-HOST-SIN-BASE",
                "Trivy está instalado pero le falta su base de datos de vulnerabilidades",
                Severidad.INFO, "sin_concluir",
                "el escaneo es offline (--skip-db-update) y la caché de Trivy no tiene la base: "
                + _recorta_linea(res.stderr),
                "Descarga la base UNA vez, con red: 'trivy image --download-db-only' (con --cache-dir si "
                "declaras tools.trivy.cache_dir) y repite el escaneo. "
                "'mrrobotia --check-tools' muestra el comando exacto para tu sistema.",
                REFS_SUPPLY)]

        if res.error or (res.returncode not in (0,) and not res.stdout.strip()):
            return [Hallazgo(
                "H3-HOST", "H3-HOST-ERROR",
                "Trivy terminó con un error",
                Severidad.MEDIA, "informativo",
                res.error or f"returncode {res.returncode}",
                "Revisa la instalación de Trivy y que la ruta sea accesible; ejecuta "
                "'trivy fs' manualmente para ver el detalle.", REFS_SUPPLY)]

        try:
            obj = json.loads(res.stdout)
        except (ValueError, TypeError) as e:
            return [Hallazgo(
                "H3-HOST", "H3-HOST-ERROR",
                "No se pudo interpretar la salida JSON de Trivy",
                Severidad.MEDIA, "informativo", f"{type(e).__name__}",
                "Comprueba la versión de Trivy; MRRobotIA espera la salida de "
                "'trivy fs --format json'.", REFS_SUPPLY)]

        if not isinstance(obj, dict):
            return [Hallazgo(
                "H3-HOST", "H3-HOST-ERROR",
                "No se pudo interpretar la salida JSON de Trivy",
                Severidad.MEDIA, "informativo", f"se esperaba un objeto JSON y llegó {type(obj).__name__}",
                "Comprueba la versión de Trivy; MRRobotIA espera la salida de "
                "'trivy fs --format json'.", REFS_SUPPLY)]
        hallazgos = _hallazgos_desde_trivy(obj, escaneres=escaneres)
        # Honestidad sobre el envejecimiento de la DB: se escanea offline.
        hallazgos.insert(0, Hallazgo(
            "H3-HOST", "H3-HOST-OFFLINE",
            "Escaneo con la base de datos de Trivy en modo offline",
            Severidad.INFO, "informativo",
            "escaneo con DB offline; refréscala periódicamente",
            "Refresca la base de vulnerabilidades periódicamente "
            "(p. ej. 'trivy image --download-db-only') para no perder CVEs recientes.",
            REFS_SUPPLY))
        if not local:
            hallazgos.insert(0, Hallazgo(
                "H3-HOST", "H3-HOST-RUTA-LOCAL",
                "Trivy analiza una ruta de este equipo, no el host auditado",
                Severidad.INFO, "informativo",
                "el host auditado no es este equipo: se analiza la ruta local declarada en trivy_host.path",
                "Los hallazgos de Trivy hablan de esa ruta: compruébalos en el host si es una copia.", REFS_SUPPLY))
        return hallazgos
