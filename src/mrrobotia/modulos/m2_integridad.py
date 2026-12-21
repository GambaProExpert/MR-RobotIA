"""
M2 — Integridad de artefactos (.gguf y bases vectoriales ChromaDB).

Módulo PASIVO y de SOLO LECTURA: calcula el SHA-256 de cada artefacto declarado y
lo compara con un manifiesto de confianza. Detecta artefactos ausentes, alterados,
sin hash de referencia y manifiestos sin firmar. Nunca modifica un artefacto.

Atacante del modelo de amenazas: A4 (cadena de suministro) y A3 (acceso a disco).
"""
import hashlib
import json
import re
from pathlib import Path

from mrrobotia.nucleo import Modulo, Hallazgo, Severidad

REFS = {"owasp": "LLM03", "atlas": "AML.T0010", "nist": "2.12"}
_RE_SHA256 = re.compile(r"[0-9a-fA-F]{64}")


def sha256_fichero(ruta, bloque=1 << 20):
    h = hashlib.sha256()
    with open(ruta, "rb") as f:
        for trozo in iter(lambda: f.read(bloque), b""):
            h.update(trozo)
    return h.hexdigest()


class M2Integridad(Modulo):
    nombre = "M2"
    titulo = "Integridad de artefactos (.gguf, ChromaDB)"
    activo = False
    etiqueta_escaneo = "integrity"
    hito = "H1"
    descripcion = "SHA-256 de los artefactos (.gguf, bases vectoriales) frente a un hash declarado o un manifiesto"
    tipo = "pasivo"

    def ejecutar(self, objetivo):
        hallazgos = []
        manifiesto = {}
        ruta_manif = objetivo.get("manifest")
        if ruta_manif:
            if Path(ruta_manif).exists():
                manifiesto = self._leer_manifiesto(ruta_manif, hallazgos)
                if not objetivo.get("manifest_signed"):
                    hallazgos.append(Hallazgo(
                        "M2", "M2-MANIF-SIN-FIRMA", "El manifiesto de integridad no está firmado",
                        Severidad.MEDIA, "confirmado", str(ruta_manif),
                        "Firma el manifiesto (p. ej. OpenSSF model-signing o minisign). Sin firma, "
                        "un atacante con acceso a disco puede reescribir a la vez el artefacto y su hash.",
                        {"owasp": "LLM03", "nist": "2.12"}))
            else:
                hallazgos.append(Hallazgo(
                    "M2", "M2-MANIF-FALTA", "No se encuentra el manifiesto declarado",
                    Severidad.ALTA, "confirmado", str(ruta_manif),
                    "Genera un manifiesto de integridad de los artefactos y protégelo.", REFS))

        artefactos = objetivo.get("artifacts", [])
        if not isinstance(artefactos, list):
            artefactos = [artefactos]       # un objeto suelto en lugar de una lista: se revisa igual
        if not artefactos:
            hallazgos.append(Hallazgo(
                "M2", "M2-SIN-ARTEFACTOS", "No hay artefactos declarados para verificar",
                Severidad.INFO, "informativo", "",
                "Añade los .gguf y las bases vectoriales al fichero de objetivo."))

        for art in artefactos:
            # Un fallo con un artefacto (permisos, un disco que se desmonta) no impide revisar los demás.
            try:
                hallazgos.extend(self._revisar_artefacto(art, manifiesto))
            except OSError as e:
                nombre = Path(art["path"]).name
                hallazgos.append(Hallazgo(
                    "M2", f"M2-ILEGIBLE-{nombre}", f"No se puede leer el artefacto: {nombre}",
                    Severidad.INFO, "sin_concluir", f"{art['path']}: {type(e).__name__}",
                    "Comprueba los permisos del artefacto y repite la verificación: no se ha podido comprobar su "
                    "integridad.", REFS))
        return hallazgos

    @staticmethod
    def _leer_manifiesto(ruta_manif, hallazgos):
        """{nombre: {"sha256": ...} o "<sha256>"}; {} y un hallazgo si no se puede leer o no tiene esa forma."""
        try:
            manifiesto = json.loads(Path(ruta_manif).read_text(encoding="utf-8-sig"))
        except (OSError, ValueError) as e:
            motivo = type(e).__name__
        else:
            if isinstance(manifiesto, dict):
                return manifiesto
            motivo = f"no es un objeto JSON ({type(manifiesto).__name__})"
        hallazgos.append(Hallazgo(
            "M2", "M2-MANIF-ILEGIBLE", "No se puede usar el manifiesto declarado",
            Severidad.ALTA, "confirmado", f"{ruta_manif}: {motivo}",
            'Corrige el manifiesto: un objeto JSON {"<fichero>": {"sha256": "<64 hex>"}}. Mientras tanto, solo se '
            "comparan los hashes declarados en el objetivo.", REFS))
        return {}

    @staticmethod
    def _revisar_artefacto(art, manifiesto):
        if not isinstance(art, dict) or not isinstance(art.get("path"), str) or not art["path"].strip():
            return [Hallazgo(
                "M2", "M2-ARTEFACTO-INVALIDO", "Artefacto declarado sin ruta",
                Severidad.INFO, "sin_concluir", f"entrada de artifacts de tipo {type(art).__name__} sin 'path'",
                'Declara cada artefacto como {"path": "...", "sha256": "..."} (sha256 opcional).', REFS)]
        ruta = Path(art["path"])
        nombre = ruta.name
        esperado = art.get("sha256")
        fuente = "el hash declarado en el objetivo"
        if not esperado:
            entrada = manifiesto.get(nombre)
            esperado = entrada.get("sha256") if isinstance(entrada, dict) else entrada
            fuente = "el manifiesto"
        if not ruta.exists():
            return [Hallazgo(
                "M2", f"M2-FALTA-{nombre}", f"Artefacto ausente: {nombre}",
                Severidad.ALTA, "confirmado", str(ruta),
                "Restaura el artefacto desde una copia de confianza.", REFS)]
        if not ruta.is_file():
            # Una carpeta (la de una base ChromaDB) o un dispositivo: no tiene un único SHA-256, y leer un
            # dispositivo como /dev/zero no terminaría nunca.
            return [Hallazgo(
                "M2", f"M2-NO-FICHERO-{nombre}", f"El artefacto no es un fichero: {nombre}",
                Severidad.INFO, "sin_concluir", f"{ruta}: carpeta o fichero especial; no se calcula su hash",
                "Declara uno a uno los ficheros que lo componen (en ChromaDB, chroma.sqlite3 y los de cada "
                "colección) con su sha256.", REFS)]
        real = sha256_fichero(ruta)
        if esperado and not (isinstance(esperado, str) and _RE_SHA256.fullmatch(esperado)):
            # Un valor que no es un SHA-256 (un marcador, un hash truncado...) no demuestra
            # que el artefacto esté alterado: no se compara, y no se vuelca el valor.
            longitud = f"{len(esperado)} caracteres" if isinstance(esperado, str) else "no es texto"
            return [Hallazgo(
                "M2", f"M2-SHA-INVALIDO-{nombre}", f"El sha256 declarado no es válido: {nombre}",
                Severidad.INFO, "sin_concluir",
                f"el valor declarado no es un SHA-256 (64 caracteres hexadecimales): {longitud}; "
                f"sha256 actual: {real}",
                "Corrige el valor declarado en el objetivo o en el manifiesto con el hash de un "
                "original de confianza.", REFS)]
        if not esperado:
            return [Hallazgo(
                "M2", f"M2-SINREF-{nombre}", f"Sin hash de referencia para {nombre}",
                Severidad.MEDIA, "confirmado", f"sha256 actual: {real}",
                "Registra este hash en el manifiesto firmado para poder detectar alteraciones.", REFS)]
        if real.lower() != esperado.lower():
            return [Hallazgo(
                "M2", f"M2-ALTERADO-{nombre}", f"El artefacto NO coincide con el hash esperado: {nombre}",
                Severidad.CRITICA, "confirmado",
                f"esperado {esperado[:16]}… (según {fuente}), real {real[:16]}…",
                "No cargues el artefacto; investiga la alteración (posible compromiso de cadena de suministro).",
                {"owasp": "LLM03", "atlas": "AML.T0018.000", "nist": "2.12"})]
        return [Hallazgo(
            "M2", f"M2-OK-{nombre}", f"Integridad verificada: {nombre}",
            Severidad.INFO, "informativo", f"sha256 {real[:16]}…")]
