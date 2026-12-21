"""
H3-SSH — Endurecimiento de SSH del host que sirve el modelo.

Módulo HÍBRIDO: siempre hace una parte PASIVA (lee el `sshd_config` del host y
evalúa sus directivas contra un perfil tipo CIS Benchmark, sin tocar el servicio) y,
solo si el sondeo activo está autorizado, una parte ACTIVA que delega en `ssh-audit`
para auditar los algoritmos negociados por el servidor SSH en vivo.

Autogating (igual que H2): NO se marca `activo=True` —así el CLI ejecuta siempre la
parte pasiva—, sino que se lee `self.activos_ok` (que el CLI pone a True con
--active + allow_active) para decidir si corre la parte activa. Para
hosts no locales exige, además, authorization.confirm_non_local, como el núcleo. Si el
host no es este equipo, tampoco se lee ningún `sshd_config`: sería el del auditor.

INVARIANTE DE PRIVACIDAD (crítico): la evidencia de los hallazgos son SOLO nombres de
directiva + sus valores de política (yes/no, listas de algoritmos, números) y, en la
parte activa, nombres de algoritmo + el texto genérico de la nota de ssh-audit. NUNCA
se vuelca una clave privada, una host key ni su huella (la sección `fingerprints` de
ssh-audit se ignora a propósito), ni ningún secreto: el informe de auditoría no debe
convertirse él mismo en una filtración.

Diseño GENERAL (no depende de ningún despliegue concreto): solo biblioteca estándar (os, re,
json) y `mrrobotia.herramientas` para orquestar ssh-audit (nunca shell=True).

Separación para testabilidad: `_evaluar_sshd(cfg)` y `_evaluar_sshaudit(obj)` son
funciones PURAS y se prueban sin servidor SSH ni ssh-audit instalado; los métodos del
objeto (`_ruta_sshd`, `_leer_config`, `_activo`, `ejecutar`) son los que tocan disco /
procesos.

Atacantes del modelo de amenazas: A5 (acceso al servicio por red) y A3 (interno con
acceso local). Marcos: OWASP LLM Top 10 2025 (LLM10 exposición), MITRE ATLAS
(AML.T0049) y NIST AI 600-1 (2.9).
"""
from __future__ import annotations

import glob
import json
import os
import re
import shlex

from mrrobotia import herramientas, red
from mrrobotia.modulos.h2_identificacion import destino_declarado
from mrrobotia.nucleo import Modulo, Hallazgo, Severidad

# --------------------------------------------------------------------- constantes
REFS = {"owasp": "LLM10", "atlas": "AML.T0049", "nist": "2.9"}

# Rutas por defecto del sshd_config según el SO, si el objetivo no declara una.
_RUTA_SSHD_NT = r"C:\ProgramData\ssh\sshd_config"
_RUTA_SSHD_POSIX = "/etc/ssh/sshd_config"

# Tope de hallazgos de la parte activa (algoritmos/CVE); el resto se resume en un INFO.
MAX_ACTIVOS = 20
SSH_AUDIT = herramientas.Herramienta(
    # ssh-audit no acepta --version: su cabecera «# ssh-audit vX.Y.Z» sale con -h (comprobado con la 3.9.0).
    "ssh-audit", "ssh-audit", version_args=("-h",), fijada="3.9.0", refs=REFS)

# CVE que ssh-audit puede señalar en el texto de las notas aunque su campo `cves` esté
# vacío (la asociación CVE↔versión se retiró en ssh-audit 3.3.0).
_RE_CVE = re.compile(r"CVE-\d{4}-\d+", re.IGNORECASE)

# Línea de sshd_config: «Directiva valor» o «Directiva=valor» (sshd admite las dos formas).
_RE_DIRECTIVA = re.compile(r"^\s*([A-Za-z][A-Za-z0-9]*)(?:\s*=\s*|\s+|$)(.*?)\s*$")
# Anidamiento máximo de Include (sshd también lo limita) y defensa frente a ciclos.
MAX_INCLUDES = 16
# Intercambio de clave con el grupo DH 1 (768 bits). Ojo: «group14», «group16» y «group18» también contienen
# «group1»; por eso se mira el algoritmo entero y no una subcadena.
_RE_GRUPO1 = re.compile(r"group1(?:-|$)")


# ----------------------------------------------------------- auxiliares (puros)
def _estado(sev):
    """INFO → 'informativo'; cualquier severidad mayor → 'confirmado'."""
    return "informativo" if sev == Severidad.INFO else "confirmado"


def _salida_texto(res):
    return "\n".join([res.stdout or "", res.stderr or ""]).strip()


def _sin_servicio_ssh(res):
    """¿ssh-audit dice que no pudo conectar (conexión rechazada, sin ruta, sin respuesta)? Es su
    propio mensaje `[exception] cannot connect to HOST port N: ...`, en inglés en todos los sistemas."""
    return "cannot connect to" in _salida_texto(res).lower()


def _recorta(texto, n=300):
    """Recorta a `n` caracteres con un '…' final; nunca None."""
    texto = (texto or "").strip()
    return texto if len(texto) <= n else texto[: n - 1] + "…"


def _conf(directiva, valor, sev, titulo, rec):
    """Hallazgo de desviación de una directiva de sshd_config. La evidencia es
    SIEMPRE 'directiva=valor' (política, nunca un secreto)."""
    return Hallazgo(
        "H3-SSH", "H3-SSH-CONF-" + directiva.upper(), titulo,
        sev, _estado(sev), f"{directiva}={valor}", rec, REFS)


def _segundos(valor):
    """Tiempo de sshd_config a segundos: un número o una secuencia con sufijos s/m/h/d/w (p. ej. '2m',
    '1m30s'), como lo entiende sshd. None si no parsea."""
    s = str(valor).strip().lower()
    if not s:
        return None
    if s.isdigit():
        return int(s)
    partes = re.findall(r"(\d+)([smhdw]?)", s)
    if not partes or "".join(n + u for n, u in partes) != s:
        return None
    mult = {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}
    return sum(int(n) * mult[u] for n, u in partes)


def _algoritmos(valor):
    """(añade, lista) de una directiva de algoritmos (Ciphers, MACs, KexAlgorithms). `añade` es False si el valor
    empieza por «-»: entonces QUITA esos algoritmos de la lista por defecto y no habilita ninguno. Los prefijos «+» y
    «^» (añadir al final o al principio) sí los habilitan."""
    v = (valor or "").strip().lower()
    if v.startswith("-"):
        return False, []
    return True, [t for t in v.lstrip("+^").split(",") if t.strip()]


def _sin_comillas(valor):
    """Quita las comillas que rodean un valor entero (sshd admite «PermitRootLogin "yes"»)."""
    v = (valor or "").strip()
    return v[1:-1] if len(v) >= 2 and v[0] == v[-1] == '"' else v


def _menciona_cve(texto):
    """¿El texto de una nota alude a un CVE o a un ataque con nombre (Terrapin/DHEat)?"""
    t = (texto or "").lower()
    return bool(_RE_CVE.search(texto or "")) or "terrapin" in t or "dheat" in t


def _lista_textos(valor):
    """Aplana None / str / dict / lista(anidada) a una lista de cadenas no vacías.
    Tolerante al formato: `notes` trae listas de strings, pero `additional_notes`
    puede traer strings o dicts según la versión de ssh-audit."""
    out = []
    if valor is None:
        return out
    if isinstance(valor, str):
        if valor.strip():
            out.append(valor.strip())
        return out
    if isinstance(valor, dict):
        for v in valor.values():
            out.extend(_lista_textos(v))
        return out
    if isinstance(valor, (list, tuple)):
        for x in valor:
            out.extend(_lista_textos(x))
        return out
    s = str(valor).strip()
    if s:
        out.append(s)
    return out


def _cve_campos(c):
    """(nombre, descripción) de un elemento de la lista `cves` (dict o str)."""
    if isinstance(c, dict):
        nombre = c.get("name") or c.get("cve") or c.get("id") or ""
        desc = c.get("description") or c.get("desc") or ""
        return str(nombre), str(desc)
    if isinstance(c, str):
        return c, ""
    return "", ""


# ------------------------------------------------------- evaluación de sshd_config
def _evaluar_sshd(cfg, windows=False):
    """Evalúa un `sshd_config` ya parseado (dict {directiva_minuscula: valor}) contra
    un perfil de endurecimiento tipo CIS Benchmark. Función PURA (testeable): un
    `Hallazgo` por desviación; si no hay ninguna y había directivas, un INFO
    'H3-SSH-CONF-OK'. La evidencia es siempre política (directiva=valor), nunca un
    secreto.

    Una directiva ausente vale lo que OpenSSH pone por defecto: PasswordAuthentication `yes` y, desde
    OpenSSH 7.0, PermitRootLogin `prohibit-password` (con `windows`, PermitRootLogin no se evalúa si
    falta: en Windows no hay root)."""
    hallazgos = []

    def low(clave):
        v = cfg.get(clave)
        return v.strip().lower() if isinstance(v, str) else None

    # PermitRootLogin: 'yes' permite root con contraseña -> ALTA; 'prohibit-password'
    # / 'without-password' permite root con clave pública -> MEDIA.
    v = cfg.get("permitrootlogin")
    lv = low("permitrootlogin")
    if lv == "yes":
        hallazgos.append(_conf(
            "permitrootlogin", v, Severidad.ALTA,
            "El acceso directo de root por SSH está permitido (con contraseña)",
            "Pon 'PermitRootLogin no' y entra con un usuario sin privilegios + sudo (A3)."))
    elif lv in ("prohibit-password", "without-password"):
        hallazgos.append(_conf(
            "permitrootlogin", v, Severidad.MEDIA,
            "root puede entrar por SSH con clave pública",
            "Pon 'PermitRootLogin no': usa un usuario sin privilegios y sudo en vez de root."))
    elif v is None and not windows:
        hallazgos.append(Hallazgo(
            "H3-SSH", "H3-SSH-CONF-PERMITROOTLOGIN", "root puede entrar por SSH con clave pública (valor por defecto)",
            Severidad.MEDIA, "confirmado",
            "permitrootlogin ausente (OpenSSH 7.0 o posterior usa prohibit-password por defecto)",
            "Pon 'PermitRootLogin no': usa un usuario sin privilegios y sudo en vez de root.", REFS))

    # PermitEmptyPasswords: 'yes' -> CRITICA.
    v = cfg.get("permitemptypasswords")
    if low("permitemptypasswords") == "yes":
        hallazgos.append(_conf(
            "permitemptypasswords", v, Severidad.CRITICA,
            "SSH acepta cuentas con contraseña vacía",
            "Pon 'PermitEmptyPasswords no': una contraseña vacía deja la cuenta abierta a cualquiera."))

    # PasswordAuthentication: 'yes' (o ausente: es el valor por defecto) -> MEDIA (recomendar claves).
    v = cfg.get("passwordauthentication")
    if low("passwordauthentication") == "yes":
        hallazgos.append(_conf(
            "passwordauthentication", v, Severidad.MEDIA,
            "SSH permite autenticación por contraseña",
            "Pon 'PasswordAuthentication no' y usa autenticación por clave pública (resiste fuerza bruta)."))
    elif v is None:
        hallazgos.append(Hallazgo(
            "H3-SSH", "H3-SSH-CONF-PASSWORDAUTHENTICATION", "SSH permite autenticación por contraseña (valor por defecto)",
            Severidad.MEDIA, "confirmado", "passwordauthentication ausente (OpenSSH usa yes por defecto)",
            "Pon 'PasswordAuthentication no' y usa autenticación por clave pública (resiste fuerza bruta).", REFS))

    # PubkeyAuthentication: 'no' -> MEDIA.
    v = cfg.get("pubkeyauthentication")
    if low("pubkeyauthentication") == "no":
        hallazgos.append(_conf(
            "pubkeyauthentication", v, Severidad.MEDIA,
            "La autenticación por clave pública está deshabilitada",
            "Pon 'PubkeyAuthentication yes': es el método recomendado frente a contraseñas."))

    # Protocol: contiene la versión 1 (SSHv1, roto) -> CRITICA.
    v = cfg.get("protocol")
    if isinstance(v, str) and "1" in [t for t in re.split(r"[,\s]+", v.strip()) if t]:
        hallazgos.append(_conf(
            "protocol", v, Severidad.CRITICA,
            "El servidor admite el protocolo SSHv1 (obsoleto e inseguro)",
            "Elimina la directiva 'Protocol' o déjala en '2': SSHv1 tiene fallos criptográficos conocidos."))

    # Ciphers: cifrados en modo CBC / arcfour / 3DES -> ALTA. Una lista que empieza por «-» los quita.
    v = cfg.get("ciphers")
    _, algos = _algoritmos(v)
    if any("cbc" in a or "arcfour" in a or "3des" in a for a in algos):
        hallazgos.append(_conf(
            "ciphers", v, Severidad.ALTA,
            "Hay cifrados SSH débiles habilitados (CBC/arcfour/3DES)",
            "Usa solo cifrados AES-GCM/ChaCha20 (chacha20-poly1305@openssh.com, aes256-gcm@openssh.com, aes128-gcm@openssh.com)."))

    # MACs: HMAC-MD5, truncadas (-96) o basadas en SHA-1 -> ALTA.
    v = cfg.get("macs")
    _, algos = _algoritmos(v)
    if any("hmac-md5" in a or "-96" in a or "sha1" in a for a in algos):
        hallazgos.append(_conf(
            "macs", v, Severidad.ALTA,
            "Hay MAC SSH débiles habilitadas (MD5, truncadas o SHA-1)",
            "Usa MAC ETM con SHA-2 (hmac-sha2-512-etm@openssh.com, hmac-sha2-256-etm@openssh.com)."))

    # KexAlgorithms: grupo DH 1 o cualquier intercambio con SHA-1 -> ALTA (por algoritmo entero: group14-sha256,
    # group16-sha512 y group18-sha512 son los recomendados y contienen «group1»).
    v = cfg.get("kexalgorithms")
    _, algos = _algoritmos(v)
    if any(_RE_GRUPO1.search(a) or a.endswith("-sha1") or "-sha1-" in a for a in algos):
        hallazgos.append(_conf(
            "kexalgorithms", v, Severidad.ALTA,
            "Hay intercambios de clave SSH débiles habilitados (grupos DH pequeños o SHA-1)",
            "Usa curve25519-sha256 o diffie-hellman-group16/18-sha512; evita group1 y cualquier '*-sha1'."))

    # MaxAuthTries: >4 -> MEDIA; ausente -> BAJA.
    v = cfg.get("maxauthtries")
    if v is None:
        hallazgos.append(Hallazgo(
            "H3-SSH", "H3-SSH-CONF-MAXAUTHTRIES",
            "No se fija MaxAuthTries (límite de intentos de autenticación)",
            Severidad.BAJA, "confirmado", "maxauthtries ausente",
            "Fija 'MaxAuthTries 4' o menos para limitar la fuerza bruta por conexión.", REFS))
    else:
        try:
            n = int(str(v).strip())
        except ValueError:
            n = None
        if n is not None and n > 4:
            hallazgos.append(_conf(
                "maxauthtries", v, Severidad.MEDIA,
                "MaxAuthTries permite demasiados intentos de autenticación",
                "Baja a 'MaxAuthTries 4' o menos para dificultar la fuerza bruta."))

    # LoginGraceTime: >60 s -> BAJA; ausente -> BAJA.
    v = cfg.get("logingracetime")
    if v is None:
        hallazgos.append(Hallazgo(
            "H3-SSH", "H3-SSH-CONF-LOGINGRACETIME",
            "No se fija LoginGraceTime (ventana para autenticarse)",
            Severidad.BAJA, "confirmado", "logingracetime ausente",
            "Fija 'LoginGraceTime 30' (o 60) para cerrar antes las conexiones sin autenticar.", REFS))
    else:
        seg = _segundos(v)
        if seg is not None and seg > 60:
            hallazgos.append(_conf(
                "logingracetime", v, Severidad.BAJA,
                "LoginGraceTime deja una ventana amplia sin autenticar",
                "Baja LoginGraceTime a 30-60 s: limita las conexiones a medio autenticar (defensa anti-DoS)."))

    # AllowUsers / AllowGroups: ninguna presente -> BAJA (recomendar lista blanca).
    if "allowusers" not in cfg and "allowgroups" not in cfg:
        hallazgos.append(Hallazgo(
            "H3-SSH", "H3-SSH-CONF-ALLOWLIST",
            "No hay lista blanca de usuarios/grupos para SSH",
            Severidad.BAJA, "confirmado", "ni allowusers ni allowgroups definidos",
            "Define 'AllowUsers' o 'AllowGroups' con las cuentas que de verdad deben acceder por SSH.", REFS))

    # X11Forwarding: 'yes' -> BAJA.
    v = cfg.get("x11forwarding")
    if low("x11forwarding") == "yes":
        hallazgos.append(_conf(
            "x11forwarding", v, Severidad.BAJA,
            "El reenvío de X11 está habilitado",
            "Pon 'X11Forwarding no' salvo que lo necesites: amplía la superficie de ataque hacia el cliente."))

    # Sin desviaciones pero con directivas leídas -> INFO de conformidad.
    if not hallazgos and cfg:
        hallazgos.append(Hallazgo(
            "H3-SSH", "H3-SSH-CONF-OK",
            "La configuración de sshd no presenta desviaciones de endurecimiento",
            Severidad.INFO, "informativo",
            f"{len(cfg)} directivas revisadas sin desviaciones", "", REFS))

    return hallazgos


def _evaluar_bloques_match(global_, bloques, globales, windows=False):
    """Desviaciones que introduce algún bloque `Match` (función PURA). Dentro de un bloque rige lo que él fija y, si
    no, lo global; solo cuentan las directivas que el bloque cambia y que dejan algo peor que lo global. Salen con
    el sufijo `-MATCH` y sin los criterios del bloque (pueden nombrar usuarios o direcciones)."""
    peor_global = {}
    for h in globales:
        peor_global[h.id] = max(peor_global.get(h.id, Severidad.INFO), h.severidad)
    nuevos = {}
    for bloque in bloques:
        efectiva = {**global_, **bloque}
        for h in _evaluar_sshd(efectiva, windows):
            directiva = h.id.removeprefix("H3-SSH-CONF-").lower()
            if directiva not in bloque or h.severidad <= peor_global.get(h.id, -1):
                continue
            ident = h.id + "-MATCH"
            if ident in nuevos and nuevos[ident].severidad >= h.severidad:
                continue
            h.id, h.titulo, h.evidencia = ident, h.titulo + " (en un bloque Match)", h.evidencia + " en un bloque Match"
            nuevos[ident] = h
    return list(nuevos.values())


# ------------------------------------------------- evaluación de la salida ssh-audit
def _h_algo(algo, sev, textos):
    """Hallazgo de un algoritmo SSH según la categoría de nota (fail/warn/info). La
    evidencia es el nombre del algoritmo + el texto genérico de la nota (sin secretos)."""
    nota = "; ".join(t for t in textos if t)
    if sev == Severidad.ALTA:
        titulo = f"Algoritmo SSH inseguro negociado por el servidor: {algo}"
        rec = ("Deshabilita este algoritmo en sshd_config; usa solo primitivas modernas "
               "(AES-GCM/ChaCha20, MAC *-etm con SHA-2, kex curve25519).")
    elif sev == Severidad.MEDIA:
        titulo = f"Algoritmo SSH desaconsejado negociado por el servidor: {algo}"
        rec = "Revisa y retira este algoritmo de sshd_config si tu parque de clientes lo permite."
    else:
        titulo = f"Nota informativa de ssh-audit sobre {algo}"
        rec = ""
    evid = f"{algo}: {nota}" if nota else algo
    return Hallazgo("H3-SSH", "H3-SSH-ALGO-" + algo.upper(), titulo,
                    sev, _estado(sev), _recorta(evid), rec, REFS)


def _algoritmos_reconocidos(obj):
    """Nº de algoritmos con el formato de ssh-audit 3.x (dict con `algorithm`) en enc/mac/kex/key."""
    if not isinstance(obj, dict):
        return 0
    return sum(1 for seccion in ("enc", "mac", "kex", "key") if isinstance(obj.get(seccion), list)
               for item in obj[seccion] if isinstance(item, dict) and item.get("algorithm"))


def _evaluar_sshaudit(obj):
    """Convierte el JSON de `ssh-audit -j` en una lista de `Hallazgo`. Función PURA
    (no toca red ni procesos) y TOLERANTE a claves ausentes.

    Esquema (github.com/jtesta/ssh-audit): secciones de algoritmos `enc`/`mac`/`kex`/
    `key`, cada elemento {algorithm, notes:{fail?,warn?,info?: [str]}}; una lista
    `cves` (a menudo vacía desde 3.3.0) y un `banner` {software,raw,...}. Mapeo:
    nota fail -> ALTA (H3-SSH-ALGO-<ALGO>), warn -> MEDIA, info -> INFO; cualquier
    texto que aluda a un CVE/Terrapin/DHEat o la lista `cves` -> ALTA (H3-SSH-CVE).

    PRIVACIDAD: la sección `fingerprints` (huellas de host keys) se ignora a propósito.
    """
    if not isinstance(obj, dict):
        return []

    findings = []        # hallazgos de algoritmo (ALTA/MEDIA/INFO)
    cve_textos = []      # (algo|"", texto) que aluden a un CVE

    for seccion in ("enc", "mac", "kex", "key"):
        lista = obj.get(seccion)
        if not isinstance(lista, list):
            continue
        for item in lista:
            if not isinstance(item, dict):
                continue
            algo = str(item.get("algorithm") or "?")
            notes = item.get("notes")
            if not isinstance(notes, dict):
                continue
            buckets = {"fail": [], "warn": [], "info": []}
            for cat in ("fail", "warn", "info"):
                for texto in _lista_textos(notes.get(cat)):
                    if _menciona_cve(texto):
                        cve_textos.append((algo, texto))
                    else:
                        buckets[cat].append(texto)
            if buckets["fail"]:
                findings.append(_h_algo(algo, Severidad.ALTA, buckets["fail"]))
            if buckets["warn"]:
                findings.append(_h_algo(algo, Severidad.MEDIA, buckets["warn"]))
            if buckets["info"]:
                findings.append(_h_algo(algo, Severidad.INFO, buckets["info"]))

    # Lista `cves` (presente en versiones previas a 3.3.0; no fiable, solo si trae algo).
    cves = obj.get("cves")
    if isinstance(cves, list):
        for c in cves:
            nombre, desc = _cve_campos(c)
            if nombre or desc:
                cve_textos.append(("", (nombre + " " + desc).strip()))

    # additional_notes puede traer Terrapin/DHEat como texto suelto.
    for texto in _lista_textos(obj.get("additional_notes")):
        if _menciona_cve(texto):
            cve_textos.append(("", texto))

    # Hallazgos de CVE (ALTA), sin duplicados.
    cve_findings, vistos = [], set()
    for algo, texto in cve_textos:
        clave = (algo, texto)
        if clave in vistos:
            continue
        vistos.add(clave)
        evid = (f"{algo}: " if algo else "") + texto
        cve_findings.append(Hallazgo(
            "H3-SSH", "H3-SSH-CVE",
            "ssh-audit reporta una vulnerabilidad conocida en el servicio SSH",
            Severidad.ALTA, "confirmado", _recorta(evid),
            "Actualiza OpenSSH y deshabilita los algoritmos afectados (p. ej. Terrapin "
            "CVE-2023-48795: usa kex/MAC *-etm o chacha20; DHEat CVE-2002-20001: limita el rate de kex).",
            REFS))

    todas = cve_findings + findings

    # Tope de hallazgos: se conservan los de mayor severidad y se resume el resto.
    if len(todas) > MAX_ACTIVOS:
        todas.sort(key=lambda h: -int(h.severidad))
        extra = len(todas) - MAX_ACTIVOS
        todas = todas[:MAX_ACTIVOS]
        todas.append(Hallazgo(
            "H3-SSH", "H3-SSH-RESUMEN",
            "Se recortó la lista de hallazgos de ssh-audit",
            Severidad.INFO, "informativo",
            f"{extra} hallazgo(s) adicionales omitidos (se muestran los {MAX_ACTIVOS} de mayor severidad)",
            "Ejecuta 'ssh-audit' directamente contra el host para la lista completa.", REFS))

    # Banner/software para trazabilidad (público, no cuenta para el tope).
    banner = obj.get("banner")
    software = None
    if isinstance(banner, dict):
        software = banner.get("software") or banner.get("raw")
    if software:
        todas.insert(0, Hallazgo(
            "H3-SSH", "H3-SSH-BANNER", "Banner/software del servidor SSH detectado",
            Severidad.INFO, "informativo", _recorta(f"software={software}", 160), "", REFS))

    return todas


# ------------------------------------------------------------------------- módulo
class H3Ssh(Modulo):
    nombre = "H3-SSH"
    titulo = "Endurecimiento de SSH del host"
    activo = False          # HÍBRIDO: se ejecuta siempre y autogatea la parte activa con self.activos_ok
    etiqueta_escaneo = "ssh"
    hito = "H3"
    descripcion = "Endurecimiento de SSH: sshd_config (pasivo) y ssh-audit contra el servicio (activo)"
    tipo = "hibrido"
    externa = SSH_AUDIT
    requiere_servidor = True

    # Constantes accesibles también como atributos del objeto.
    REFS = REFS
    MAX_ACTIVOS = MAX_ACTIVOS

    # ------------------------------------------------------------ pasivo (disco/SO)
    def _ruta_sshd(self, objetivo):
        """Ruta del sshd_config: la declarada en el objetivo o la del SO por defecto."""
        ruta = (objetivo.get("ssh") or {}).get("sshd_config")
        if ruta:
            return ruta
        return _RUTA_SSHD_NT if os.name == "nt" else _RUTA_SSHD_POSIX

    def _leer_fichero(self, ruta, estado, profundidad=0):
        """Añade a `estado["lineas"]` las (bloque, directiva, valor) de un fichero sshd_config, en orden y siguiendo
        sus `Include` como sshd (globs en orden alfabético; una ruta relativa cuelga de la carpeta del sshd_config).
        `bloque` es None fuera de un `Match` y el número del bloque dentro. Ignora comentarios y líneas vacías; un
        fichero que no se puede leer va a `estado["ilegibles"]`. Nunca lanza."""
        try:
            with open(ruta, "r", encoding="utf-8", errors="replace") as f:
                texto = f.read()
        except OSError:
            estado["ilegibles"].append(ruta)
            if profundidad == 0:
                estado["principal_ilegible"] = True
            return
        estado["pila"].append(os.path.abspath(ruta))
        for linea in texto.splitlines():
            if not linea.strip() or linea.lstrip().startswith("#"):
                continue
            m = _RE_DIRECTIVA.match(linea)
            if not m:
                continue
            directiva, valor = m.group(1).lower(), m.group(2)
            if directiva == "match":
                estado["bloques"] += 1
                estado["actual"] = estado["bloques"]
            elif directiva == "include":
                if profundidad >= MAX_INCLUDES:
                    estado["ilegibles"].append(ruta)
                    continue
                try:
                    patrones = shlex.split(valor)
                except ValueError:
                    patrones = valor.split()
                for patron in patrones:
                    patron = os.path.expanduser(patron)
                    if not os.path.isabs(patron):
                        patron = os.path.join(estado["base"], patron)
                    for incluido in sorted(glob.glob(patron)):
                        if not os.path.isfile(incluido):
                            continue
                        if os.path.abspath(incluido) in estado["pila"]:
                            estado["ilegibles"].append(incluido)       # Include en ciclo: sshd lo rechazaría
                            continue
                        self._leer_fichero(incluido, estado, profundidad + 1)
            else:
                estado["lineas"].append((estado["actual"], directiva, _sin_comillas(valor)))
        estado["pila"].pop()

    def _leer_config(self, ruta):
        """(global, bloques, ilegibles, principal_legible) del sshd_config y de lo que incluya. Como en sshd, la
        PRIMERA aparición de cada directiva es la que vale, y lo que va tras un `Match` solo rige en ese bloque:
        `global` es el dict {directiva_minuscula: valor} fuera de los bloques y `bloques`, uno por `Match`.
        `ilegibles`: ficheros que no se pudieron leer o seguir."""
        estado = {"lineas": [], "ilegibles": [], "bloques": 0, "actual": None, "pila": [],
                  "principal_ilegible": False, "base": os.path.dirname(os.path.abspath(ruta))}
        self._leer_fichero(ruta, estado)
        global_, bloques = {}, {}
        for bloque, directiva, valor in estado["lineas"]:
            destino = global_ if bloque is None else bloques.setdefault(bloque, {})
            destino.setdefault(directiva, valor)
        return (global_, [bloques[k] for k in sorted(bloques)], estado["ilegibles"],
                not estado["principal_ilegible"])

    def _pasivo(self, objetivo):
        """Parte pasiva: lee el sshd_config y lo evalúa. Si no existe o no se puede leer, un único INFO."""
        ruta = self._ruta_sshd(objetivo)
        if not os.path.isfile(ruta):
            nota = ""
            if os.name == "nt":
                nota = " (OpenSSH Server probablemente no instalado)"
            return [Hallazgo(
                "H3-SSH", "H3-SSH-SIN-CONFIG",
                "No se encontró el fichero sshd_config del host",
                Severidad.INFO, "informativo",
                f"ruta probada: {ruta}" + nota,
                "Si el host sirve SSH, indica su sshd_config en ssh.sshd_config del objetivo; "
                "si no hay servidor SSH, no es un fallo.", REFS)]
        global_, bloques, ilegibles, legible = self._leer_config(ruta)
        if not legible:
            # Sin leerlo no se puede decir que falte ninguna directiva.
            return [Hallazgo(
                "H3-SSH", "H3-SSH-CONFIG-ILEGIBLE", "No se pudo leer el sshd_config del host",
                Severidad.INFO, "sin_concluir", f"ruta: {ruta} (sin permiso de lectura o ilegible)",
                "Ejecuta MRRobotIA con un usuario que pueda leerlo (en muchas distribuciones es solo de root).", REFS)]
        windows = os.name == "nt"
        hallazgos = _evaluar_sshd(global_, windows)
        hallazgos += _evaluar_bloques_match(global_, bloques, hallazgos, windows)
        if ilegibles:
            # Lo no leído puede cambiar cualquier directiva: no se afirma la conformidad.
            hallazgos = [h for h in hallazgos if h.id != "H3-SSH-CONF-OK"]
            hallazgos.append(Hallazgo(
                "H3-SSH", "H3-SSH-INCLUDE-ILEGIBLE", "No se pudo leer algún fichero incluido en el sshd_config",
                Severidad.INFO, "sin_concluir",
                f"{len(ilegibles)} fichero(s) de Include sin leer: "
                + ", ".join(os.path.basename(r) for r in ilegibles[:5])
                + "; sus directivas no se han evaluado",
                "Ejecuta MRRobotIA con un usuario que pueda leerlos o revísalos a mano.", REFS))
        return hallazgos

    # ------------------------------------------------------------ activo (ssh-audit)
    def _host(self, objetivo):
        """Host a auditar: el del destino declarado (endpoint, host o exposure.host), como H3-PUERTOS y H3-HOST."""
        return destino_declarado(objetivo).host

    def _timeout(self, objetivo):
        try:
            return objetivo["tools"]["ssh-audit"]["timeout"]
        except (KeyError, TypeError):
            return 30

    def _activo(self, objetivo, host, puerto_ssh):
        """Parte activa: detecta ssh-audit y, si está, lo ejecuta contra host:puerto y
        normaliza su JSON. Si no está instalada, un único INFO con cómo instalarla."""
        det = herramientas.detectar(
            SSH_AUDIT, objetivo.get("tools", {}))
        if not det.disponible:
            return [Hallazgo(
                "H3-SSH", "H3-SSH-NO-AUDIT", "ssh-audit no está instalada",
                Severidad.INFO, "informativo", det.error or "",
                f"Instálala para el análisis activo de SSH: {herramientas.como_instalar(SSH_AUDIT)}", REFS)]

        res = herramientas.ejecutar(
            [det.ruta, "-j", "--skip-rate-test", "-n", "-p", str(puerto_ssh), host],
            timeout=self._timeout(objetivo))

        salida = [Hallazgo(
            "H3-SSH", "H3-SSH-AUDIT", "ssh-audit ejecutada",
            Severidad.INFO, "informativo", f"version={det.version or 'desconocida'}", "", REFS)]

        obj = None
        if res.stdout and res.stdout.strip():
            try:
                obj = json.loads(res.stdout)
            except (ValueError, TypeError):
                obj = None
        if obj is None and not res.expiro and res.error is None and _sin_servicio_ssh(res):
            salida.append(Hallazgo(
                "H3-SSH", "H3-SSH-SIN-SERVICIO",
                "No hay un servicio SSH al que conectarse en el objetivo",
                Severidad.INFO, "sin_concluir",
                f"ssh-audit no pudo conectar a {host}:{puerto_ssh}: " + _recorta(_salida_texto(res), 160),
                "No es un fallo de ssh-audit: arranca sshd en ese host/puerto o corrige ssh.port en el "
                "fichero objetivo, y repite el análisis.", REFS))
            return salida
        if obj is None:
            detalle = "expiró el tiempo límite" if res.expiro else (
                res.error or f"returncode={res.returncode}; salida no interpretable como JSON")
            salida.append(Hallazgo(
                "H3-SSH", "H3-SSH-ERROR",
                "ssh-audit no devolvió una salida JSON interpretable",
                Severidad.INFO, "informativo", _recorta(str(detalle), 160),
                "Comprueba que el servicio SSH responde en ese host/puerto y repite el análisis.", REFS))
            return salida

        salida.extend(_evaluar_sshaudit(obj))
        if not _algoritmos_reconocidos(obj):
            # Un servidor SSH siempre negocia algún algoritmo: sin ninguno reconocido, el formato no es el esperado
            # y una lista vacía de hallazgos no significa «todo bien».
            salida.append(Hallazgo(
                "H3-SSH", "H3-SSH-FORMATO", "La salida de ssh-audit no tiene el formato esperado",
                Severidad.INFO, "sin_concluir",
                "el JSON no trae algoritmos en enc/mac/kex/key con «algorithm» y «notes»: no se ha evaluado ninguno",
                f"Usa ssh-audit {SSH_AUDIT.fijada} (la versión probada) o revisa su salida a mano.", REFS))
        return salida

    # --------------------------------------------------------------- orquestación
    def ejecutar(self, objetivo):
        host = self._host(objetivo)
        puerto_ssh = red.a_puerto((objetivo.get("ssh") or {}).get("port", 22))
        local = red.es_host_local(host)
        # El sshd_config de este equipo no dice nada de otro host.
        hallazgos = list(self._pasivo(objetivo)) if local else [Hallazgo(
            "H3-SSH", "H3-SSH-NO-LOCAL", "No se ha revisado el sshd_config del host",
            Severidad.INFO, "informativo", "el host auditado no es este equipo: su sshd_config no está aquí",
            "Ejecuta MRRobotIA en ese host para revisar su configuración de SSH.", REFS)]

        # ---- GATING ACTIVO -----------------------------------------------------
        omision = self.motivo_omision_activa(objetivo, local)
        if omision:
            hallazgos.append(Hallazgo(
                "H3-SSH", "H3-SSH-ACTIVO-OMITIDO", "Análisis activo de SSH omitido",
                Severidad.INFO, "informativo", omision,
                "El análisis con ssh-audit exige --active y allow_active=true y, en un host no local, "
                "authorization.confirm_non_local=true con permiso escrito.", REFS))
            return [h for h in hallazgos if h is not None]

        if puerto_ssh is None:
            hallazgos.append(Hallazgo(
                "H3-SSH", "H3-SSH-ERROR", "ssh.port no es un puerto válido",
                Severidad.INFO, "sin_concluir", "ssh.port debe ser un entero entre 1 y 65535; no se ha ejecutado ssh-audit",
                "Corrige ssh.port en el fichero objetivo.", REFS))
            return hallazgos

        if str(host).lstrip().startswith("-"):
            # El host va como argumento posicional de ssh-audit: con «-» delante se leería como una opción.
            hallazgos.append(Hallazgo(
                "H3-SSH", "H3-SSH-ERROR", "El host no es válido para ssh-audit",
                Severidad.INFO, "sin_concluir", "el host empieza por «-»; no se ha ejecutado ssh-audit",
                "Corrige el host del fichero objetivo.", REFS))
            return hallazgos

        # ---- ACTIVO (solo si autorizado y host permitido) ----------------------
        try:
            hallazgos.extend(self._activo(objetivo, host, puerto_ssh))
        except Exception as e:
            hallazgos.append(Hallazgo(
                "H3-SSH", "H3-SSH-ERROR", "Error durante el análisis activo de SSH",
                Severidad.INFO, "informativo", type(e).__name__,
                "Revisa la configuración de 'ssh' en el objetivo y el estado del servicio SSH.", REFS))

        return [h for h in hallazgos if h is not None]
