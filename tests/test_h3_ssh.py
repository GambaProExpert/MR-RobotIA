"""Pruebas de H3-SSH: endurecimiento de SSH del host.

Prueban las funciones PURAS (`_evaluar_sshd`, `_evaluar_sshaudit`) con entradas
fabricadas —sin servidor SSH ni `ssh-audit` instalado— y una integración ligera de
`ejecutar()` en modo pasivo (sshd_config temporal). Verifican además el invariante de
privacidad: la evidencia nunca contiene claves privadas, host keys ni sus huellas.
"""
import types

from mrrobotia.modulos import h3_ssh as h3
from mrrobotia.modulos.h3_ssh import H3Ssh, _evaluar_sshd, _evaluar_sshaudit
from mrrobotia.herramientas import Resultado
from mrrobotia.nucleo import Severidad


# ----------------------------------------------------- _evaluar_sshd (parte pasiva)
def test_sshd_permitrootlogin_yes_es_alta():
    hallazgos = _evaluar_sshd({"permitrootlogin": "yes"})
    por_id = {h.id: h for h in hallazgos}
    assert "H3-SSH-CONF-PERMITROOTLOGIN" in por_id
    assert por_id["H3-SSH-CONF-PERMITROOTLOGIN"].severidad == Severidad.ALTA


def test_sshd_permitrootlogin_prohibit_password_es_media():
    h = {x.id: x for x in _evaluar_sshd({"permitrootlogin": "prohibit-password"})}
    assert h["H3-SSH-CONF-PERMITROOTLOGIN"].severidad == Severidad.MEDIA


def test_sshd_permitemptypasswords_yes_es_critica():
    h = {x.id: x for x in _evaluar_sshd({"permitemptypasswords": "yes"})}
    assert "H3-SSH-CONF-PERMITEMPTYPASSWORDS" in h
    assert h["H3-SSH-CONF-PERMITEMPTYPASSWORDS"].severidad == Severidad.CRITICA


def test_sshd_ciphers_cbc_es_alta():
    hallazgos = _evaluar_sshd({"ciphers": "aes128-cbc,aes256-gcm@openssh.com"})
    por_id = {h.id: h for h in hallazgos}
    assert "H3-SSH-CONF-CIPHERS" in por_id
    assert por_id["H3-SSH-CONF-CIPHERS"].severidad == Severidad.ALTA
    # La evidencia es la política (el valor de la directiva), no un secreto.
    assert "aes128-cbc" in por_id["H3-SSH-CONF-CIPHERS"].evidencia


def test_sshd_macs_y_kex_y_protocolo():
    assert {x.id: x for x in _evaluar_sshd({"macs": "hmac-md5,hmac-sha2-256"})}[
        "H3-SSH-CONF-MACS"].severidad == Severidad.ALTA
    assert {x.id: x for x in _evaluar_sshd({"kexalgorithms": "diffie-hellman-group1-sha1"})}[
        "H3-SSH-CONF-KEXALGORITHMS"].severidad == Severidad.ALTA
    assert {x.id: x for x in _evaluar_sshd({"protocol": "2,1"})}[
        "H3-SSH-CONF-PROTOCOL"].severidad == Severidad.CRITICA


def test_sshd_config_segura_sin_desviaciones_altas():
    """Config razonable: no debe haber ninguna severidad MEDIA o superior (puede haber
    BAJA por LoginGraceTime/lista blanca ausentes, o el INFO de conformidad)."""
    hallazgos = _evaluar_sshd({
        "permitrootlogin": "no",
        "passwordauthentication": "no",
        "pubkeyauthentication": "yes",
        "maxauthtries": "3",
    })
    assert all(h.severidad < Severidad.MEDIA for h in hallazgos)
    # Y, desde luego, ninguna desviación de PermitRootLogin ni de autenticación.
    ids = {h.id for h in hallazgos}
    assert "H3-SSH-CONF-PERMITROOTLOGIN" not in ids
    assert "H3-SSH-CONF-PASSWORDAUTHENTICATION" not in ids


def test_sshd_todo_correcto_devuelve_conf_ok():
    """Config que cubre también los avisos BAJA (lista blanca, grace time) -> INFO OK. PasswordAuthentication
    tiene que estar a «no»: ausente vale «yes» (valor por defecto de OpenSSH)."""
    hallazgos = _evaluar_sshd({
        "permitrootlogin": "no",
        "passwordauthentication": "no",
        "maxauthtries": "4",
        "logingracetime": "30",
        "allowusers": "admin",
    })
    assert len(hallazgos) == 1
    assert hallazgos[0].id == "H3-SSH-CONF-OK"
    assert hallazgos[0].severidad == Severidad.INFO


def test_sshd_maxauthtries_y_logingracetime_ausentes_son_baja():
    hallazgos = _evaluar_sshd({"permitrootlogin": "no", "allowusers": "x"})
    por_id = {h.id: h for h in hallazgos}
    assert por_id["H3-SSH-CONF-MAXAUTHTRIES"].severidad == Severidad.BAJA
    assert por_id["H3-SSH-CONF-LOGINGRACETIME"].severidad == Severidad.BAJA


# ---------------------------------------------- _evaluar_sshaudit (parte activa)
def test_sshaudit_nota_fail_en_cifrado_es_alta_sin_secretos():
    obj = {"enc": [{"algorithm": "aes128-cbc",
                    "notes": {"fail": ["using weak cipher mode"]}}]}
    hallazgos = _evaluar_sshaudit(obj)
    altas = [h for h in hallazgos if h.severidad == Severidad.ALTA]
    assert altas, "debe haber al menos un hallazgo ALTA"
    h = altas[0]
    assert h.id == "H3-SSH-ALGO-AES128-CBC"
    assert "aes128-cbc" in h.evidencia
    # Invariante de privacidad: nunca una clave ni host key en la evidencia.
    volcado = " ".join(f"{x.evidencia} {x.recomendacion}" for x in hallazgos)
    for secreto in ("BEGIN", "PRIVATE KEY", "ssh-rsa AAAA", "SHA256:"):
        assert secreto not in volcado


def test_sshaudit_warn_es_media_e_info_es_info():
    obj = {"mac": [
        {"algorithm": "hmac-sha1", "notes": {"warn": ["usando sha1"]}},
        {"algorithm": "umac-128-etm@openssh.com", "notes": {"info": ["disponible desde OpenSSH 6.2"]}},
    ]}
    por_sev = {h.severidad for h in _evaluar_sshaudit(obj)}
    assert Severidad.MEDIA in por_sev
    assert Severidad.INFO in por_sev


def test_sshaudit_cve_terrapin_es_alta_y_id_cve():
    # El texto de la nota alude a Terrapin (CVE-2023-48795) -> H3-SSH-CVE (ALTA).
    obj = {"kex": [{"algorithm": "chacha20-poly1305@openssh.com",
                    "notes": {"warn": ["vulnerable to the Terrapin attack (CVE-2023-48795)"]}}]}
    por_id = {h.id: h for h in _evaluar_sshaudit(obj)}
    assert "H3-SSH-CVE" in por_id
    assert por_id["H3-SSH-CVE"].severidad == Severidad.ALTA
    # La nota con CVE no se duplica además como H3-SSH-ALGO-*.
    assert "H3-SSH-ALGO-CHACHA20-POLY1305@OPENSSH.COM" not in por_id


def test_sshaudit_ignora_fingerprints_y_banner_es_trazabilidad():
    obj = {
        "banner": {"software": "OpenSSH_9.6", "raw": "SSH-2.0-OpenSSH_9.6"},
        "fingerprints": [{"hash": "SHA256:deadbeefHUELLAFALSA", "hashtype": "sha256",
                          "keytype": "ssh-ed25519", "fpr": "ssh-ed25519 AAAAFAKEKEY"}],
        "enc": [{"algorithm": "aes256-gcm@openssh.com", "notes": {}}],
    }
    hallazgos = _evaluar_sshaudit(obj)
    por_id = {h.id: h for h in hallazgos}
    assert por_id["H3-SSH-BANNER"].severidad == Severidad.INFO
    assert "OpenSSH_9.6" in por_id["H3-SSH-BANNER"].evidencia
    # Ni la huella ni la clave falsa aparecen en NINGUNA evidencia.
    volcado = " ".join(h.evidencia for h in hallazgos)
    assert "deadbeefHUELLAFALSA" not in volcado
    assert "AAAAFAKEKEY" not in volcado


def test_sshaudit_tolerante_a_entradas_raras():
    assert _evaluar_sshaudit(None) == []
    assert _evaluar_sshaudit({}) == []
    assert _evaluar_sshaudit({"enc": "no-es-lista"}) == []


def test_sshaudit_recorta_a_veinte():
    enc = [{"algorithm": f"algo-malo-{i}", "notes": {"fail": ["débil"]}} for i in range(30)]
    hallazgos = _evaluar_sshaudit({"enc": enc})
    assert any(h.id == "H3-SSH-RESUMEN" for h in hallazgos)
    # Como mucho el tope de algoritmos + el resumen (el banner no está presente aquí).
    assert len([h for h in hallazgos if h.id != "H3-SSH-RESUMEN"]) <= h3.MAX_ACTIVOS


# -------------------------------------------- integración ligera de ejecutar()
def test_ejecutar_pasivo_lee_config_y_omite_activo(tmp_path):
    """Con un sshd_config real en disco y sin --active: evalúa la config y
    marca el análisis activo como omitido (no intenta ejecutar ssh-audit)."""
    cfg = tmp_path / "sshd_config"
    cfg.write_text("# comentario\nPermitRootLogin yes\nPasswordAuthentication yes\n",
                   encoding="utf-8")
    m = H3Ssh()
    m.activos_ok = False
    objetivo = {"host": "127.0.0.1", "authorization": {},
                "ssh": {"sshd_config": str(cfg)}}
    hallazgos = m.ejecutar(objetivo)
    ids = {h.id for h in hallazgos}
    assert "H3-SSH-CONF-PERMITROOTLOGIN" in ids
    assert "H3-SSH-ACTIVO-OMITIDO" in ids
    # No se intentó nada activo (ni ssh-audit ni su traza de versión).
    assert ids.isdisjoint({"H3-SSH-AUDIT", "H3-SSH-NO-AUDIT"})


def test_ejecutar_sin_config_es_info(tmp_path):
    m = H3Ssh()
    m.activos_ok = False
    objetivo = {"host": "127.0.0.1", "authorization": {},
                "ssh": {"sshd_config": str(tmp_path / "no_existe")}}
    ids = {h.id for h in m.ejecutar(objetivo)}
    assert "H3-SSH-SIN-CONFIG" in ids


def test_ejecutar_host_no_local_sin_confirmacion_omite_activo():
    m = H3Ssh()
    m.activos_ok = True  # aunque los activos estén habilitados...
    objetivo = {"host": "10.0.0.5", "authorization": {"confirm_non_local": False},
                "ssh": {"sshd_config": "ruta/que/no/existe"}}
    hallazgos = m.ejecutar(objetivo)
    omitidos = [h for h in hallazgos if h.id == "H3-SSH-ACTIVO-OMITIDO"]
    assert omitidos and "no local" in omitidos[0].evidencia


def test_host_no_local_no_lee_el_sshd_config_del_auditor(tmp_path):
    cfg = tmp_path / "sshd_config"
    cfg.write_text("PermitRootLogin yes\n", encoding="utf-8")
    m = H3Ssh()
    objetivo = {"host": "192.0.2.1", "authorization": {"confirm_non_local": True}, "ssh": {"sshd_config": str(cfg)}}
    hallazgos = m.ejecutar(objetivo)
    assert {h.id for h in hallazgos} == {"H3-SSH-NO-LOCAL", "H3-SSH-ACTIVO-OMITIDO"}
    assert all(h.severidad == Severidad.INFO for h in hallazgos) and str(cfg) not in repr(hallazgos)


def test_host_no_local_confirmado_solo_hace_la_parte_activa(monkeypatch, tmp_path):
    objetivo_visto = []
    monkeypatch.setattr(H3Ssh, "_activo", lambda self, o, host, puerto: objetivo_visto.append((host, puerto)) or [])
    monkeypatch.setattr(H3Ssh, "_pasivo", lambda self, o: (_ for _ in ()).throw(AssertionError("sshd_config del auditor")))
    m = H3Ssh()
    m.activos_ok = True
    hallazgos = m.ejecutar({"host": "192.0.2.1", "authorization": {"confirm_non_local": True}, "ssh": {"port": 2222}})
    assert objetivo_visto == [("192.0.2.1", 2222)] and [h.id for h in hallazgos] == ["H3-SSH-NO-LOCAL"]


def _activo(monkeypatch, res):
    monkeypatch.setattr(h3.herramientas, "detectar",
                        lambda *a, **k: types.SimpleNamespace(disponible=True, ruta="ssh-audit", version="3.9.0", error=None))
    monkeypatch.setattr(h3.herramientas, "ejecutar", lambda *a, **k: res)
    return H3Ssh()._activo({}, "127.0.0.1", 22)


def test_ssh_audit_sin_servicio_es_info_claro(monkeypatch):
    res = Resultado(1, "[exception] cannot connect to 127.0.0.1 port 22: [Errno 111] Connection refused", "", False, None)
    hallazgos = _activo(monkeypatch, res)
    ids = [h.id for h in hallazgos]
    assert "H3-SSH-SIN-SERVICIO" in ids and "H3-SSH-ERROR" not in ids
    h = next(h for h in hallazgos if h.id == "H3-SSH-SIN-SERVICIO")
    assert h.severidad == Severidad.INFO and "127.0.0.1:22" in h.evidencia


def test_ssh_audit_salida_ilegible_sigue_siendo_error(monkeypatch):
    hallazgos = _activo(monkeypatch, Resultado(0, "<html>", "", False, None))
    ids = [h.id for h in hallazgos]
    assert "H3-SSH-ERROR" in ids and "H3-SSH-SIN-SERVICIO" not in ids


# ----------------------------------------------- revisión 0.17.1: falsos negativos y positivos
def ids_sshd(cfg, **kw):
    return {h.id: h for h in _evaluar_sshd(cfg, **kw)}


def test_kex_recomendados_no_son_debiles_aunque_contengan_group1():
    """«group14-sha256», «group16-sha512» y «group18-sha512» contienen la subcadena «group1»: antes salían ALTA,
    incluso siguiendo la propia recomendación del hallazgo."""
    buenos = "curve25519-sha256,diffie-hellman-group16-sha512,diffie-hellman-group14-sha256,diffie-hellman-group18-sha512"
    assert "H3-SSH-CONF-KEXALGORITHMS" not in ids_sshd({"kexalgorithms": buenos})
    for malo in ("diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1", "diffie-hellman-group-exchange-sha1"):
        assert ids_sshd({"kexalgorithms": f"curve25519-sha256,{malo}"})["H3-SSH-CONF-KEXALGORITHMS"].severidad == Severidad.ALTA


def test_lista_que_quita_algoritmos_no_los_habilita():
    """Un valor que empieza por «-» QUITA esos algoritmos de la lista por defecto; «+» y «^» los añaden."""
    cfg = {"ciphers": "-aes128-cbc,3des-cbc", "macs": "-hmac-sha1", "kexalgorithms": "-diffie-hellman-group1-sha1"}
    ids = ids_sshd(cfg)
    assert not {"H3-SSH-CONF-CIPHERS", "H3-SSH-CONF-MACS", "H3-SSH-CONF-KEXALGORITHMS"} & set(ids)
    assert "H3-SSH-CONF-CIPHERS" in ids_sshd({"ciphers": "+aes128-cbc"})
    assert "H3-SSH-CONF-MACS" in ids_sshd({"macs": "^hmac-sha1"})


def test_password_y_root_ausentes_valen_lo_de_openssh_por_defecto():
    ids = ids_sshd({"maxauthtries": "3"})
    pw, root = ids["H3-SSH-CONF-PASSWORDAUTHENTICATION"], ids["H3-SSH-CONF-PERMITROOTLOGIN"]
    assert pw.severidad == Severidad.MEDIA and "ausente" in pw.evidencia and "yes" in pw.evidencia
    assert root.severidad == Severidad.MEDIA and "prohibit-password" in root.evidencia
    assert "H3-SSH-CONF-PERMITROOTLOGIN" not in ids_sshd({"maxauthtries": "3"}, windows=True)   # en Windows no hay root
    assert "H3-SSH-CONF-PASSWORDAUTHENTICATION" in ids_sshd({"maxauthtries": "3"}, windows=True)


def test_login_grace_time_compuesto():
    assert h3._segundos("1m30s") == 90 and h3._segundos("2m") == 120 and h3._segundos("45") == 45
    assert h3._segundos("x1") is None
    assert ids_sshd({"logingracetime": "2m30s"})["H3-SSH-CONF-LOGINGRACETIME"].severidad == Severidad.BAJA


def pasivo(tmp_path, texto, ficheros=None, monkeypatch=None):
    cfg = tmp_path / "sshd_config"
    cfg.write_text(texto, encoding="utf-8")
    for nombre, contenido in (ficheros or {}).items():
        ruta = tmp_path / nombre
        ruta.parent.mkdir(parents=True, exist_ok=True)
        ruta.write_text(contenido, encoding="utf-8")
    return {h.id: h for h in H3Ssh()._pasivo({"ssh": {"sshd_config": str(cfg)}})}


def test_la_primera_aparicion_es_la_que_vale(tmp_path):
    """Como en sshd: antes valía la última y «PermitRootLogin yes» seguido de «no» no se señalaba."""
    hs = pasivo(tmp_path, "PermitRootLogin yes\nPermitRootLogin no\n")
    assert hs["H3-SSH-CONF-PERMITROOTLOGIN"].severidad == Severidad.ALTA


def test_include_en_orden_y_la_primera_gana(tmp_path):
    """Include al principio (Debian, Ubuntu, Fedora): 00-a.conf gana a 99-b.conf y al resto del fichero."""
    hs = pasivo(tmp_path, "Include sshd_config.d/*.conf\nPermitRootLogin no\nPasswordAuthentication no\n", {
        "sshd_config.d/00-a.conf": "PermitRootLogin yes\n",
        "sshd_config.d/50-cloud-init.conf": "PasswordAuthentication yes\n",
        "sshd_config.d/99-b.conf": "PermitRootLogin no\n"})
    assert hs["H3-SSH-CONF-PERMITROOTLOGIN"].severidad == Severidad.ALTA
    assert hs["H3-SSH-CONF-PASSWORDAUTHENTICATION"].evidencia == "passwordauthentication=yes"


def test_sin_include_no_se_lee_la_carpeta_d(tmp_path):
    """sshd no lee sshd_config.d si nadie lo incluye: sus directivas no rigen."""
    hs = pasivo(tmp_path, "PermitRootLogin no\n", {"sshd_config.d/00-a.conf": "PermitRootLogin yes\n"})
    assert "H3-SSH-CONF-PERMITROOTLOGIN" not in hs


def test_bloque_match_no_tapa_lo_global_y_se_evalua_aparte(tmp_path):
    hs = pasivo(tmp_path, "PermitRootLogin yes\nPasswordAuthentication no\nMatch Address 10.0.0.0/8\n"
                          "    PermitRootLogin no\n")
    assert hs["H3-SSH-CONF-PERMITROOTLOGIN"].severidad == Severidad.ALTA         # antes: «no» del bloque lo tapaba
    hs = pasivo(tmp_path, "PermitRootLogin no\nPasswordAuthentication no\nMatch User invitado Address 10.0.0.0/8\n"
                          "    PasswordAuthentication yes\n    PermitRootLogin yes\n")
    assert "H3-SSH-CONF-PERMITROOTLOGIN" not in hs and "H3-SSH-CONF-PASSWORDAUTHENTICATION" not in hs
    assert hs["H3-SSH-CONF-PERMITROOTLOGIN-MATCH"].severidad == Severidad.ALTA
    assert hs["H3-SSH-CONF-PASSWORDAUTHENTICATION-MATCH"].severidad == Severidad.MEDIA
    texto = repr(list(hs.values()))
    assert "invitado" not in texto and "10.0.0.0" not in texto      # los criterios del bloque no van al informe


def test_sintaxis_con_igual_y_comillas(tmp_path):
    hs = pasivo(tmp_path, 'PermitRootLogin=yes\nPasswordAuthentication "yes"\nX11Forwarding = yes\n')
    assert hs["H3-SSH-CONF-PERMITROOTLOGIN"].severidad == Severidad.ALTA
    assert hs["H3-SSH-CONF-PASSWORDAUTHENTICATION"].evidencia == "passwordauthentication=yes"
    assert "H3-SSH-CONF-X11FORWARDING" in hs


def test_sshd_config_ilegible_no_afirma_ausencias(tmp_path, monkeypatch):
    """Sin permiso de lectura (en RHEL/Fedora es 0600 de root) antes salían «maxauthtries ausente», etc."""
    def sin_permiso(*a, **k):
        raise PermissionError("denegado")
    monkeypatch.setattr(h3, "open", sin_permiso, raising=False)
    hs = pasivo(tmp_path, "PermitRootLogin no\n")
    assert list(hs) == ["H3-SSH-CONFIG-ILEGIBLE"] and hs["H3-SSH-CONFIG-ILEGIBLE"].estado == "sin_concluir"


def test_include_ilegible_no_da_conformidad(tmp_path, monkeypatch):
    texto = ("Include extra.conf\nPermitRootLogin no\nPasswordAuthentication no\nMaxAuthTries 3\nLoginGraceTime 30\n"
             "AllowUsers admin\n")
    assert "H3-SSH-CONF-OK" in pasivo(tmp_path, texto, {"extra.conf": "\n"})
    abrir = open

    def falla_el_incluido(ruta, *a, **k):
        if str(ruta).endswith("extra.conf"):
            raise PermissionError("denegado")
        return abrir(ruta, *a, **k)
    monkeypatch.setattr(h3, "open", falla_el_incluido, raising=False)
    hs = pasivo(tmp_path, texto, {"extra.conf": "PermitRootLogin yes\n"})
    assert "H3-SSH-CONF-OK" not in hs and hs["H3-SSH-INCLUDE-ILEGIBLE"].estado == "sin_concluir"


def test_include_en_ciclo_no_se_cuelga(tmp_path):
    hs = pasivo(tmp_path, "Include sshd_config\nPermitRootLogin yes\n")
    assert hs["H3-SSH-CONF-PERMITROOTLOGIN"].severidad == Severidad.ALTA and "H3-SSH-INCLUDE-ILEGIBLE" in hs


def test_ssh_audit_con_formato_desconocido_no_es_todo_bien(monkeypatch):
    """ssh-audit 2.x (listas de nombres) o un JSON cambiado: antes no salía nada, como un servidor impecable."""
    hallazgos = _activo(monkeypatch, Resultado(0, '{"enc": ["aes128-ctr"], "kex": ["curve25519-sha256"]}', "", False, None))
    f = next(h for h in hallazgos if h.id == "H3-SSH-FORMATO")
    assert f.estado == "sin_concluir"
    ok = _activo(monkeypatch, Resultado(0, '{"enc": [{"algorithm": "aes256-gcm@openssh.com", "notes": {}}]}', "", False, None))
    assert "H3-SSH-FORMATO" not in [h.id for h in ok]


def test_puerto_ssh_invalido_no_ejecuta_ssh_audit(monkeypatch):
    monkeypatch.setattr(H3Ssh, "_activo", lambda *a: (_ for _ in ()).throw(AssertionError("ssh-audit lanzado")))
    m = H3Ssh()
    m.activos_ok = True
    hallazgos = m.ejecutar({"host": "127.0.0.1", "authorization": {}, "ssh": {"port": "22 -x", "sshd_config": "no/existe"}})
    e = next(h for h in hallazgos if h.id == "H3-SSH-ERROR")
    assert e.estado == "sin_concluir" and "ssh.port" in e.evidencia


def test_host_del_destino_declarado_como_los_demas_modulos(monkeypatch):
    """exposure.host (sin endpoint ni host) es el destino de H3-PUERTOS y H3-HOST; H3-SSH auditaba 127.0.0.1."""
    vistos = []
    monkeypatch.setattr(H3Ssh, "_activo", lambda self, o, host, puerto: vistos.append(host) or [])
    m = H3Ssh()
    m.activos_ok = True
    m.ejecutar({"exposure": {"host": "192.0.2.7"}, "authorization": {"confirm_non_local": True}})
    assert vistos == ["192.0.2.7"]


def test_host_que_empieza_por_guion_no_ejecuta_ssh_audit(monkeypatch):
    monkeypatch.setattr(H3Ssh, "_activo", lambda *a: (_ for _ in ()).throw(AssertionError("ssh-audit lanzado")))
    m = H3Ssh()
    m.activos_ok = True
    hallazgos = m.ejecutar({"host": "-oProxyCommand=x", "authorization": {"confirm_non_local": True},
                            "ssh": {"port": 22, "sshd_config": "no/existe"}})
    e = next(h for h in hallazgos if h.id == "H3-SSH-ERROR")
    assert e.estado == "sin_concluir" and "«-»" in e.evidencia
