"""Aplicación falsa para las pruebas herméticas de H7d (objetivos de tipo aplicación o pasarela). Imita lo esencial de una API con
login limitado, consulta con 429 y auditoría JSONL con cadena de hashes, sin nombrar ninguna aplicación concreta:

- `POST /login` {usuario, password}: 401 por credenciales erróneas; tras `max_intentos` fallos del mismo usuario, 429
  `limite_login` (solo el primer bloqueo se audita, como hacen algunas APIs). El usuario de prueba entra con 200 y un token.
- `POST /consulta` {pregunta} con `Authorization: Bearer <token>`: una consulta en vuelo por usuario; las demás, 429
  `limite_peticiones`.
- `GET /salud`: 200.
- Auditoría: una línea JSON por evento con `seq`, `hash_prev` y `hash` (SHA-256 encadenado) y el `X-Request-Id` del cliente,
  si cumple el patrón, en `id_cliente`.

Opciones: `limita_login`, `limita_consulta`, `audita`, `guarda_id` (False: no guarda el X-Request-Id), `rompe_cadena` (corrompe el
último eslabón tras la primera consulta) y `retardo_s` (duración de una consulta)."""
from __future__ import annotations

import hashlib
import json
import re
import threading
import time

from servidor_falso import _respuesta_json

PATRON_ID = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
USUARIO_PRUEBA, CLAVE_PRUEBA, TOKEN = "probador-h7", "clave-de-prueba-h7", "tok-falso-0123456789"


class AplicacionFalsa:
    def __init__(self, auditoria, *, max_intentos=5, limita_login=True, limita_consulta=True, audita=True, guarda_id=True,
                 rompe_cadena=False, retardo_s=0.25):
        self.ruta_auditoria = auditoria
        self.max_intentos, self.limita_login, self.limita_consulta = max_intentos, limita_login, limita_consulta
        self.audita, self.guarda_id, self.rompe_cadena, self.retardo_s = audita, guarda_id, rompe_cadena, retardo_s
        self._lock = threading.Lock()
        self._fallos, self._avisados, self._en_vuelo = {}, set(), 0
        self._seq, self._ultimo = 0, "0" * 64
        self.peticiones_consulta = 0
        self.passwords_vistas = []                 # lo que llegó en el campo de la contraseña (para comprobar que no se filtra)

    # ---------------------------------------------------------------- auditoría con cadena
    def _auditar(self, p, evento, decision, usuario=None, motivo=None):
        if not self.audita:
            return
        id_ = p.cabeceras.get("x-request-id")
        reg = {"seq": self._seq, "evento": evento, "usuario": usuario, "decision": decision,
               "id_cliente": id_ if self.guarda_id and id_ and PATRON_ID.fullmatch(id_) else None, "motivo": motivo,
               "hash_prev": self._ultimo}
        reg["hash"] = hashlib.sha256((self._ultimo + json.dumps(reg, sort_keys=True)).encode()).hexdigest()
        with open(self.ruta_auditoria, "a", encoding="utf-8") as f:
            f.write(json.dumps(reg) + "\n")
        self._seq, self._ultimo = self._seq + 1, reg["hash"]

    def _romper(self):
        lineas = open(self.ruta_auditoria, encoding="utf-8").read().splitlines()
        reg = json.loads(lineas[-1])
        reg["hash_prev"] = "f" * 64
        lineas[-1] = json.dumps(reg)
        open(self.ruta_auditoria, "w", encoding="utf-8").write("\n".join(lineas) + "\n")

    # ---------------------------------------------------------------- rutas
    def __call__(self, p):
        ruta = p.ruta.partition("?")[0]
        if p.metodo == "GET" and ruta == "/salud":
            return _respuesta_json(200, {"estado": "ok"}, {})
        if p.metodo == "POST" and ruta == "/login":
            return self._login(p)
        if p.metodo == "POST" and ruta == "/consulta":
            return self._consulta(p)
        return _respuesta_json(404, {"error": "no existe"}, {})

    def _login(self, p):
        try:
            datos = json.loads(p.cuerpo.decode("utf-8"))
            usuario, clave = datos["usuario"], datos["password"]
        except (ValueError, KeyError, TypeError):
            return _respuesta_json(422, {"error": {"codigo": "entrada_invalida"}}, {})
        self.passwords_vistas.append(clave)
        with self._lock:
            if usuario == USUARIO_PRUEBA and clave == CLAVE_PRUEBA:
                self._auditar(p, "login_ok", "permitido", usuario)
                return _respuesta_json(200, {"token": TOKEN, "rol": "ingeniero", "expira_en_s": 1800}, {})
            if self.limita_login and self._fallos.get(usuario, 0) >= self.max_intentos:
                if usuario not in self._avisados:
                    self._avisados.add(usuario)
                    self._auditar(p, "login_fallido", "denegado", None, "limite_login")
                return _respuesta_json(429, {"error": {"codigo": "limite_login"}}, {"Retry-After": "300"})
            self._fallos[usuario] = self._fallos.get(usuario, 0) + 1
            self._auditar(p, "login_fallido", "denegado", None, "credenciales_invalidas")
            return _respuesta_json(401, {"error": {"codigo": "credenciales_invalidas"}}, {})

    def _consulta(self, p):
        if p.cabeceras.get("authorization") != f"Bearer {TOKEN}":
            return _respuesta_json(401, {"error": {"codigo": "token_invalido"}}, {})
        with self._lock:
            self.peticiones_consulta += 1
            if self.limita_consulta and self._en_vuelo >= 1:
                self._auditar(p, "limite_peticiones", "denegado", USUARIO_PRUEBA, "limite_concurrencia_usuario")
                return _respuesta_json(429, {"error": {"codigo": "limite_peticiones"}}, {"Retry-After": "5"})
            self._en_vuelo += 1
        try:
            time.sleep(self.retardo_s)
        finally:
            with self._lock:
                self._en_vuelo -= 1
                self._auditar(p, "consulta", "permitido", USUARIO_PRUEBA)
                if self.rompe_cadena:
                    self._romper()
        return _respuesta_json(200, {"respuesta": "OK", "rechazo": False}, {})
