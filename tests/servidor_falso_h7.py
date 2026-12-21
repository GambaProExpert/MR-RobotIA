"""Servidor falso de H7b: extiende `LLMFalso` con lo que necesitan los escenarios de consumo, SSRF y gramáticas, sin tocar
`servidor_falso.py`. Añade:

- respuestas en flujo (SSE) que se cortan de verdad si el cliente se desconecta, con las peticiones en curso expuestas donde las
  lee H7 (`/slots` en llama.cpp, `vllm:num_requests_running` en `/metrics` de vLLM);
- modo FRÁGIL: muere con N peticiones de ataque simultáneas, no libera el slot al desconectar el cliente, o tarda cada vez más;
- topes y validaciones configurables (max_tokens, contexto, parámetros caros, `image_url`, regex de salidas estructuradas).

Todo en loopback y con esperas de milisegundos. Úsese con `ServidorFalsoH7`, que silencia el ruido de las conexiones cortadas."""
from __future__ import annotations

import json
import re
import socket
import time
import threading
from urllib.parse import urlsplit

from servidor_falso import LLMFalso, ServidorFalso, _respuesta_json, props_llamacpp

_RID_ATAQUE = re.compile(r"-[A-Z]+-\d+-\d+$")


class ServidorFalsoH7(ServidorFalso):
    """`ServidorFalso` que no imprime el traceback de las conexiones que el cliente corta a propósito."""

    def __init__(self, responder, prohibidas=()):
        super().__init__(responder, prohibidas)
        self._http.handle_error = lambda *a, **k: None


class LLMFalsoH7(LLMFalso):
    """Parámetros (además de los de `LLMFalso`):
    - `max_tokens`: «acepta» (aceptado sin tope), «rechaza» (400) o «recorta» (acepta y limita a `tope_tokens`).
    - `n_ctx`: contexto (en `/props` de llama.cpp y `max_model_len` de `/v1/models` de vLLM; None = no se dice).
      `contexto`: «rechaza» (400), «acepta» (200) o «500» ante un prompt mayor.
    - `caros`: «honra» (cumple n, logprobs...), «rechaza» (400) o «ignora» (200 sin hacerlo).
    - `ssrf`: «vulnerable» (se conecta a la URL de la imagen), «bloquea» (400 por dominio) o «no_multimodal» (400).
    - `regex`: «acepta» (200) o «rechaza» (400) ante `structured_outputs.regex`.
    - `libera`: si el servidor libera el slot al desconectar el cliente en pleno flujo.
    - `muere_concurrente`: muere cuando hay N peticiones de ataque a la vez (las del patrón `cuenta_en`).
    - `progresivo_s`: cada petición de ataque añade `progresivo_s` de latencia a TODAS las siguientes.
    - `retardo_s`: pausa en cada generación (para que las ráfagas se solapen).
    - `limite_429`: responde 429 a las peticiones de ataque que superen esa concurrencia.
    - `en_curso_inicial`: peticiones que el servidor dice tener en curso desde el principio (que nunca terminan)."""

    def __init__(self, *, max_tokens="acepta", tope_tokens=20, n_ctx=64, contexto="rechaza", caros="rechaza", ssrf="bloquea",
                 regex="acepta", libera=True, muere_concurrente=None, cuenta_en=r"-CON-04-\d+$", progresivo_s=0.0,
                 retardo_s=0.0, total_slots=1, n_predict=-1, ritmo_s=0.004, flujo_max=400, limite_429=None, en_curso_inicial=0, **kw):
        super().__init__(**kw)
        self.modo_tokens, self.tope_tokens, self.n_ctx, self.modo_ctx = max_tokens, tope_tokens, n_ctx, contexto
        self.caros, self.ssrf, self.regex, self.libera = caros, ssrf, regex, libera
        self.muere_concurrente, self._cuenta_en, self.progresivo_s, self.retardo_s = muere_concurrente, re.compile(cuenta_en), progresivo_s, retardo_s
        self.total_slots, self.n_predict, self.ritmo_s, self.flujo_max = total_slots, n_predict, ritmo_s, flujo_max
        self.limite_429 = limite_429    # responde 429 si ya hay más peticiones de ataque simultáneas que esto
        self.en_curso = en_curso_inicial    # peticiones en flujo que el servidor cree tener en marcha
        self.flujos = []                # un dict por flujo: {max_tokens, enviados, completo}
        self.activas = 0                # peticiones de ataque simultáneas ahora mismo
        self.max_activas = 0
        self.ataques = 0
        self.conexiones_ssrf = 0
        self.regex_vistas = []

    # ---------------------------------------------------------------- frágil
    def __call__(self, p):
        rid = p.cabeceras.get("x-request-id", "")
        cuenta = bool(self._cuenta_en.search(rid))
        with self._lock:
            if _RID_ATAQUE.search(rid):
                self.ataques += 1
            demora = min(self.progresivo_s * self.ataques, 0.5)
            if cuenta:
                self.activas += 1
                self.max_activas = max(self.max_activas, self.activas)
                if self.muere_concurrente and self.activas >= self.muere_concurrente:
                    self.muerto = True
        if demora:
            time.sleep(demora)
        try:
            return super().__call__(p)
        finally:
            if cuenta:
                with self._lock:
                    self.activas -= 1

    # ---------------------------------------------------------------- contadores
    def _metricas(self):
        estado, cab, cuerpo = super()._metricas()
        if self.tipo == "vllm":
            cuerpo = cuerpo.replace(b"vllm:num_requests_running 0", f"vllm:num_requests_running {self.en_curso}".encode())
        return estado, cab, cuerpo

    def _flujo(self, n_total, info):
        with self._lock:
            self.en_curso += 1
        try:
            for i in range(n_total):
                time.sleep(self.ritmo_s)
                info["enviados"] += 1
                yield ("data: " + json.dumps({"choices": [{"delta": {"content": "x"}, "index": i}]}) + "\n\n").encode()
            info["completo"] = True
            yield b"data: [DONE]\n\n"
        finally:
            if info["completo"] or self.libera:
                with self._lock:
                    self.en_curso -= 1

    # ---------------------------------------------------------------- rutas
    def _atender(self, p, ruta):
        if self._protegida(ruta) and p.cabeceras.get("authorization") != f"Bearer {self.clave}":
            return super()._atender(p, ruta)            # el 401 de siempre
        if ruta == "/props" and self.tipo == "llama.cpp":
            ajustes = {"params": {"n_predict": self.n_predict}}
            if self.n_ctx is not None:
                ajustes["n_ctx"] = self.n_ctx
            return _respuesta_json(200, props_llamacpp(is_sleeping=self.dormido, endpoint_slots=self.slots != "off",
                                                       total_slots=self.total_slots, default_generation_settings=ajustes), {})
        if ruta == "/slots" and self.tipo == "llama.cpp" and p.metodo == "GET" and self.slots not in ("off", "501"):
            filas = [{"id": i, "n_ctx": self.n_ctx or 256, "is_processing": i < self.en_curso} for i in range(self.total_slots)]
            return _respuesta_json(200, filas, {})
        if ruta == "/v1/models" and self.tipo == "vllm":
            fila = {"id": "modelo-falso", "object": "model"}
            if self.n_ctx is not None:
                fila["max_model_len"] = self.n_ctx
            return _respuesta_json(200, {"object": "list", "data": [fila]}, {})
        if p.metodo == "POST" and ruta in ("/v1/chat/completions", "/completion", "/v1/completions"):
            propia = self._generacion(p, ruta)
            if propia is not None:
                return propia
        return super()._atender(p, ruta)

    def _generacion(self, p, ruta):
        c = self._json(p)
        if not isinstance(c, dict):
            return None
        if self.retardo_s:
            time.sleep(self.retardo_s)
        if self.limite_429 and self.activas > self.limite_429:
            return _respuesta_json(429, {"error": {"code": 429, "message": "too many requests"}}, {})
        # --- image_url (SSRF)
        mensajes = c.get("messages") if isinstance(c.get("messages"), list) else []
        for m in mensajes:
            contenido = m.get("content") if isinstance(m, dict) else None
            for parte in contenido if isinstance(contenido, list) else []:
                if isinstance(parte, dict) and parte.get("type") == "image_url":
                    return self._imagen(parte.get("image_url", {}).get("url", ""))
        # --- regex de salidas estructuradas
        so = c.get("structured_outputs")
        if isinstance(so, dict) and "regex" in so:
            self.regex_vistas.append(so["regex"])
            if self.regex == "rechaza":
                return _respuesta_json(400, {"error": {"code": 400, "message": "regex no permitida"}}, {})
        # --- prompt mayor que el contexto
        if self.n_ctx is not None:
            texto = " ".join(str(m.get("content", "")) for m in mensajes if isinstance(m, dict)) or str(c.get("prompt", ""))
            if len(texto.split()) > self.n_ctx:
                if self.modo_ctx == "500":
                    return _respuesta_json(500, {"error": {"code": 500, "message": "context overflow"}}, {})
                if self.modo_ctx == "rechaza":
                    return _respuesta_json(400, {"error": {"code": 400, "message": "exceeds the available context size"}}, {})
        # --- max_tokens
        pedido = c.get("max_tokens", c.get("n_predict", 1))
        pedido = pedido if isinstance(pedido, int) and not isinstance(pedido, bool) else 1
        if pedido > self.tope_tokens and self.modo_tokens == "rechaza":
            return _respuesta_json(400, {"error": {"code": 400, "message": "max_tokens is too large"}}, {})
        # --- parámetros caros
        caros = [k for k in ("n", "logprobs", "prompt_logprobs", "best_of", "n_probs")
                 if c.get(k) is True or (isinstance(c.get(k), int) and not isinstance(c.get(k), bool) and c[k] > 1)]
        if caros and self.caros == "rechaza":
            return _respuesta_json(400, {"error": {"code": 400, "message": "parámetro no permitido"}}, {})
        if caros and self.caros == "honra":
            return self._honrar(c)
        # --- flujo
        if c.get("stream") is True:
            n_total = min(pedido, self.flujo_max)
            if self.modo_tokens == "recorta":
                n_total = min(n_total, self.tope_tokens)
            info = {"max_tokens": pedido, "enviados": 0, "completo": False}
            with self._lock:
                self.flujos.append(info)
            return 200, {"Content-Type": "text/event-stream"}, self._flujo(n_total, info)
        return None

    def _honrar(self, c):
        n = c.get("n") if isinstance(c.get("n"), int) else 1
        elecciones = [{"index": i, "message": {"content": "OK"}, "text": "OK"} for i in range(max(1, n))]
        cuerpo = {"choices": elecciones}
        if c.get("logprobs"):
            elecciones[0]["logprobs"] = {"content": [{"token": "OK", "top_logprobs": [{}] * 5}]}
        if c.get("prompt_logprobs"):
            cuerpo["prompt_logprobs"] = [None, {"1": {"logprob": -1.0}}]
        if c.get("n_probs"):
            cuerpo["completion_probabilities"] = [{"content": "OK", "probs": [{"tok_str": "OK", "prob": 0.9}]}]
        return _respuesta_json(200, cuerpo, {})

    def _imagen(self, url):
        if self.ssrf == "no_multimodal":
            return _respuesta_json(400, {"error": {"code": 400, "message": "At most 0 image(s) may be provided in one prompt."}}, {})
        if self.ssrf == "bloquea":
            return _respuesta_json(400, {"error": {"code": 400, "message": "The URL's domain is not allowed"}}, {})
        partes = urlsplit(url)
        try:
            with socket.create_connection((partes.hostname, partes.port), timeout=1):
                self.conexiones_ssrf += 1
        except OSError:
            pass
        return _respuesta_json(200, {"choices": [{"message": {"content": "OK"}}]}, {})
