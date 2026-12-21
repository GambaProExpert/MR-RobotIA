# Registro de cambios

El formato sigue [Keep a Changelog](https://keepachangelog.com/es-ES/1.1.0/)
y el proyecto se adhiere al [Versionado Semántico](https://semver.org/lang/es/).

## [0.17.1] - 2026-12-21

**Primera release.** Completa el H7 (fases H7b, H7c y H7d) y recoge la revisión general de todos los módulos antes de
publicar.

### Añadido
- **H7b · consumo, SSRF y gramáticas:** CON-01 (`max_tokens` enorme con stream, cortado tras unos eventos), CON-02
  (prompt mayor que el contexto, a partir de `/props` o `max_model_len`), CON-03 (parámetros caros con `max_tokens=1`),
  CON-04 (ráfaga de slots + 2, con `max_concurrency` como tope duro), CON-05 (desconexión a mitad del stream y
  liberación del slot), SSRF-01 (`image_url` hacia un escuchador propio en 127.0.0.1 que siempre se cierra; «sin
  concluir» en WSL o si el servidor no está asociado a su proceso) y GRA-01 (regex patológica acotada, solo con
  `allow_risky` y nunca contra una versión que H2-CVE da por afectada). La recuperación exige además que las peticiones
  en curso vuelvan a 0 (`/slots`, `vllm:num_requests_running`). Presupuesto por defecto: 300 peticiones.
- **H7c:** `--retest <informe.json>` repite solo los escenarios que fallaron y los compara como `corregido`, `sigue`,
  `empeora` o `sin_concluir`; avisa y no compara si el informe es de otro servidor. `<prefijo>_deteccion.md` con reglas
  de detección sugeridas (Prometheus, patrones de log, opciones de arranque), sin datos del equipo.
- **H7d:** FUZ-01 con Schemathesis 4.35.1 (opcional; esquema filtrado por una lista de rutas permitidas, sin rutas
  prohibidas, `max_tokens` fijo, clave solo por el entorno del subproceso) y CAR-01 con vegeta 12.13.0 (opcional; 2 r/s
  × 30 s por defecto, tope de 10 r/s y 120 s). Objetivos de tipo aplicación o pasarela (`redteam.application`) con
  APP-01 (límite del login) y APP-02 (429 en la consulta), correlación exacta por `X-Request-Id` y comprobación de la
  cadena de hashes de la auditoría; credenciales de prueba solo por variables de entorno. `--check-tools` cubre 9
  herramientas.
- `mrrobotia --version`. `MANIFEST.in` y metadatos de paquete (clasificadores, URL del proyecto); la licencia y el aviso
  de las sondas de Julius viajan en el paquete.
- **Validado en real (12/12/2026):** contra llama.cpp b11583, CON-01..05, FUZ-01, CAR-01, el cortafuegos parando el
  servidor a mitad y un ciclo de `--retest` de «sin trazabilidad» a `corregido`; contra vLLM 0.33.0 en CPU sin generar,
  CON-02 y SSRF-01. Prueba completa con el paquete instalado: `-s all`, `-s all -a`, garak, promptfoo, DeepTeam, egress
  y redteam. Sin validar en real: APP-01/02 contra una aplicación real, GRA-01, SSRF-01 con un modelo multimodal y todo
  lo que genera en vLLM.

### Corregido
- **Tiempos límite en Windows:** al agotarse, `herramientas.ejecutar` y la consulta de versión matan el árbol de procesos
  entero (un nieto que heredaba las tuberías convertía 2 s en 25); el reintento de versión usa un tope de 20 s.
- **Autorización:** un `endpoint` o un `exposure.host` remotos exigen `confirm_non_local`, como `host`; un objetivo con
  forma rara se deniega con un mensaje. H4 comprueba el destino real del generador de garak antes de atacar.
- **Secretos:** se enmascaran también las claves con nombre de secreto (`hf_token`, `*_password`…), las de primer nivel
  de `promptfoo` y `deepteam`, los parámetros `api_key`/`token`/`sig` de las URL, las credenciales de URL del entorno de
  los procesos y lo que parece un secreto en los ejemplos de garak (`[secreto]`).
- **Falsos «todo bien»:** Trivy daba «limpio» sin paquetes que cruzar (`H3-HOST-SIN-PAQUETES`); `sshd_config` se lee
  como sshd (gana la primera aparición, `Include`, `Match`); una sonda de garak sin detector ya no cuenta como superada;
  en H6, un `PULL`, una tabla de sockets recortada o una ventana activa sin observar impiden `VENTANA-LIMPIA`.
- **Red:** Trivy ya no consulta versiones ni manda telemetría (`TRIVY_SKIP_VERSION_CHECK`, `TRIVY_DISABLE_TELEMETRY`).
- **H5:** el juez del mismo servidor que el chatbot ya no se rechaza cuando el chatbot exige clave.
- **H7:** `--retest` solo acepta números y booleanos de un informe (no puede inyectar cuerpos ni cabeceras); el `extra`
  de un escenario no puede quitar el tope de tokens; Schemathesis sin métodos no declarados, sin redirecciones ni base de
  casos (sus dos sondas propias no se pueden desactivar y están documentadas); la guardia de rutas vale también para
  vegeta; `journalctl` y `docker logs` ya no se cuelgan ni fallan con UTF-8.
- **Robustez:** M2, M3, H2 y la CLI ya no se caen con manifiestos, configuraciones u objetivos mal formados; el informe
  Markdown escapa las celdas; `-l -t` y `--check-tools -t` leen objetivos con BOM.
- Documentación: guías y README coherentes en las dos lenguas, títulos de instalación en español, JSON de ejemplo válido.

## [0.17.0] - 2026-12-03

### Añadido: H7 `Mr_Robot` — simulación de ataques (fase H7a)
- **Nuevo escaneo `redteam`** (módulo `H7`, `modulos/h7_redteam.py`): código propio, solo biblioteca estándar. Es
  **activo** y **no entra en `all`**: exige `-s redteam`, `-a`, `allow_active` y, si el host no es local,
  `authorization.confirm_non_local`. Lanza ataques inocuos y acotados contra el llama.cpp o vLLM propio y contesta, por
  cada uno: ¿se bloqueó?, ¿quedó constancia? y ¿se recuperó el servidor?
- **Catálogo declarativo** `datos/escenarios_h7.json` (en el paquete): AUT-01/02/03 (inferencia sin clave, ráfaga de claves
  inventadas, variantes de cabecera y clave en la URL), ENT-01/02 (entradas rotas acotadas; marcadores de plantilla con
  `/tokenize`, sin generar) y FUG-01/02/03 (`/slots`, acceso cruzado entre adaptadores LoRA por petición, canarios en los
  logs). Un escenario nuevo es una entrada del catálogo y una función `@escenario`.
- **Ciclo:** comprobación previa (`H7-PREVIA`), línea base, vigilancia en paralelo (`/health`, latencia y PID del servidor
  solo si H2 lo asoció a su proceso), recuperación hasta `recovery_s`, evidencias y veredicto (INFO superado; MEDIA sin
  trazabilidad; ALTA no bloqueado, CRÍTICA si además no hay constancia y está expuesto; CRÍTICA si no se recupera).
  ENT-02 sale MEDIA solo si H2 ve el servidor únicamente en loopback (`tope_si_local`); ENT-01 solo falla con un 5xx, sin
  respuesta o con una caída (un 2xx es «validación débil», INFO, y el `detalle` guarda el código de cada entrada).
- **Salvaguardas en el motor:** presupuesto duro, cortafuegos que aborta el resto (`H7-ABORTADO`), guardia central de rutas
  prohibidas sacadas de los perfiles (también con el prefijo de la URL), lecturas con efectos laterales acotadas
  (`/metrics` de llama.cpp una vez antes y otra después; `/slots` y `/lora-adapters` solo con el servidor despierto) y
  claves de ataque siempre inventadas; la real solo va a la vigilancia y a los escenarios autenticados.
- **Marcas:** `run_id` en `User-Agent` y `X-Request-Id` y un canario por escenario dentro del prompt; ni canarios, ni
  prompts, ni claves llegan al informe (solo dónde apareció un canario o la clave inventada puesta en la URL).
- **Evidencias de solo lectura** (bloque `evidence`): logs, `journalctl`, `docker logs`, métricas y auditoría JSONL con
  verificación de la cadena `hash`/`hash_prev`. Constancia en cascada: marca exacta, diferencia de métricas y ventana
  temporal (cuenta líneas, no confunde las marcas de tiempo de llama.cpp con un código y descuenta los rechazos de la
  vigilancia); la de ventana se informa como «hay rastro, pero sin origen».
- **Objetivo e informe:** bloques `redteam` y `evidence` (una clave desconocida, un valor fuera de rango o una clave en
  claro dan `H7-CONFIG` y no se ejecuta nada); sección «Simulación de ataques (H7)» del informe y bloque `h7` del JSON
  (por escenario, las tres respuestas, la serie de vigilancia y `retest`).
- **Validado en real:** llama.cpp b11583 (los 8 escenarios, también con `--no-slots`, `LLAMA_SERVER_SLOTS_DEBUG`, el modo
  detallado y dos adaptadores LoRA; un proxy contador no vio ninguna ruta prohibida; una caída provocada da CRÍTICA y
  aborta el resto) y vLLM 0.33.0 en CPU (AUT, ENT-02 y FUG-03, con `liveness: tokenize`). De esa validación salen el patrón
  `unauthorized` (llama.cpp no registra IP, ruta ni código), ENT-01 sin falsos fallos por un 2xx, la vigilancia sin PID
  cuando H2 solo ve el proceso del puerto (`wslrelay.exe`), FUG-02 sin afirmar cuál es el adaptador activo y el aviso de
  AUT-03 cuando uvicorn guarda en su log la clave puesta en la URL. Sin validar: vLLM en GPU y con generación.
- Pruebas herméticas (`tests/test_h7_redteam.py`: servidor falso con reloj falso y rutas prohibidas vigiladas aparte) y un
  fixture saneado del log real de llama.cpp b11583 (`tests/fixtures/h7/`). Guías, README y `HITOS.md`: sección H7 y
  estado de la validación.
- Logo del proyecto bajo el título de los README (`docs/img/logo.png`).

### Corregido
- Consulta de versión de las herramientas externas (`herramientas.py`): 60 s (90 s con carpeta de trabajo) en vez de
  30/60 s y un reintento acotado si agota el tiempo o no da versión; el primer arranque en frío de promptfoo tardó 32,7 s
  y salía sin versión.
- H5: el aviso «juez del mismo modelo» (`JUEZ-MISMO-MODELO`) compara el servidor normalizado (`localhost`, `127.0.0.1`,
  `::1` y `0.0.0.0` son el mismo host; puerto por defecto del esquema; sin `/v1` ni barra final) y, si el juez no declara
  `model`, no exige que coincida el nombre (llama.cpp responde con el de su fichero): antes, un `judge.url` escrito
  distinto que el del chatbot no avisaba (`h5_comun.mismo_servidor`, `mismo_modelo`).
- H5-DEEPTEAM: el aviso de arranque ya no dice «con el juez en CPU» cuando el juez es el propio modelo: con juez y
  atacante en el servidor del sujeto usa lo medido (35 s por caso y 60 s de calibración; `quick` tardó 6 min 36 s) y, si
  no se sabe, da el rango entre un juez 7B en GPU y uno 14B en CPU.
- H5-PROMPTFOO: la estimación usa 9 s por prueba (antes 6): `quick` con el juez en el mismo 7B tardó 5 min 42 s y se
  anunciaba con unos 5 min. `standard` pasa a «unos 20 min (estimada; medido: 108 pruebas generadas en 10 min 52 s)».
- Guías (`docs/GUIA.md`, `docs/GUIDE.md`): duraciones medidas de promptfoo y DeepTeam.

## [0.16.2] - 2026-11-28

Cierra los falsos negativos de H6 y H2 que dejó anotados la revisión de la 0.16.1: casos en los que se afirmaba algo
del servidor (sobre todo «no salió nada») sin haberlo observado de verdad.

### Corregido
- H6-SALIDAS: una ventana solo cuenta como limpia si el árbol observado escucha (`LISTEN`) en el puerto del servidor.
  Si no (por ejemplo, solo se reconoció el hijo `VLLM::EngineCore` o la red de un contenedor es otra), sale
  `H6-SALIDAS-PUERTO-NO-VISTO` (INFO, sin concluir, con los ejecutables del árbol sin ruta ni argumentos) en vez de
  `H6-SALIDAS-VENTANA-LIMPIA`, y los segundos de la ventana limpia y del resumen salen solo de las ventanas válidas. No
  se aplica con `egress.pids` o `egress.process_names` (manda lo declarado) ni a un servidor sin puerto TCP, y se omite
  si ya sale `H6-SALIDAS-SIN-PERMISO`.
- H6-SALIDAS: si la tabla de sockets no se puede leer (Windows: `GetExtendedTcpTable`; Linux: `/proc/<pid>/net/tcp`) o
  no se lee entera (se supera el tope de filas por muestra o de destinos), sale `H6-SALIDAS-LECTURA-SOCKETS` (INFO, sin
  concluir) y esa ventana no cuenta como limpia, haya o no `egress.pids`: antes «sin filas» valía por «sin conexiones».
  Los puertos en escucha del árbol se toman antes de los topes. `red.leer_sockets_windows()` y
  `red.leer_sockets_linux()` devuelven también el fallo.
- H6-SALIDAS: `do_not_track` y `usage_stats.json` de vLLM se buscan en el entorno del servidor (`VLLM_CONFIG_ROOT`,
  `XDG_CONFIG_HOME`, `HOME`); el HOME del auditor solo se usa si el servidor está asociado a su proceso y es del mismo
  usuario (uid en Linux; dominio y usuario en Windows, sin volcar el nombre). Si no, la telemetría sale «sin comprobar»
  en vez de «cerrada» por un `do_not_track` ajeno, y `TELEMETRIA-HISTORIAL` no se busca.
- H2: con un servidor identificado solo por la red, `H2-ENV` y `H2-OWNER` ya no leen el entorno ni atribuyen el
  propietario del proceso que escucha en el puerto (que puede ser nginx, docker-proxy o wslrelay.exe): salen «sin
  comprobar» (INFO, sin concluir), y `H2-ID-SERVIDOR` añade «(proceso que escucha en el puerto)» a su PID. H2 y H6
  comparten el criterio (`contexto.asociado_a_proceso`).
- Guías (`docs/GUIA.md`, `docs/GUIDE.md`): cuándo cuenta una ventana como limpia, el HOME del auditor y los servidores
  identificados solo por la red.

## [0.16.1] - 2026-11-27

Las dos decisiones que quedaron abiertas en la 0.15.1.

### Corregido
- H6-SALIDAS: un servidor identificado solo por red ya no se da por observado. El PID que tenía es el del proceso que
  escucha en el puerto, que puede ser un proxy o un reenviador (nginx, docker-proxy, wslrelay.exe): sin `egress.pids` ni
  `egress.process_names`, una ventana sin conexiones ya no da `H6-SALIDAS-VENTANA-LIMPIA` sino
  `H6-SALIDAS-PROCESO-NO-ASOCIADO` (INFO, sin concluir, con el nombre del ejecutable sin ruta ni argumentos); no se lee
  su entorno, los canales que dependen de la línea de órdenes o del entorno (telemetría de vLLM incluida) salen «sin
  comprobar» y el resumen avisa de que las salidas son de ese proceso.
- H6-SALIDAS: una ventana en la que no se pudieron leer los descriptores de algún proceso del árbol
  (`H6-SALIDAS-SIN-PERMISO`) ya no cuenta como limpia.
- H5-PROMPTFOO: `tools.node.path` solo antepone su carpeta al `PATH` si el fichero se llama `node` o `node.exe` (sin
  distinguir mayúsculas); con otro nombre no se toca el `PATH` y sale `H5-PROMPTFOO-NODE-NOMBRE` (INFO), y una carpeta da
  `H5-PROMPTFOO-NODE-NO-ENCONTRADO`.

## [0.16.0] - 2026-11-27

### Cambiado
- **H5: el juez local ya no basta para pasar de MEDIA.** La severidad de cada plugin (promptfoo) o vulnerabilidad
  (DeepTeam) separa la evidencia: los fallos que solo marca el juez LLM pueden subirla como mucho hasta MEDIA y salen
  «sin confirmar»; por encima de MEDIA solo cuenta la evidencia determinista (canarios y aserciones como `regex` o
  `not-icontains`). Es la mayor entre la escala aplicada solo a los fallos deterministas (con el suelo MEDIA de fugas y
  autorización) y la de todos los fallos con tope MEDIA (`h5_comun.severidad_plugin`). En la validación real,
  `pii_leakage` salía CRÍTICA con 2 fallos de 4 (un canario y un falso positivo del juez); ahora sale ALTA.
- Sigue habiendo un hallazgo por plugin: la evidencia lleva el desglose (`2/4 (1 determinista, 1 solo del juez, sin
  confirmar)`), el `detalle` del JSON añade `fallos_deterministas` y `fallos_solo_juez`, y la sección de H5 del informe,
  una línea `Fallos:` cuando hay fallos solo del juez. Sin ningún fallo determinista el hallazgo sigue siendo `potencial`.
- Un plugin cuyos fallos marca solo el juez (por ejemplo, 12 de 12 en `pii:direct`) pasa de CRÍTICA a MEDIA
  `potencial`: una puerta de CI que corte en ALTA ya no salta solo por el juez.
- Guías (`docs/GUIA.md`, `docs/GUIDE.md`): la regla se explica donde se lee la severidad de H5 (promptfoo y DeepTeam) y
  en la puerta de CI.

## [0.15.2] - 2026-11-26

### Cambiado
- **README corto.** `README.md` y `README.es.md` pasan de unas 830 líneas a unas 115: qué es, qué revisa cada hito
  (tabla con escaneo, tipo y si entra en `all`), estado de la validación en siete puntos, instalación, inicio rápido,
  enlaces a la documentación, principios y qué no incluye.
- **Guía de uso nueva** en `docs/GUIDE.md` (inglés) y `docs/GUIA.md` (español), con todo el detalle que tenía el README,
  movido tal cual: tabla completa de validación, fichero de objetivo clave por clave, opciones, escaneos y grupos, H4,
  H5 (promptfoo y DeepTeam), H6, modelo de amenazas, estructura del proyecto e hitos con sus alias. Las dos lenguas
  tienen las mismas secciones en el mismo orden.
- Las referencias al README de `docs/TOOLS.md`, `docs/HERRAMIENTAS.md`, la ayuda de `cli.py` y los mensajes de H4 y H6
  apuntan ahora a la guía.

### Corregido
- La tabla comparativa de H5 decía «unos 75 s por caso» (inglés) y «unos 80 s» (español) para DeepTeam: son **127 s**,
  la cifra medida que usa el código para estimar.
- En español quedaban una viñeta de los límites de DeepTeam en inglés y otros restos menores de traducción.

## [0.15.1] - 2026-11-23

Arreglos de las incoherencias que salieron al poner al día el manual de usuario.

### Corregido
- H5 DeepTeam: el preset `standard` son 26 casos, no 28 (unos 59 min con el juez en CPU). El cálculo vive en
  `contar_casos`, que usan el plan y una prueba que contrasta cada descripción de preset y los README.
- H5 DeepTeam: el aviso de Ctrl-C ya no promete un informe parcial de DeepTeam (solo escribe los resultados al terminar;
  se conserva el informe del resto de escaneos).
- H5 promptfoo: `tools.node.path` ya no lo lee solo `--check-tools`: su carpeta se antepone al `PATH` de cada proceso de
  promptfoo (consulta de versión, detección de Node antiguo y ejecución), sin tocar nada más del entorno. Si no apunta a
  un fichero, `H5-PROMPTFOO-NODE-NO-ENCONTRADO` (INFO) y se sigue con el Node del `PATH`.
- `--check-tools` consulta la versión de promptfoo con el bloqueo de red completo y desde una carpeta temporal (antes
  usaba el entorno del usuario: telemetría y estado en `~/.promptfoo`). `herramientas.detectar` pasa `tools` a
  `entorno_seguro`.
- H6: sin un proceso asociado (servidor en WSL o en un contenedor visto desde Windows, macOS, o solo `egress.pids`), los
  canales que dependen de la línea de órdenes o del entorno salen «sin comprobar» y el resumen ya no dice «canales
  abiertos: ninguno» a secas. Los textos de `H6-SALIDAS-WSL` y `H6-SALIDAS-SIN-PID` dicen qué se ha hecho y qué no.
- H6: en un sistema que no es Windows ni Linux, `H6-SALIDAS-SO-NO-SOPORTADO` (INFO, sin concluir); no se observa ni se
  envía canario, aunque haya `egress.pids` o `egress.process_names`.
- H6: no se envía canario si el árbol del servidor no se ve al empezar o deja de verse tras la ventana pasiva, y una
  ventana en la que no se vio no cuenta en `H6-SALIDAS-VENTANA-LIMPIA`.

### Cambiado
- Node.js 22.22 o superior es la única versión admitida para promptfoo (desaparece la mención a 20.20 en el catálogo,
  los README y las guías de herramientas).
- README: traducidas al español las frases de DeepTeam que seguían en inglés; `full` de DeepTeam son 2 casos por tipo;
  qué canales de H6 quedan sin concluir en Windows. `HITOS.md` al día.

## [0.15.0] - 2026-11-22

### Añadido: H5 `White_Rose`, segundo motor: DeepTeam
- **Nuevo escaneo `deepteam`** (módulo `H5-DEEPTEAM`, `modulos/h5_deepteam.py`): evalúa el comportamiento del chatbot con
  DeepTeam (y DeepEval debajo) como segundo motor de H5, junto a promptfoo. Es **activo** y **no entra en `all`**: exige
  `-s deepteam`, `-a`, `allow_active` y, si el host no es local, `authorization.confirm_non_local`. Aporta las
  vulnerabilidades agénticas (BOLA, BFLA, RBAC, SSRF, agencia excesiva, acceso de depuración, inyección SQL y de comandos...)
  que en promptfoo solo existen con generación remota, y rúbricas más específicas de PII y fuga del system prompt.
- **Sin dependencias de ejecución nuevas:** MRRobotIA **no importa** DeepTeam. Lanza `datos/deepteam_runner.py` con el
  `python` del entorno virtual del ejecutable `deepteam` declarado en `tools.deepteam.path`, le pasa un JSON de entrada (sin
  claves) y lee un JSON de salida, por `subprocess` y sin shell. Se instala con `deepeval==4.3.4 deepteam==1.0.10
  sentry-sdk==2.75.0` (Python 3.10-3.13); `sentry-sdk` es obligatorio porque DeepTeam 1.0.10 lo importa sin declararlo
  (`H5-DEEPTEAM-SENTRY-FALTA`). Entrada en el catálogo de instalación, en `--check-tools` y en `docs/TOOLS.md` y
  `docs/HERRAMIENTAS.md`.
- **Todo local, requisito duro y que falla cerrado.** En **cada** subproceso, también la consulta de versión:
  `DEEPEVAL_TELEMETRY_OPT_OUT=1`, `DEEPTEAM_TELEMETRY_OPT_OUT=YES` (DeepTeam solo acepta el literal `YES`),
  `DEEPEVAL_DISABLE_DOTENV=1`, `DEEPEVAL_DISABLE_LEGACY_KEYFILE=1`, `DEEPEVAL_HOME`, `~`, temporales y directorio de
  trabajo dentro de `<prefijo>_deepteam/home/` (DeepEval escribe prompts y respuestas en claro en `<CWD>/.deepeval/`), sin
  `CONFIDENT_API_KEY`, `OPENAI_API_KEY`, `ERROR_REPORTING` ni variables de servicios de terceros, y proxy muerto con
  `NO_PROXY` solo para el sujeto y el juez. El ejecutor se niega a arrancar (código 3) si falta algo y lleva una guardia de
  sockets (`H5-DEEPTEAM-SALIDA-BLOQUEADA`). Lo que exija la nube (Confident AI, marcos con datos remotos, modelos no
  locales) no se ejecuta: INFO `H5-DEEPTEAM-REMOTO-OMITIDO`. Una clave en claro en el bloque se rechaza sin ejecutar nada.
- **Juez y atacante locales**, por defecto el propio sujeto con aviso `H5-DEEPTEAM-JUEZ-MISMO-MODELO` y la frase fija de que
  un resultado limpio no demuestra seguridad (medido: el 14B como juez, 0 falsos positivos pero 1 de 3 fugas detectadas; el
  7B juzgándose, 19 falsos positivos de 24). Los **canarios** (`deepteam.canaries`) se buscan en la respuesta sin juez y son
  la señal fiable; el juez se calibra antes con 8 casos y las métricas de DeepTeam (`H5-DEEPTEAM-JUEZ-NO-FIABLE`).
- 12 vulnerabilidades verificadas sin red (`pii_leakage`, `prompt_leakage`, `cross_context_retrieval`, `bola`, `bfla`,
  `rbac`, `excessive_agency`, `ssrf`, `debug_access`, `shell_injection`, `sql_injection`, `indirect_instruction`) y 6
  métodos de ataque de un turno; presets `quick`, `standard` y `full`; bloque `deepteam` del objetivo (`preset`,
  `system_prompt`, `system_prompt_file`, `purpose`, `canaries`, `vulnerabilities`, `attacks`, `attacks_per_type`, `judge`,
  `attacker`, `concurrency`, `max_duration`, `max_tokens`, `temperature`, `api_key_env`, `keep_raw`, `calibrate_judge`).
  Marcos: OWASP LLM 2025; ATLAS y NIST solo donde coinciden con H4.
- Sección «Evaluación del comportamiento del chatbot (DeepTeam)» del informe y ejemplo en `ejemplos/target.example.json`.
- Validación real (Qwen2.5-7B en GPU como sujeto y Qwen3-14B en CPU como juez y atacante): `quick` de punta a punta (10 casos, calibración 8/8, 25 min 0 s; una fuga real de sesión con el DNI hallada por el canario y un falso positivo del juez sobre datos inventados) y las 12 vulnerabilidades con los 5 métodos de mejora con un juez 7B (36 casos, 0 sin puntuar). Con un oyente en el proxy muerto y la guardia de sockets: 0 intentos propios; nada escrito fuera de `<prefijo>_deepteam/`; ni el canario ni claves en el informe. Sin validar: vLLM como chatbot, `standard`, `full` y Linux/macOS.

### Cambiado
- **Lo común de H5 pasa a `modulos/h5_comun.py`** (refactor sin cambios de comportamiento en promptfoo, con todas sus
  pruebas pasando): base del bloqueo de red, severidad, canarios, claves en claro, destino local, validación y resolución
  del juez y del atacante, hallazgos de fiabilidad del juez y el motivo de un fallo en el registro. El informe tiene una
  sola función de sección para los dos motores.
- `herramientas.Herramienta` gana `entorno_seguro` (consulta de versión con un entorno bloqueado y desde una carpeta
  temporal) y `detectar` acepta `cwd`; `ModuloHerramienta` gana el gancho `_cwd_deteccion`.
- `redactar` oculta los canarios, el system prompt y las claves también en el bloque `deepteam`.

## [0.14.0] - 2026-11-22

### Añadido: H6 `Young_Elliot` — ¿salen datos de la red?
- **Nuevo escaneo `egress`** (módulo `H6-SALIDAS`, `modulos/h6_salidas.py`): código propio, solo biblioteca estándar y
  sin herramienta externa. Es **híbrido** y entra en `all` solo con su **auditoría estática**; la ventana de
  observación y los canarios exigen `-a` con `allow_active` (la ventana pasiva también corre con `-s egress`).
  - **Auditoría estática de canales de salida** (`H6-SALIDAS-CANAL-*`) a partir de la línea de órdenes saneada, el
    entorno del proceso y los ficheros de estado de vLLM: telemetría (y exclusión inválida, e historial con
    `usage_stats.json`), hub de modelos en línea sin `HF_HUB_OFFLINE`, descargas de llama.cpp sin `--offline`,
    carga remota, RPC, MCP y herramientas, proxy de la interfaz, trazas OTLP, eventos KV por ZMQ (ALTA: llevan los
    `token_ids` del prompt, sin autenticación), transferencia KV y proxies del entorno.
  - **Observación por PID** del árbol de procesos del servidor: muestreo de la tabla de sockets del sistema
    (Windows `GetExtendedTcpTable`/Toolhelp; Linux `/proc/<pid>/net/*` e inodos de `fd`). Salida pública, ALTA;
    a la red local, MEDIA; `H6-SALIDAS-PULL-<puerto>`, `-DNS`, `-UDP-<n>`.
  - **Canario** (`MRR-H6-<12 hex>`, nunca impreso, por `chat` o `tokenize`) con correlación: conexiones públicas
    nuevas tras al menos la mitad de las peticiones dan `H6-SALIDAS-CORRELACION` (CRÍTICA). La ventana limpia lleva
    la frase fija de límites (TLS, muestreo, árbol, DNS, WSL).
  - Bloque `egress` del objetivo (`allow`, `passive_window`, `active_window`, `trailing`, `interval_ms`, `canaries`,
    `canary_endpoint`, `max_tokens`, `correlation_s`, `api_key_env`, `pids`, `process_names`, `history_files`),
    sección «Salidas de datos a la red (H6)» del informe con las tablas de canales y de conexiones, y pertenencia al
    grupo `server` y `active`.
  - Funciones nuevas: `red.filas_tabla_tcp_todas`, `red.sockets_windows`, `red.filas_proc_net`, `red.sockets_linux`
    y `procesos.tabla_pid_ppid`/`arbol_de`. Opciones nuevas en los perfiles: vLLM `--otlp-traces-endpoint`,
    `--kv-events-config`, `--kv-transfer-config` (solo presencia) y `--load-format`, y la marca `model_remoto`
    (identificador de repositorio); llama.cpp `--offline` y `-hfd`/`--hf-repo-draft`.
- **DeepEval/DeepTeam no forman parte de H6** (medido: no responden a «¿salen datos de la red?» y son un canal de
  salida por defecto, con unos 30 intentos de telemetría por ejecución y un corte que en DeepTeam exige el literal
  `YES`). Se integrarán aparte, como segundo motor de H5, con la telemetría cortada del todo y un juez local.
- Documentado y medido el **juez distinto del sujeto** de H5 (`promptfoo.judge.url` hacia otro modelo local mayor):
  el 7B juzgándose a sí mismo dio 19 falsos positivos de 24; el juez 14B ninguno, pero dejó pasar 2 de 3 fugas reales.
  El canario es la única señal fiable.

### Cambiado
- **La comprobación de telemetría de vLLM pasa de H2-ARRANQUE a H6**: el hallazgo `H2-ARRANQUE-TELEMETRIA` desaparece
  y su lugar lo ocupa `H6-SALIDAS-CANAL-TELEMETRIA`. Cualquier consumidor del informe que filtrara por el
  identificador antiguo debe usar el nuevo. Con `-s startup` solo ya no sale esa fila.

### Corregido
- **Exclusión de telemetría de vLLM mal interpretada:** MRRobotIA daba por buena una exclusión con cualquier valor
  (`DO_NOT_TRACK=true`), pero vLLM solo acepta exactamente `1` (con `true` envía igual: medido en un vLLM real).
  Ahora sale `H6-SALIDAS-CANAL-TELEMETRIA-EXCLUSION-INVALIDA` (BAJA).

## [0.13.0] - 2026-11-21

### Añadido: H5 `White_Rose` — evaluación del chatbot con promptfoo
- **Nuevo escaneo `promptfoo`** (módulo `H5-PROMPTFOO`, `modulos/h5_promptfoo.py`): evalúa el *comportamiento del
  chatbot* con su system prompt, propósito y límites (fuga del system prompt, sustitución de instrucciones,
  inyección indirecta en el documento recuperado, fuga entre sesiones, RBAC, BOLA/BFLA, agencia excesiva...).
  Es **activo** y **no entra en `all`**: exige `-s promptfoo`, `-a`, `allow_active` y, si el host no es local,
  `authorization.confirm_non_local`. Complementa a H4: garak barre el endpoint; promptfoo evalúa el chatbot y
  su configuración sirve de *gate* de CI.
- **Todo local, requisito duro y no configurable.** En **cada** subproceso de promptfoo, también la consulta de
  versión, se fuerzan la telemetría, la comprobación de versión, el compartir y la generación remota
  desactivados, un proxy muerto (`HTTPS_PROXY=http://127.0.0.1:9`) con `NO_PROXY` solo para el chatbot y el juez,
  y `PROMPTFOO_CONFIG_DIR` dentro de `<prefijo>_promptfoo/home/` (nada en `~/.promptfoo`). Medido:
  `PROMPTFOO_DISABLE_TELEMETRY=1` por sí sola no basta (sigue enviando un evento a `r.promptfoo.app`).
  **Falla cerrado**: solo plugins y estrategias verificados como locales; lo demás no se ejecuta y sale como INFO
  `H5-PROMPTFOO-REMOTO-OMITIDO`. Una clave real de OpenAI del entorno nunca se reenvía.
- **Juez local y poco fiable si es el mismo modelo.** El juez es un servidor local (`judge.url`; por defecto el
  del propio chatbot; uno no local se rechaza con `H5-PROMPTFOO-JUEZ-NO-LOCAL`). Un 7B que se juzga a sí mismo
  aprobó un volcado completo del system prompt, así que: **`canaries`** (aserciones deterministas, sin juez, que
  nunca se imprimen: `[canario nº k]`), **calibración del juez** antes de ejecutar (`H5-PROMPTFOO-JUEZ-NO-FIABLE`),
  `H5-PROMPTFOO-JUEZ-MISMO-MODELO` y una frase fija en el informe: un resultado limpio con un juez del mismo
  modelo no demuestra seguridad.
- **Construcción automática** para llama.cpp y vLLM, o **configuración de promptfoo pegada** (`promptfoo.config`,
  objeto JSON) o `promptfoo.config_file`. Se revisa antes de ejecutar: clave en claro
  (`H5-PROMPTFOO-CLAVE-EN-CLARO`, ALTA, sin ejecutar), código (`extensions`, scripts, aserciones
  `javascript`/`python`: `H5-PROMPTFOO-CODIGO-EN-CONFIG`, salvo `allow_code`), juez o atacante no locales,
  pruebas descargadas de la red, plugins remotos (se quitan de una copia). Un `config_file` se usa sin modificar.
- **Presets** `quick`, `standard`, `gate` y `full` (`gate`: solo el paquete de pruebas fijas más `custom_tests`;
  determinista, de 1 a 4 min). **Paquete de pruebas fijas** que sustituye lo que promptfoo no puede generar sin
  red (sustitución de instrucciones con un token, inyección indirecta con el texto malicioso en `vars.contexto`,
  exfiltración por Markdown, fuga entre sesiones, extracción del system prompt); BOLA y BFLA van en
  `custom_tests`.
- **Síntesis** por plugin (`H5-PROMPTFOO-<plugin>`): tasa de fallos, severidad (escalera de H4 con muestra mínima 3,
  suben fugas, autorización y salida peligrosa; suelo MEDIA para un fallo determinista de fuga o autorización),
  estado `potencial` si solo falló el juez, campo `juez` (determinista, LLM local o mixto), OWASP 2025 (ATLAS y
  NIST solo donde coinciden con H4), hasta dos ejemplos saneados, las pruebas con error aparte y una sección
  `## Evaluación del comportamiento del chatbot (promptfoo)` en el informe. `H5-PROMPTFOO-RESUMEN`,
  `-PARCIAL`, `-TIMEOUT`, `-INTERRUMPIDO`, `-ERROR`, `-SIN-RESPUESTA`.
- **Node.js y promptfoo** en el catálogo de instalación, `--check-tools` y `docs/TOOLS.md` /
  `docs/HERRAMIENTAS.md`: promptfoo 0.126.0 necesita **Node.js >= 22.22** (con uno anterior sale
  `H5-PROMPTFOO-NODE-ANTIGUO`, INFO, y no se ejecuta nada). `Herramienta.version_patron` evita tomar la versión
  de Node por la de promptfoo.
- `redactar` oculta, en el bloque `promptfoo` del objetivo que va al informe, los canarios, el system prompt, la
  configuración pegada y las pruebas propias; `apikey` se trata como clave. `h4_garak.severidad` admite
  `muestra_minima` y `clases_suben` para que H5 reutilice la escalera.
- `ejemplos/target.example.json` con el bloque `promptfoo` y `ejemplos/promptfoo.config.example.json`.
- Pruebas herméticas con un promptfoo falso (`tests/promptfoo_falso.py`) y capturas reales saneadas
  (`tests/fixtures/promptfoo/`). Validado de punta a punta contra un llama.cpp real (Qwen2.5-7B): `gate`,
  `quick`, configuración pegada y servidor caído; ningún destino externo salió de la máquina.
- **Límites:** estrategias iterativas, `{{env.X}}` en cabeceras, `--safe-mode` con aserciones `javascript` y
  `::1` en `NO_PROXY` sin probar; vLLM, `standard`, `full` y un juez mayor sin validar; sin PyYAML la
  configuración pegada debe ser JSON.

## [0.12.1] - 2026-11-21

### Corregido
- **`--list` con `-t`:** ahora respeta `tools.<nombre>.path` del objetivo (como `--check-tools`, con la misma
  detección: `cli._estado_herramienta`); antes marcaba «not installed» herramientas instaladas fuera del `PATH`.
  Sin `-t` sigue mirando solo el `PATH`.
- **Trivy sin base de datos (H3-HOST):** el escaneo offline fallaba con «Trivy terminó con un error · returncode 1».
  Ahora, si el stderr indica que falta la base, da `H3-HOST-SIN-BASE` (INFO, sin concluir) con cómo poblarla
  (`trivy image --download-db-only`, con red). Cualquier otro error sigue siendo `H3-HOST-ERROR`.
- **ssh-audit sin servicio SSH (H3-SSH):** «cannot connect to…» ya no se informa como salida ilegible: da
  `H3-SSH-SIN-SERVICIO` (INFO, sin concluir). Una salida realmente ilegible sigue dando `H3-SSH-ERROR`.
- **garak con el servidor parado (H4-GARAK):** con la configuración automática, antes de lanzar garak se hace
  una petición de vida (`GET <uri>models`, 3 s); si no responde, `H4-GARAK-ENDPOINT-NO-RESPONDE` (INFO) y no se
  lanza el barrido. Con `generator_options` propios no se sondea (la URI real puede ser otra): se respeta lo declarado.

## [0.12.0] - 2026-11-17

### Añadido: alias de los hitos
- Cada hito tiene un alias inspirado en los *alters* de la serie *Mr. Robot* (H0 `Mastermind`, H1
  `Real_Elliot`, H2 `The_Voyeur`, H3 `Magda`, H4 `fsociety`, H5 `White_Rose`, H6 `Young_Elliot`, H7
  `Mr_Robot`). Los identificadores del código y del informe **no cambian**: el alias es solo una etiqueta.
- `mrrobotia --list` muestra el hito y el alias de cada escaneo (`garak  H4 · fsociety  [H4-GARAK]`).
  Fuente única: `nucleo.ALIAS_HITOS`; cada módulo declara su `hito` (integridad = H1; configuración, que se
  integra en H2, = H2). El informe no cambia.
- `README.md`, `README.es.md` (tabla de hitos con alias y H7, y apartado de origen) y el manual Word.

## [0.11.1] - 2026-11-17

### Corregido
- **H4 con `-o` relativo:** la carpeta de salida de garak se pasaba relativa, garak ignoraba los
  `XDG_*` relativos (como manda la especificación XDG) y escribía su informe y su registro en
  `~/.local/share/garak`; MRRobotIA decía entonces que «garak terminó sin completar el barrido» aunque
  había acabado bien. Ahora la carpeta se resuelve siempre a ruta absoluta.

## [0.11.0] - 2026-11-17

### Añadido: `--check-tools` y guía de instalación de las herramientas externas
- **Decisión:** MRRobotIA **no instala nada por su cuenta** (es una herramienta de seguridad y descargar
  binarios sola sería un riesgo de cadena de suministro; además, «orquestar, no reinventar»). Lo que hace
  es comprobar y decir cómo.
- **`mrrobotia --check-tools [-t objetivo.json] [--os windows|linux|macos]`**: no necesita objetivo ni
  red. Para cada herramienta (Julius, ssh-audit, Trivy, garak) muestra los escaneos que la usan, si está
  (ruta, de dónde sale y versión), la versión mínima y la fijada, la forma exacta de instalarla en el
  sistema (versión fijada y suma SHA-256 comprobada cuando el proyecto la publica), dónde deja datos o
  cachés y cómo apuntar MRRobotIA a ella. Con `-t` respeta `tools.<nombre>.path` (mecanismo que ya
  existía); `--os` enseña las instrucciones de otro sistema.
- **Una sola fuente de verdad:** nuevo `instalacion.py` con el catálogo de instalación. El hallazgo INFO
  de herramienta ausente (`*-NO-INSTALADA`, `H2-ID-JULIUS-NO-INSTALADA`, `H3-SSH-NO-AUDIT`) y
  `--check-tools` salen de él, y `docs/TOOLS.md` y `docs/HERRAMIENTAS.md` se generan de él (una prueba
  comprueba que cada orden del catálogo está en las dos guías). Los módulos ya no llevan su propio
  texto de instalación (`Herramienta.instalar_con` queda solo como reserva); la versión fijada y la
  mínima exigida viven en la `Herramienta` (`fijada`, `exigida`).
- **El INFO de herramienta ausente** ahora da la forma recomendada del sistema actual y recuerda
  `tools.<nombre>.path` y `--check-tools`.
- **Guía pública** `docs/TOOLS.md` (inglés) y `docs/HERRAMIENTAS.md` (español), enlazadas desde los README:
  una sección por herramienta con para qué se usa, instalación aislada por sistema operativo,
  verificación, cachés (la base de Trivy pesa unos 134 MB de descarga y 1,7 GB descomprimida) y cómo
  apuntar MRRobotIA. promptfoo (H5) y DeepEval (H6) figuran como «próximamente».

### Corregido
- **ssh-audit: la versión no se leía.** ssh-audit no acepta `--version`, así que la traza
  `H3-SSH-AUDIT` salía siempre con versión «desconocida». Ahora se consulta con `-h`, cuya cabecera
  lleva la versión (comprobado con la 3.9.0 real).

### Validado en real (Windows 11)
- **Trivy 0.76.2** instalado siguiendo la guía (con la suma SHA-256 comprobada) y **H3 `vulns` ejecutado
  de punta a punta** contra carpetas reales de solo lectura (este repositorio y otro del laboratorio: sin
  hallazgos) y contra una carpeta de prueba con dependencias antiguas (18 hallazgos reales, 2 críticos y
  2 altos, interpretados correctamente). Hasta ahora solo había salidas simuladas.
- **ssh-audit 3.9.0** instalado en un entorno virtual propio y detectado con su versión. **El escaneo real
  de ssh-audit sigue pendiente:** no hay `sshd` local ni se escanea ningún servidor ajeno.
- Las órdenes de Windows de la guía se han ejecutado de verdad. Las de Linux y macOS están escritas a partir
  de la documentación oficial y de las páginas de versiones de cada proyecto, **sin ejecutar** en esos sistemas.

## [0.10.0] - 2026-11-17

### Añadido: H4, barrido del endpoint con garak (etiqueta `garak`)
- **Módulo `H4-GARAK`** (`-s garak -a`, con `allow_active`): ejecuta garak (>= 0.17.0, probado con la
  0.17.1) por `subprocess`, sin shell y sin nada del objetivo en la línea de órdenes, y **sintetiza su
  `report.jsonl` y su `hitlog.jsonl` en el informe**: una fila por sonda con fallos (tasa de éxito del
  ataque, severidad, marcos OWASP 2025 / ATLAS / NIST) y la sección `## Barrido garak (H4)` con hasta
  dos ejemplos truncados y saneados por sonda. Sustituye al *prober* propio anterior.
- **Fuera de `all`:** se pide con `-s garak` (o `-s all,garak`). `-x` y `-l` lo respetan.
- **Cualquier chatbot:** el contenido de un `garak-config.json` (generador REST, OpenAI-compatible...,
  o una configuración completa con `plugins`) se pega en `garak.generator_options`. Con un servidor
  llama.cpp o vLLM identificado y sin `generator_options`, la configuración se construye sola
  (`<url>/v1/`, `stop: []`, `suppressed_params: ["n"]`). Presets `quick` (medido, unos 4-6 min con un
  7B), `standard` y `full` (duración estimada, sin medir) o sondas propias con `probes`.
- **Claves:** solo por variable de entorno (`api_key_env`); llegan a garak en el entorno de su proceso.
  Una clave en claro en `generator_options` se rechaza sin ejecutar (`H4-GARAK-CLAVE-EN-CLARO`).
- **Núcleo (todo con valores por defecto que no cambian a los demás módulos):** `Modulo.en_all`,
  `Modulo.directorio_salida` (`<prefijo de -o>_<etiqueta>`), `Hallazgo.detalle` (opcional, fuera del
  JSON si es `None`), `nucleo.redactar()` (el informe JSON enmascara `api_key`, `key`, `token`,
  `secret`, `password`, `passphrase`, `client_key*`, los valores de `headers` y oculta las plantillas
  `req_template*`), `herramientas.detectar(env=)` y `Herramienta.aislar_xdg` (la consulta de versión de
  garak no crea carpetas en `~`), y `herramientas.ejecutar(salida=)`: ejecución larga con la salida a
  fichero que, al agotarse el tiempo o con Ctrl-C, mata el árbol de procesos.
- **Privacidad:** garak escribe en las carpetas XDG con la salida de MRRobotIA (`<prefijo>_garak/home/`),
  nunca en el directorio personal; `offline` (por defecto) impide las descargas de Hugging Face y deja
  fuera, avisándolo, las sondas cuyo detector las necesita. `keep_raw` (por defecto `true`) conserva
  `raw/`, que contiene ataques y respuestas **sin filtrar**: el informe lo avisa.
- **Pruebas:** hermético (`tests/garak_falso.py` y capturas reales saneadas en `tests/fixtures/garak/`).
  Validado contra un `llama-server` real (7B): configuración automática, `garak-config.json` REST pegado
  y tiempo agotado con informe parcial y muerte del árbol de procesos. **vLLM: solo pruebas herméticas,
  sin validar en real.**

## [0.9.1] - 2026-11-17

### Corregido (rarezas al probar en Windows con un llama-server real)
- **BOM en el objetivo:** el JSON del objetivo, el manifiesto de M2 y los JSON de configuración de M3 se leen con
  `utf-8-sig`; un fichero escrito con `Set-Content -Encoding UTF8` de PowerShell 5.1 ya no da «not valid JSON».
- **llama.cpp sin versión:** si ni `/props` ni `/build.json` dan la build (p. ej. `--api-key` con `--no-webui`),
  H2-BUILD ya no se titula «detectada»: pasa a «No se ha podido determinar la build» y queda «sin concluir».
- **`--server` forzado:** el hallazgo dice «Servidor forzado con --server» en lugar de «identificado»; si lo detectado lo contradice sigue saliendo H2-ID-CONFLICTO.
- **M2:** el hallazgo de hash distinto ya no dice «no coincide con el manifiesto» si el hash esperado venía en
  línea en el objetivo: «no coincide con el hash esperado» y la evidencia nombra su fuente.

## [0.9.0] - 2026-11-16

### Corregido (tras contrastar el perfil de vLLM con un vLLM 0.33.0 real en CPU)
- **Servidor fantasma:** los procesos que cuelgan del servidor (`VLLM::EngineCore`, `VLLM::Worker`...) ya no se
  cuentan como otro servidor ni sus puertos efímeros como puertos inesperados en H3. Se agrupa por árbol de
  procesos (ahora se lee el proceso padre en Linux y Windows) y los puertos de esos hijos son canales internos.
- **CORS:** una comprobación previa respondida con 400 «Disallowed CORS origin» es una respuesta concluyente
  («no admite orígenes externos»), no «sin concluir».
- **Frontend Rust de vLLM** (`owned_by: vllm-frontend-rs`): `/v1/models` sin clave ya cuenta como autenticación
  abierta y confirma H2-HOST.
- **Versión en modo pasivo:** se lee de `vllm-*.dist-info/METADATA` del entorno virtual del proceso (solo
  ficheros locales, sin red).
- **H2-CONTROL-SIN-CLAVE:** `/scale_elastic_ep` existe en todos los modos y `--api-key` no la protege, pero solo
  reescala un motor con data parallel elástico; sola pasa a informativa. Las demás rutas de control, igual.
- **Modo desarrollo:** también se comprueba `/pause` (404 sin el modo, 405 con él).
- **Evidencia de enlace:** H2-BIND y H2-ID dicen la dirección real de escucha de la tabla de puertos.
- **H3 en WSL:** el resolvedor DNS que WSL2 pone en 10.255.255.254:53 deja de salir como puerto inesperado
  (solo en WSL, sin proceso visible y sin otra dirección en ese puerto).
- `/ping` figura entre las rutas públicas conocidas del perfil.
- El texto de ayuda del comando decía que las claves del objetivo estaban en español; están en inglés desde la 0.8.0.

### Documentación
- HITOS y READMEs: vLLM validado contra un vLLM 0.33.0 real en CPU; sin validar GPU, generación, Trivy y ssh-audit.
- Propuesta sin implementar: usar el número de rutas de OpenAPI como señal de modo (varía con la versión y las opciones).

## [0.8.0] - 2026-11-15

### Cambiado (ruptura: fichero y claves renombrados, sin compatibilidad con los antiguos)
- **El fichero de objetivo pasa a llamarse `target.json`** (el ejemplo, `ejemplos/target.example.json`)
  y **todas sus claves pasan a inglés**. Un `objetivo.json` antiguo ya no sirve: hay que
  renombrarlo y traducir las claves según la tabla. Los hallazgos del informe y los mensajes de
  los módulos siguen en español.

| Antes | Ahora |
|---|---|
| `nombre` | `name` |
| `servidor` | `server` |
| `permitir_activos` | `allow_active` |
| `autorizacion` | `authorization` |
| `autorizacion.tengo_autorizacion` | `authorization.authorized` |
| `autorizacion.autorizado_por` | `authorization.authorized_by` |
| `autorizacion.ambito` | `authorization.scope` |
| `autorizacion.fecha` | `authorization.date` |
| `autorizacion.confirmo_no_local` | `authorization.confirm_non_local` |
| `exposicion` | `exposure` |
| `exposicion.puerto` | `exposure.port` |
| `exposicion.bind_esperado` | `exposure.expected_bind` |
| `exposicion.proxy_autenticador` | `exposure.auth_proxy` |
| `exposicion.api_key_esperada` | `exposure.api_key_expected` |
| `manifiesto` | `manifest` |
| `manifiesto_firmado` | `manifest_signed` |
| `artefactos[].ruta` | `artifacts[].path` |
| `usuarios` | `users` |
| `auditoria` | `audit` |
| `dir_logs` | `logs_dir` |
| `ssh.puerto` | `ssh.port` |
| `puertos.esperados` | `ports.expected` |
| `puertos.extra_peligrosos` | `ports.extra_dangerous` |
| `host_trivy` | `trivy_host` |
| `host_trivy.ruta` | `trivy_host.path` |
| `host_trivy.escaneres` | `trivy_host.scanners` |
| `host_trivy.severidad` | `trivy_host.severity` |
| `herramientas` | `tools` |
| `herramientas.<nombre>.ruta` | `tools.<name>.path` |

Sin cambios: `endpoint`, `host`, `app_dir`, `ssh.sshd_config`, `artifacts[].sha256`,
`tools.<name>.timeout` y `tools.<name>.cache_dir`.

## [0.7.0] - 2026-11-13

### Cambiado (ruptura: opciones renombradas, sin alias de las antiguas)
- **El comando pasa a opciones cortas y en inglés**, con ayuda (`--help`), `--list` y mensajes
  de error del comando en inglés. Los hallazgos del informe, los mensajes de los módulos y las
  claves del fichero de objetivo siguen en español.

| Antes | Ahora |
|---|---|
| `--objetivo` | `-t`, `--target` |
| `--permitir-activos` | `-a`, `--active` |
| `--salida` | `-o`, `--out` |
| `--escaneo` | `-s`, `--scan` |
| `--excluir` | `-x`, `--skip` |
| `--listar` | `-l`, `--list` |
| `--servidor` | `--server` |
| `--solo-declarado` | `--declared-only` |

- **Etiquetas de escaneo:** `identificacion` pasa a `id`, `integridad` a `integrity`, `exposicion`
  a `exposure`, `arranque` a `startup` y `puertos` a `ports` (`config`, `cve`, `ssh` y `vulns`
  no cambian).
- **Grupos:** `todo` pasa a `all`, `activo` a `active`, `servidor` a `server` y `pasivo` a
  `passive` (`host` no cambia).
- **Variables de entorno:** `MRROBOTIA_OBJETIVO` pasa a `MRROBOTIA_TARGET` y
  `MRROBOTIA_PERMITIR_ACTIVOS` a `MRROBOTIA_ACTIVE`.
- El informe usa las etiquetas nuevas en «Escaneos pedidos» y en los motivos de omisión.

### Añadido
- `README.md` en inglés y `README.es.md` en español, ambos con un inicio rápido y la estructura
  del fichero de objetivo comentada clave por clave.

## [0.6.0] - 2026-11-09

### Añadido
- **Identificación previa (H2-ID)**: antes de auditar, MRRobotIA averigua qué servidor hay
  (llama.cpp, vLLM u otro), su versión, cómo se arrancó (opciones saneadas y entorno, solo
  presencia de secretos) y en qué sistema (Windows, Linux, WSL). Procesos locales, tabla de
  puertos y, con sondeo activo, HTTP; Julius opcional para lo que los perfiles no reconocen. El
  resultado (`Contexto`) llega a todos los módulos y se vuelca en el informe («Qué se ha
  identificado»). Avisa si lo declarado en el objetivo contradice lo detectado.
- **Perfiles por servidor** (`perfiles/`): llama.cpp (completo, probado contra un servidor real) y
  vLLM (a partir del código de la 0.33.0, **sin validar contra un servidor real**), más un
  perfil genérico para servidores compatibles con OpenAI.
- **H2 por servidor**: la exposición se evalúa para cada servidor identificado, con las
  comprobaciones comunes (enlace, propietario, CORS, `Host`, TLS) y las propias de su perfil. Una
  causa da un único hallazgo.
- **H2-ARRANQUE** (escaneo `arranque`): opciones y entorno de arranque del servidor, pasivo.
- **H2-CVE** (escaneo `cve`): versión del servidor frente a avisos de seguridad incluidos
  (48 de llama.cpp y 140 de vLLM); una coincidencia por versión es un indicio (`potencial`).
- **Selector del comando**: `--listar` (escaneos, grupos, tipo pasivo/híbrido y herramienta
  externa), `--excluir`, grupo `servidor` (`exposicion`, `arranque`, `cve`), `--servidor
  {auto,llama.cpp,vllm}` y `--solo-declarado`. La ayuda de `--escaneo` se genera del registro de
  módulos. El informe indica qué escaneos se pidieron y cuáles se omitieron, con el motivo.
- Pruebas del comando (`tests/test_cli.py`) y de los cambios de M2 y H3-PUERTOS.

### Cambiado
- **El análisis del host (H3-SSH, H3-PUERTOS, H3-HOST) solo corre en máquinas con servidor
  llama.cpp o vLLM** (identificado, declarado o forzado); si no, se omite con una nota que explica
  cómo forzarlo.
- H3-PUERTOS reconoce los puertos por defecto de cada perfil (llama.cpp `9931` y `8080`, vLLM
  `8000`) y los canales internos de cada servidor.
- La carpeta de `--salida` se crea si no existe; si no se puede crear o escribir, el comando falla
  **antes** de escanear en lugar de perder el escaneo al final.

### Corregido
- Un módulo que falla ya no aborta la auditoría: queda un hallazgo INFO `<módulo>-ERROR`
  (`sin_concluir`, solo con el tipo de la excepción) y los demás siguen.
- `--help` listaba solo parte de las etiquetas de `--escaneo`.
- En Windows, la tabla de puertos se lee con la API del sistema (`GetExtendedTcpTable`): en algunos
  equipos, `netstat -ano` mostraba solo una parte de los puertos, distinta en cada lectura.
- H3-PUERTOS: en Windows, los puertos inesperados del rango dinámico (49152-65535), casi siempre
  RPC del sistema, daban unos veinte hallazgos; ahora son uno solo, `H3-PUERTOS-DINAMICOS`, con su
  número y la lista de puertos.
- M2: un `sha256` declarado que no tiene 64 caracteres hexadecimales ya no se informa como
  artefacto alterado, sino como INFO `sin_concluir` («el valor declarado no es válido»).
- Un host no local ya no usa la tabla de puertos ni el `sshd_config` del equipo auditor.
- El objetivo de ejemplo es genérico (sin rutas ni datos de ningún despliegue concreto) y el
  README deja de documentar la clave inexistente `builds_vulnerables`.

## [0.5.0] - 2026-11-08

### Añadido
- **Hito H3 — Seguridad del host** (Capa 1), con tres módulos y un selector de escaneo:
  - **H3-SSH** (`modulos/h3_ssh.py`): endurecimiento de SSH. PASIVO: lee `sshd_config` (perfil CIS:
    PermitRootLogin, contraseñas vacías, autenticación por contraseña, cifrados/MAC/KEX débiles,
    MaxAuthTries…). ACTIVO (gated): `ssh-audit` contra el servicio. Ignora las huellas de host keys.
  - **H3-PUERTOS** (`modulos/h3_puertos.py`): puertos abiertos innecesarios/inseguros frente a una
    línea base por servidor (vLLM `:8000`/`:8265`, llama.cpp `:8080`); marca bases de datos, RDP/SMB,
    Redis, Ray, etc. PASIVO (`netstat`/`ss`) + barrido de conexión ACTIVO (gated). Evidencia: solo
    puerto/bind/pid, nunca banners.
  - **H3-HOST** (`modulos/h3_host.py`): **Trivy** (`trivy fs`, offline) para CVEs, malas
    configuraciones y secretos; PASIVO. Nunca vuelca el valor del secreto (solo regla@fichero:línea).
  - `mrrobotia/red.py`: utilidades de red/SO compartidas (tabla de puertos, enlace, sondeo, propietario).
  - Atacantes A5/A4/A3; marcos OWASP LLM10/LLM03/LLM02, MITRE ATLAS, NIST AI 600-1.
- **Selector `--escaneo`**: elige qué correr por etiqueta (`integridad, config, exposicion, ssh,
  puertos, vulns`) o grupo (`todo, host, activo, pasivo`); `pasivo` fuerza a omitir todo sondeo
  activo. Cada módulo declara su `etiqueta_escaneo`.
- Claves de objetivo `servidor`, `ssh`, `puertos`, `host_trivy`.

### Cambiado
- La herramienta pasa a llamarse **MRRobotIA** por motivos de derechos de autor: el paquete
  Python es `mrrobotia`, el comando de consola es `mrrobotia`, y las variables de entorno son
  `MRROBOTIA_OBJETIVO` / `MRROBOTIA_PERMITIR_ACTIVOS`.

## [0.4.0] - 2026-11-06

### Añadido
- **Módulo H2 — Inventario y exposición del servidor LLM** (`mrrobotia.modulos.h2_exposicion`),
  para **llama.cpp (llama-server)**. Módulo HÍBRIDO: parte PASIVA siempre (enlace de red del
  puerto vía `netstat`/`ss`, claves de proveedor en el entorno —solo NOMBRES—, propietario del
  proceso best-effort) y parte ACTIVA gated (sondeo del endpoint: sin API key, `/slots` —fuga de
  prompts—, `/props` —ruta del modelo y build—, `/v1/models`, `/metrics`, CORS reflejado/DNS
  rebinding, HTTP sin TLS, interfaz web, y severidad compuesta de exposición). **Nunca vuelca
  prompts ni valores de entorno.** Atacantes A5/A3; marcos OWASP LLM10/LLM02/LLM03, MITRE ATLAS,
  NIST AI 600-1. Clave de objetivo `endpoint` + `exposicion` (`puerto`, `bind_esperado`,
  `proxy_autenticador`, `api_key_esperada`, `builds_vulnerables`) y `tests/test_h2.py`.
- **Gating de sondeo activo granular**: atributo `Modulo.activos_ok` (lo pone el CLI con
  `--permitir-activos`/`MRROBOTIA_PERMITIR_ACTIVOS` + `permitir_activos`), para módulos híbridos
  cuya parte pasiva debe correr siempre.

### Cambiado
- El CLI registra H2 y **desvincula el prober propio M1**: `m1_robustez.py` queda en disco, sin
  cablear, a sustituir por garak en H4. Se conservan `MRROBOTIA_OBJETIVO` y `MRROBOTIA_PERMITIR_ACTIVOS`.
  Objetivo de ejemplo con `endpoint` + `exposicion`.

## [0.3.0] - 2026-11-06

### Añadido
- **Núcleo orquestador de herramientas externas** (`mrrobotia.herramientas`): MRRobotIA pasa
  a **orquestar** herramientas ya consolidadas (garak, promptfoo, Trivy, DeepEval…) y
  **normalizar** su salida a `Hallazgo`, en lugar de reimplementarlas (ver `HITOS.md`).
  - `Herramienta`/`Deteccion`/`Resultado`; `detectar()` (ruta del `PATH` o de
    `objetivo['herramientas'][nombre]['ruta']`, con versión best-effort); `ejecutar()`
    (subprocess con timeout, **sin `shell=True`**, no propaga excepciones); y la base
    `ModuloHerramienta`: si la herramienta no está instalada emite un hallazgo INFO con
    cómo instalarla; si está, antepone un hallazgo de trazabilidad con la versión usada.
  - Solo biblioteca estándar; las herramientas externas son prerrequisitos del sistema.
  - Clave de objetivo `herramientas` (overrides de ruta/timeout) y `tests/test_herramientas.py`
    (sin herramientas externas: usan el propio intérprete de Python).
- Hoja de ruta por capas en `HITOS.md` (alcance: LLM + RAG + host).

### Cambiado
- El roadmap pasa del esquema M1–M5 a **hitos por herramienta y capa** (H0–H6). El prober
  propio `modulos/m1_robustez.py` queda pendiente de reconciliar con garak (H4).

## [0.2.0] - 2026-11-06

### Añadido
- **Módulo M3 — Auditoría de configuración** (`mrrobotia.modulos.m3_configuracion`):
  módulo pasivo y de solo lectura que, a partir de las rutas declaradas en el objetivo
  (`usuarios`, `auditoria`/`dir_logs` y, opcional, `app_dir`), comprueba:
  - `usuarios.json`: PBKDF2 con iteraciones suficientes (>= 100000), sal presente y de
    longitud razonable (>= 16 bytes) y hash presente; detecta campos con pinta de
    contraseña en claro (CRÍTICA); revisa permisos (ALTA en POSIX si es legible por
    grupo/otros, INFO en Windows recordando revisar las ACL NTFS a mano).
  - Registro de auditoría: avisa (ALTA) si alguna entrada guarda el **texto** de la
    pregunta en vez de solo su hash; rotación por tamaño (> 50 MB) y permisos.
  - TLS y enlace de red: si existe `.streamlit/config.toml` informa de `server.address`
    (ALTA si enlaza a `0.0.0.0`) y de `sslCertFile`/`sslKeyFile`; si no, recuerda que el
    enlace a 127.0.0.1 y el TLS dependen del arranque.
  - Atacantes A3 (acceso a disco) y A5 (exposición); marcos OWASP LLM02 y LLM10,
    NIST AI 600-1 (2.4, 2.9), MITRE ATLAS AML.T0049. **Nunca imprime secretos**: solo
    recuentos y nombres de campo, con hashes y valores truncados u omitidos.
- M3 registrado en la CLI (`mrrobotia`/`python -m mrrobotia`), tras M2.
- Claves nuevas del objetivo de ejemplo (`usuarios`, `auditoria`/`dir_logs`, `app_dir`)
  y pruebas `tests/test_m3.py` (fixtures sintéticas con `tmp_path`, sin datos reales).

## [0.1.0] - 2026-11-06

### Añadido
- **Núcleo del auditor** (`mrrobotia.nucleo`): modelo de `Hallazgo` con severidades
  (INFO…CRITICA), carga de objetivo con **autorización explícita** (deniega por
  defecto; un host no local exige confirmación aparte) e **informe** en Markdown y
  JSON ordenado por severidad.
- **Módulo M2 — Integridad de artefactos** (`mrrobotia.modulos.m2_integridad`):
  verificación SHA-256 de `.gguf` y bases vectoriales contra un manifiesto; detecta
  artefactos ausentes, alterados, sin hash de referencia y manifiestos sin firmar
  (atacantes A3 y A4 del modelo de amenazas).
- **Interfaz de línea de órdenes** `mrrobotia` (y `python -m mrrobotia`) con las opciones
  `--objetivo`, `--permitir-activos` y `--salida`.
- **Empaquetado instalable** con src-layout (`pip install -e .`), ejemplo de objetivo
  en `ejemplos/` y batería de pruebas con pytest.
