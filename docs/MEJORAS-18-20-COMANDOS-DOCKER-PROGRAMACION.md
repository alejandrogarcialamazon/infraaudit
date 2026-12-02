# Mejoras 18, 19 y 20 — comandos, Docker real y programación

Versión **1.3.0 beta** · 02/12/2026. El esquema de reportes permanece en **3.1**.
Este documento consolida alcance, configuración, operación, compatibilidad y
límites de las tres mejoras. Las auditorías continúan siendo de diagnóstico;
no se añaden remediaciones de infraestructura.

## 18. Catálogo explícito de operaciones SSH

La lista parcial de cadenas prohibidas se reemplaza por un catálogo cerrado en
`infraaudit.commands`. Los checks Linux/Docker y `doctor --probe` utilizan ese
catálogo. `SSHClient.run` y `CheckContext.command` rechazan comandos desconocidos
antes de enviarlos al servidor, incluyendo variantes con redirecciones, comandos
concatenados, sustituciones, prefijos de entorno o lecturas de archivos arbitrarios.

La API recomendada para un plugin de confianza es:

```python
from infraaudit.commands import AuditCommand

result = ctx.command(AuditCommand("linux.hostname"))
result = ctx.command(AuditCommand("docker.security_inspect", ("abcdef123456",)))
```

Las operaciones fijas no reciben argumentos. La única operación dinámica,
`docker.security_inspect`, acepta una tupla de entre 1 y 4096 identificadores
hexadecimales de 12 a 64 caracteres. Su plantilla extrae únicamente los campos
necesarios de nombre, usuario, modo de healthcheck, privileged, restart y salud.
No se permiten nombres, opciones, rutas, plantillas personalizadas ni IDs con
metacaracteres. Se conserva el límite SSH de captura y el plazo total por comando;
un comando excesivo para el servidor puede seguir siendo no evaluable.

Operaciones disponibles:

- `probe`.
- `linux.hostname`, `linux.distribution`, `linux.kernel`, `linux.uptime`, `linux.cpu`,
  `linux.cores`, `linux.memory`, `linux.load`, `linux.filesystems`, `linux.inodes`,
  `linux.mounts`, `linux.gateway`, `linux.dns`, `linux.ntp_timedate`,
  `linux.ntp_chrony`, `linux.listening_ports`, `linux.systemd_failed`.
- `docker.version`, `docker.containers`, `docker.containers_plain`,
  `docker.running_ids`, `docker.resources`, `docker.networks`, `docker.volumes`,
  y la operación dinámica `docker.security_inspect`.

Las cadenas antiguas siguen admitidas **solo si coinciden exactamente** con una
operación catalogada o con un inspect canónico válido. Esto preserva los checks
incluidos y el texto remoto, pero restringe deliberadamente plugins que antes
enviaban comandos arbitrarios. Para extender el catálogo se requiere modificar
el código auditado y añadir pruebas de argumentos y efectos; no existe un flag
que desactive su validación. Los comandos compuestos de compatibilidad son
plantillas fijas revisadas, no un intérprete para cadenas proporcionadas por usuarios.

### Permisos y frontera de confianza

Preferir una cuenta SSH dedicada, autenticación por clave, host keys verificadas
y permisos mínimos para los datos consultados. No habilitar `sudo` genérico por
comodidad. El acceso al socket Docker puede conceder capacidades muy amplias;
el catálogo del cliente no reduce los privilegios que ya tiene la cuenta remota.

Un plugin Python es código de confianza: puede importar otras bibliotecas o abrir
conexiones por su cuenta. Este catálogo protege el transporte oficial, **no es
un sandbox de plugins ni una restricción del login SSH**. Los ejecutables y PATH
del destino también forman parte del entorno de confianza. El acceso mínimo
se debe aplicar además en el servidor.

## 19. Integración con Docker real

Se añade `tests/integration/test_docker_real.py`, separada de las pruebas anteriores
de protocolo simulado y de la imagen de InfraAudit. Los tests crean exclusivamente
recursos temporales propios en un daemon desechable: contenedores healthy,
unhealthy, privileged y detenido con error, una red y un volumen.

Se ejecutan los seis checks Docker reales mediante la CLI Docker y los mismos
comandos catalogados, sin shell. Se verifican severidades, destinos, healthchecks,
recursos, redes, volúmenes y que una variable sensible de prueba no aparezca en
la salida selectiva ni en los reportes. La suite comprueba además errores reales
de la CLI: socket inexistente y socket Unix sin permisos. Este último valida el
rechazo del sistema operativo, no un plugin de autorización del daemon.

La matriz CI declara Docker **27.5.1**, **28.0.4** y **28.0.4 rootless**. Son versiones
de compatibilidad de prueba; la matriz no certifica todas las versiones ni es
una recomendación de despliegue. En rootless se verifica que el daemon informa
ese modo. `privileged` sigue describiendo la configuración solicitada al daemon;
no equivale a afirmar privilegios root sobre el host físico en ese modo.

La preparación y limpieza de recursos pertenece al fixture de pruebas; la
herramienta de auditoría continúa realizando únicamente consultas. La limpieza
utiliza nombres propios con identificador aleatorio, nunca `prune` ni búsquedas
para eliminar recursos ajenos. El daemon de prueba debe empezar sin contenedores.

### Ejecución explícita

```bash
# SOLO contra un daemon Docker aislado y desechable, como usuario no root:
export INFRAAUDIT_DOCKER_TEST_ISOLATED=1
pytest --run-docker -m docker -s
```

El flag `--run-docker` y la confirmación del entorno son necesarios. Sin el flag,
los tres tests se omiten. En CI un control JUnit exige los tres resultados
aprobados y rechaza omisiones o una selección incompleta. No ejecutar contra Docker de producción. El workflow
usa daemons Docker-in-Docker en runners efímeros; el endpoint sin TLS se limita
al entorno de prueba y no debe copiarse como configuración de producción.
El job rootless prepara namespaces no privilegiados en su runner efímero antes
de arrancar el daemon, y publica su puerto únicamente en loopback. Ese ajuste
no se ejecuta en la estación del operador ni en hosts auditados.

Referencias de implementación: [imagen oficial Docker](https://hub.docker.com/_/docker),
[protección del daemon](https://docs.docker.com/engine/security/protect-access/).

## 20. Auditorías programadas con evidencia de ejecución

Se incorpora el grupo CLI `infraaudit schedule` para Linux:

| Comando | Función |
| --- | --- |
| `generate` | Crear `.service` y `.timer` revisables, sin activarlos ni conectar |
| `run` | Ejecutar una auditoría con bloqueo, reporte y registro de inicio y fin |
| `status` | Consultar último resultado, interrupciones y antigüedad máxima |

### Preparación y generación

Utilizar una instalación persistente en un venv y un inventario privado con
credenciales externas. `generate` comprueba que el inventario existe; no carga
credenciales ni lo conecta. Validar su contenido con `infraaudit validate` en
un entorno que disponga de las variables necesarias.

```bash
infraaudit validate /ruta/privada/inventory.yml
infraaudit schedule generate /ruta/privada/inventory.yml \
  --name diaria \
  --on-calendar '*-*-* 11:00:00 America/Argentina/Buenos_Aires' \
  --directory "$HOME/.config/systemd/user" \
  --state-dir "$HOME/.local/state/infraaudit/diaria" \
  --fail-on high --workers 4
```

El directorio de salida predeterminado es `out/systemd`, sin instalación. El
nombre debe ser alfanumérico con guiones/guiones bajos, hasta 64 caracteres.
El calendario se valida con `systemd-analyze calendar`; la generación requiere
esa utilidad. Las unidades existentes se rechazan para evitar reemplazos
accidentales. Los argumentos y rutas se escapan para systemd, incluidos `%`,
`$`, comillas y espacios; no se utiliza un shell para arrancar la auditoría.

Las unidades conservan el intérprete del venv y el directorio de trabajo desde
el que se generaron, para mantener la resolución de rutas relativas. Si se mueve
el venv o ese directorio, revisar y regenerar las unidades. Preferir rutas
absolutas para claves y archivos de confianza.

Para variables privadas puede indicarse `--environment-file /ruta/privada/audit.env`.
El archivo debe existir y ser legible por el usuario del servicio; protegerlo
con permisos `0600`. Las unidades contienen su ruta, no copian su contenido.
`.env` sigue sin cargarse automáticamente y systemd no reproduce todas las
variables ni el agente SSH de una terminal interactiva.

### Activación y comprobación por el operador

Después de revisar las unidades y confirmar los destinos:

```bash
systemd-analyze --user verify \
  "$HOME/.config/systemd/user/infraaudit-diaria.service" \
  "$HOME/.config/systemd/user/infraaudit-diaria.timer"
systemctl --user daemon-reload
systemctl --user enable --now infraaudit-diaria.timer
systemctl --user list-timers infraaudit-diaria.timer
# Para comprobar ahora una ejecución real sobre destinos autorizados:
systemctl --user start infraaudit-diaria.service
journalctl --user -u infraaudit-diaria.service
infraaudit schedule status \
  --state-dir "$HOME/.local/state/infraaudit/diaria" --max-age-seconds 90000
```

`generate` nunca ejecuta esos comandos ni habilita servicios por su cuenta.
Para desactivar: `systemctl --user disable --now infraaudit-diaria.timer`.
La ejecución con el usuario desconectado requiere que su gestor systemd siga
activo; la configuración de permanencia de sesión corresponde al administrador.

El timer usa `Persistent=true`, para recuperar una activación perdida al volver
el gestor, y `AccuracySec=1s`. No garantiza una cola por cada horario perdido ni
la hora exacta si el equipo está apagado, suspendido o sin sesión activa. El
servicio `oneshot` tiene un límite de una hora, ajustable con `--timeout-seconds`,
manda SIGINT al detenerse y dispone de 30 segundos antes de la terminación forzada.

### Estado, exclusión y códigos de salida

Cada tarea debe disponer de su propio `--state-dir` en un filesystem **local**,
privado y persistente. No usarlo como bloqueo distribuido ni compartirlo entre
máquinas. Un `flock` no bloqueante impide dos ejecuciones sobre el mismo estado;
una segunda devuelve `75`, registra `overlap_rejected` y no reemplaza el resultado
activo. systemd también evita arrancar otra instancia del mismo servicio activo.

Los archivos nuevos usan permisos `0600` y los directorios nuevos `0700`:

```text
state-dir/
  job.lock
  latest.json
  events.jsonl
  runs/<run_id>/run.json
  runs/<run_id>/results.json
```

Los JSON de estado y reportes se reemplazan atómicamente. El diario agrega eventos
`started` y `finished` con fecha UTC e identidad de corrida. Un fallo operativo
registra su tipo, sin copiar mensajes de excepción arbitrarios que puedan
contener secretos. El reporte sigue protegido por la redacción existente.
No se añade retención automática ni envío de notificaciones en esta entrega.

| Estado observado | Resultado |
| --- | --- |
| `never_run` | No existe evidencia de una ejecución |
| `running` | Hay un proceso que conserva el bloqueo |
| `succeeded` | Auditoría terminada y aceptada por su política |
| `policy_failed` | Hallazgos que superan `--fail-on`; salida 2 |
| `incomplete` | Cobertura incompleta rechazada; salida 1 |
| `error` | Error operativo, de configuración o de persistencia; salida 1 |
| `cancelled` | Cancelación registrada; salida 130 |
| `interrupted` | Había un inicio sin cierre y ya no existe el bloqueo |

`status` devuelve 0 solo para un último éxito que cumpla la antigüedad solicitada;
el resto devuelve 1. `--max-age-seconds` es necesario para detectar que un éxito
antiguo ya no prueba una ejecución reciente. Sin él se informa el último resultado,
pero no se detectan horarios perdidos por antigüedad. La fecha de referencia es
el fin de corrida, o el inicio cuando no hay fin. El estado observado no altera
la evidencia histórica guardada.

Una caída abrupta o corte de energía puede dejar una corrida en `running` en el
archivo; `status` la muestra como `interrupted` al comprobar que el bloqueo quedó
libre. Si no se puede persistir el registro, la ejecución devuelve error en lugar
de afirmar que se registró un éxito. Un reporte inexistente tras un fallo no debe
interpretarse como ausencia de problemas.

Referencias: [servicios systemd](https://www.freedesktop.org/software/systemd/man/latest/systemd.service.html)
y [timers systemd](https://www.freedesktop.org/software/systemd/man/latest/systemd.timer.html).

## Compatibilidad y validación

Los inventarios, perfiles y excepciones existentes conservan su contrato. No se
agregan dependencias Python. La restricción de comandos requiere revisar plugins
personalizados; la programación se limita a Linux con systemd y no está
implementada en Windows. El uso ordinario de auditorías no requiere systemd.

Las pruebas cubren rechazo de comandos y argumentos, todos los elementos del
catálogo, conservación de streaming/timeouts, registros y permisos, solapamiento,
caída de procesos, estados antiguos, fallos al guardar reportes y validación real
de unidades con `systemd-analyze verify`. La integración HTTP ejecuta `schedule run`
y `status` completos, tanto con éxito como con hallazgos que incumplen la política.

Ver [resultados y evidencia de validación](VALIDACION-18-20.md).
No se activaron timers de auditoría ni se modificó infraestructura de producción.
