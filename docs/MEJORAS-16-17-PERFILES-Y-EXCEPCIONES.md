# Mejoras 16 y 17 — perfiles y excepciones temporales

Versión **1.2.0 beta** · 01/12/2026 · Esquema JSON **3.1**.
Este documento consolida alcance, configuración, comportamiento, compatibilidad
y validación de ambas mejoras. No se ejecutan remediaciones.

## Problema y resultado

Antes todos los hosts utilizaban umbrales globales y la aceptación de un problema
requería omitir controles o tolerar su código de salida. Ahora se pueden elegir
controles y umbrales por función del host, y aceptar temporalmente un hallazgo
concreto sin dejar de comprobarlo ni eliminar la evidencia.

## Mejora 16: perfiles de auditoría

`profiles` define políticas con `description`, `checks` y `thresholds` parciales.
`tag_profiles` asigna una etiqueta a un perfil; `hosts[].profile` permite elegirlo
explícitamente. `hosts[].thresholds` permite ajustes adicionales por host.

Reglas de resolución:

1. Un `profile` explícito del host prevalece sobre sus etiquetas.
2. Sin perfil explícito, se utiliza el único perfil asociado a sus etiquetas.
   Varias etiquetas pueden señalar el mismo perfil. Si señalan perfiles distintos,
   la validación falla; no se elige uno por orden accidental.
3. Sin asignación, se conserva la política global anterior.
4. Los umbrales se combinan en orden **global → perfil → host**. No se modifica
   el inventario compartido, tampoco al ejecutar con varios workers.
5. `checks` ausente conserva todos los controles de host seleccionados; si se
   declara debe contener al menos un ID Linux/Docker conocido. Es una selección
   explícita de controles, no una declaración de cumplimiento de una norma.
6. Los filtros CLI, `skip_checks` y `docker: false` siguen restringiendo la
   ejecución. `--check` no fuerza un control excluido por el perfil.
7. Los controles excluidos aparecen como `skipped`, con motivo, tanto en el plan
   como en los resultados. Si todos quedan omitidos, no se declara cobertura completa.
8. Nombres desconocidos, umbrales desconocidos o incoherentes, valores no finitos
   y asignaciones ambiguas se rechazan antes de conectar. Los umbrales parciales
   de un perfil deben ser válidos combinados con los globales, incluso si el
   perfil todavía no está asignado a un host.

Los perfiles se aplican a **hosts SSH Linux/Docker**. Los servicios HTTP/TCP/DNS
independientes mantienen su configuración y sus umbrales anteriores; no heredan
etiquetas de hosts. Un perfil tampoco agrega nuevos checks de bases de datos o
servicios esperados: selecciona los controles existentes.

Cada `HostResult` registra `profile` y `effective_thresholds`. `--dry-run` agrega
`profile` a las entradas de hosts con perfil; sin perfil conserva el formato previo.
JSON, Markdown y HTML permiten consultar la política utilizada.

## Ejemplo y uso

Inventario completo, sin secretos y con direcciones reservadas para documentación:
[profiles-exceptions.example.yml](../examples/profiles-exceptions.example.yml).
No utilizar sus destinos como inventario real.

```bash
infraaudit validate examples/profiles-exceptions.example.yml
infraaudit run examples/profiles-exceptions.example.yml --dry-run
# Solo tras adaptar el inventario y autorizar los destinos:
infraaudit run inventory.yml --workers 4 --fail-on high --summary-json -f html
```

## Mejora 17: excepciones justificadas con vencimiento

Cada entrada de `exceptions` requiere `id`, `check`, `target`, `owner`, `reason`,
`expires_at` y **exactamente uno** de `rule_id` o `finding_id`.

```yaml
exceptions:
  - id: legacy-agent-root
    check: docker.security
    target: docker-01:legacy-agent
    rule_id: root
    owner: Operaciones
    reason: Migración aprobada a imagen sin root
    expires_at: '2026-12-15T18:00:00-03:00'
```

La coincidencia es exacta y sensible a mayúsculas: `check` y `target` siempre
participan. `rule_id` identifica la regla en ese destino; alternativamente,
`finding_id` debe ser el identificador de 24 caracteres hexadecimales copiado del
JSON. Este último permite aceptar hallazgos de controles que no declaran `rule_id`.
No hay patrones globales ni coincidencia parcial. Para Docker el destino puede
ser `host:contenedor`, no solamente el ID del host.

El responsable y el motivo no pueden estar vacíos. El vencimiento requiere hora
y zona horaria; una fecha sin zona es rechazada. Los IDs y selectores duplicados
se rechazan, así como los checks desconocidos. Si dos selectores distintos
coinciden sobre el mismo hallazgo se conservan ambas anotaciones; alcanza con
una vigente para aceptarlo. Las excepciones no coincidentes se registran para
facilitar su revisión, sin modificar la política de salida.

### Semántica de tiempo y de resultados

- Las excepciones se evalúan **al finalizar la corrida**. Son `active` solamente
  si `finished_at < expires_at`; a la hora exacta del vencimiento son `expired`.
- Un hallazgo conserva ID, severidad, mensaje, evidencia, recomendación y tipo.
  `exceptions` agrega las anotaciones y `excepted` indica si alguna está vigente.
- Una excepción vigente excluye ese hallazgo de la comparación con `--fail-on`.
  Una vencida no lo excluye. No agrega un hallazgo ficticio por vencimiento.
- `assessment=failed`, los totales por severidad y los indicadores de seguridad
  siguen describiendo lo observado, incluso cuando el riesgo está aceptado.
- La cobertura incompleta conserva su código de salida `1` por defecto; una
  cancelación conserva `130`. Las excepciones nunca transforman esos estados en éxito.
- El reporte registra todas las excepciones, incluso vencidas o sin coincidencias,
  con selector, check, destino, responsable, motivo, vencimiento e IDs afectados.
- Regenerar HTML/Markdown desde JSON conserva la instantánea histórica. No vuelve
  a evaluar su vencimiento con la hora actual; una nueva auditoría sí lo hace.

El resumen incorpora `excepted_findings`, `unexcepted_findings`,
`active_exceptions`, `expired_exceptions` y `unmatched_exceptions`.
Los contadores de hallazgos incluyen INFO; no equivalen a problemas pendientes.
La CLI muestra las cantidades aceptadas y vencidas; JSON/Markdown/HTML detallan
las asociaciones y conservan todos los hallazgos.

## Comparación y compatibilidad

El esquema 3.1 agrega campos con valores predeterminados. Los inventarios sin
perfiles ni excepciones mantienen su comportamiento. Los reportes anteriores
siguen siendo legibles; no se reescriben sus versiones de esquema originales.
Consumidores externos con esquemas cerrados deben incorporar los campos nuevos.

`diff` agrega `exception_changed`. Una aceptación o su vencimiento no hace que un
hallazgo desaparezca: permanece en `persistent`. Si cambian el perfil o los
umbrales efectivos de un host, los hallazgos ausentes se marcan `not_comparable`
en lugar de afirmar que fueron resueltos. Los reportes antiguos sin metadatos de
política también se tratan conservadoramente al compararlos con los nuevos.

## Validación

Pruebas dedicadas: `tests/test_profiles_exceptions.py`, más integraciones en
`tests/integration/test_loopback.py` y `tests/integration/test_dns_ssh.py`.

Se verifican precedencias, conflictos, configuración inválida, aislamiento entre
hosts con workers concurrentes, filtros y ausencia de conexiones cuando todo se
omite. Se ejecuta el check real de memoria con evidencia controlada bajo dos
políticas diferentes. Para excepciones se comprueban coincidencias exactas,
límites temporales, equivalencia de zonas horarias, conservación de evidencia,
códigos de salida, serialización, escape HTML, comparación y lectura anterior.

La integración usa HTTP y SSH reales en loopback: HTTP 500 conserva su evidencia
con excepción vigente/vencida; el servidor SSH Paramiko valida un perfil asignado
por etiqueta y una excepción de seguridad sobre un contenedor concreto. El CLI
escribe JSON y HTML y regenera Markdown. El protocolo Docker remoto es simulado;
estas pruebas no certifican un daemon Docker real.

No se necesita acceso al host 192.168.89.89 para validar estas políticas; no se
ha auditado ni modificado infraestructura remota como parte de esta entrega.
Los resultados finales y comandos se registran en
[VALIDACION-16-17.md](VALIDACION-16-17.md).
