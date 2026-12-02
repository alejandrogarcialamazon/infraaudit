# InfraAudit — Manual técnico

**Versión 1.3.0 beta** · Auditorías read-only de infraestructura Linux, Docker y red

---

## 1. Introducción

InfraAudit es una herramienta CLI reutilizable para realizar auditorías técnicas y
health checks de infraestructura. Está orientada a equipos de consultoría, DevOps y SRE
que necesitan evidencia reproducible, hallazgos priorizados por severidad y reportes
entregables al cliente.

La herramienta **no ejecuta acciones destructivas ni de remediación**. Su alcance es
exclusivamente de lectura y diagnóstico.

## 2. Objetivos

- Inventariar y evaluar hosts Linux de forma remota vía SSH
- Auditar runtime Docker (estado, seguridad, recursos)
- Validar servicios de red (DNS, TCP, HTTP/TLS) desde la estación del auditor
- Producir hallazgos estructurados (`Finding`) con evidencia y recomendaciones
- Exportar resultados a JSON, Markdown y HTML

## 3. Arquitectura

Componentes principales:

1. **CLI (Typer)** — `validate`, `run`, `report`, `list-checks`
2. **Config** — inventario YAML + expansión de variables de entorno + Pydantic
3. **Engine** — orquesta checks por categoría y host
4. **SSH Client** — Paramiko con timeouts y bloqueo de comandos peligrosos
5. **Check plugins** — subclases de `BaseCheck` registradas en `CheckRegistry`
6. **Reporting** — JSON / Markdown / HTML

Flujo:

```
Inventario YAML
    → Validación
    → Conexión SSH por host (linux/docker)
    → Checks de red locales
    → Agregación AuditReport
    → Exporters
```

## 4. Modelo de datos

### Severidades

| Severidad | Uso típico |
| --- | --- |
| INFO | Inventario / estado saludable |
| LOW | Mejora recomendada |
| MEDIUM | Riesgo moderado o degradación |
| HIGH | Problema importante a remediar pronto |
| CRITICAL | Riesgo inmediato o indisponibilidad |

### Finding

Cada check produce cero o más hallazgos con: `severity`, `check`, `target`,
`message`, `recommendation`, `evidence`.

## 5. Checks incluidos

### Linux

hostname, distribution, kernel, uptime, CPU, memory, load average, filesystems,
inode usage, mounts, gateway, DNS resolvers, NTP, listening ports, systemd failed units.

### Docker

version, containers (running/stopped/health), resource usage, restart policy,
privileged containers, containers as root, healthchecks, networks, volumes.

### Network

DNS records, TCP port connectivity, HTTP/HTTPS status + latency, TLS expiry,
issuer, SAN.

## 6. Inventario YAML

El inventario declara hosts, servicios HTTP/TCP, registros DNS y umbrales.
Las credenciales se inyectan con `${VAR}` o `${VAR:-default}`.

Nunca incluir passwords en claro en repositorios.

## 7. Uso de la CLI

```bash
pip install -e .
infraaudit validate examples/inventory.example.yml
infraaudit run examples/inventory.example.yml --only network -o results.json
infraaudit report results.json --format html -o report.html
```

Filtros:

- `--only linux|docker|network`
- `skip_checks` por host en el YAML

## 8. Extensión

1. Crear clase que herede `BaseCheck`
2. Implementar `execute(ctx) -> list[Finding]`
3. Registrar en `ALL_LINUX_CHECKS` / `ALL_DOCKER_CHECKS` / `ALL_NETWORK_CHECKS`
4. Añadir tests con SSH fake / monkeypatch

## 9. Seguridad operativa

- Preferir autenticación por clave + agent
- Verificar fingerprints y registrar hosts en `known_hosts`; SSH rechaza claves desconocidas
- Limitar el usuario SSH a permisos de lectura necesarios (`sudo` sin password solo si es imprescindible y acotado)
- Extender el catálogo `commands.py` con revisión y pruebas al añadir operaciones remotas
- Conservar `results.json` como evidencia de auditoría

## 10. Empaquetado y calidad

- Python 3.12+
- `pytest` para unit tests
- `ruff` para lint
- `mypy` para tipos
- `Dockerfile` + `docker-compose.yml` para ejecución reproducible

## 11. Limitaciones conocidas

- DNS A/AAAA/CNAME/MX/TXT usa dnspython; no valida DNSSEC
- CPU usa dos muestras de `/proc/stat`; el resultado corresponde a ese intervalo
- No reemplaza un vulnerability scanner ni un CSPM cloud
- Ver [review.md](review.md) para la evaluación y límites de la beta

## 12. Licencia

MIT.

## 13. Estados de ejecución y cobertura

Los reportes distinguen `completed`, `not_evaluated`, `error` y `skipped`.
Una comprobación completada puede detectar hallazgos graves. El porcentaje de
cobertura mide checks completados sobre seleccionados, excluyendo omisiones
explícitas. Una auditoría sin trabajo o con checks no evaluables es incompleta
y la CLI devuelve 1 tras guardar evidencia. Ver
[mejora 01](MEJORA-01-ESTADOS-Y-COBERTURA.md) para compatibilidad y pruebas.

## 14. Seguridad y comprobaciones inconclusas

`assessment` separa diagnóstico aprobado, fallo confirmado y resultado inconcluso.
`Finding.kind` distingue seguridad, operación y hallazgos históricos sin clasificar.
Los errores del auditor no generan vulnerabilidades HIGH/CRITICAL. La evidencia
parcial confirmada se conserva incluso si falta completar otra comprobación. Ver
[mejora 02](MEJORA-02-SEGURIDAD-E-INCONCLUSOS.md) para semántica, reportes y pruebas.

## 15. Configuración segura y transporte SSH

Las mejoras03 y04 protegen credenciales en errores/reportes y validan el esquema
del inventario antes de conectar. SSH utiliza un plazo total por comando y un
límite combinado de captura stdout/stderr mediante max_output_bytes. Una salida
truncada o timeout produce diagnóstico inconcluso. Ver los documentos específicos
MEJORA-03-PROTECCION-DE-SECRETOS.md, MEJORA-04-VALIDACION-ESTRICTA.md y
MEJORA-02-TRANSPORTE-SSH.md.

## 16. Mejoras 05 a 15 — versión 1.1.0

Los documentos MEJORA-05 a MEJORA-15 describen CPU/NTP, Docker, HTTP/TLS, DNS,
integraciones, políticas, doctor, filtros, concurrencia, reportes y distribución.
Consultar VALIDACION-05-15.md para pruebas y límites. Comandos nuevos:

```bash
infraaudit doctor inventory.yml
infraaudit run inventory.yml --check linux.cpu --dry-run
infraaudit run inventory.yml --workers 4 --fail-on high --summary-json
infraaudit diff previous.json current.json
```

Los filtros --host/--tag se aplican a destinos SSH y excluyen servicios de red
independientes. CTRL+C guarda evidencia parcial y devuelve130. --incomplete allow
acepta cobertura parcial explícitamente; nunca convierte una cancelación en éxito.

## 17. Perfiles y excepciones — versión 1.2.0

Ver la [documentación consolidada de mejoras 16 y 17](MEJORAS-16-17-PERFILES-Y-EXCEPCIONES.md)
para asignación por host/etiqueta, precedencia de umbrales, excepciones exactas con
vencimiento y comportamiento de reportes y códigos de salida. El esquema JSON
es 3.1; se mantiene la lectura de reportes anteriores.

## 18. Catálogo SSH, Docker real y programación — versión 1.3.0

Ver la [documentación consolidada de mejoras 18 a 20](MEJORAS-18-20-COMANDOS-DOCKER-PROGRAMACION.md)
para la API de comandos admitidos, la matriz Docker y las operaciones
`infraaudit schedule generate`, `run` y `status`. Generar unidades no las activa;
los registros y el bloqueo deben alojarse en un filesystem local privado.
