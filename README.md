# InfraAudit

CLI profesional para **auditorías técnicas y health checks** de infraestructura Linux, Docker y servicios de red.

Diseñada para consultoría, DevOps y SRE. Los checks incluidos consultan estado sin ejecutar remediaciones. **Estado: beta**; revisar las [limitaciones y evaluación](docs/review.md) antes de usarla en producción.

[![CI](https://github.com/alejandrogarcialamazon/infraaudit/actions/workflows/ci.yml/badge.svg)](https://github.com/alejandrogarcialamazon/infraaudit/actions/workflows/ci.yml)

## Características

- Inventario YAML con hosts SSH, HTTP/TCP y DNS esperados
- Sistema de **plugins/checks** extensible (`BaseCheck` + `Finding`)
- Checks Linux: hostname, distro, kernel, uptime, CPU, memoria, load, filesystems, inodos, mounts, gateway, DNS, NTP, listening ports, systemd failed
- Checks Docker: versión, containers, health, resources, restart policy, privileged, root, healthchecks, networks, volumes
- Checks de red: DNS, TCP, HTTP/HTTPS, latencia, expiración TLS, issuer, SAN
- Reportes **JSON**, **Markdown** y **HTML**
- Estados de ejecución y cobertura explícita: completado, no evaluable, error y omitido
- Separación entre hallazgos de seguridad, problemas operativos y diagnósticos inconclusos
- Perfiles por host/etiqueta con controles y umbrales específicos
- Excepciones exactas con responsable, motivo y vencimiento, sin eliminar evidencia
- Catálogo SSH cerrado con argumentos validados; auditorías programadas con systemd
- Pruebas contra daemons Docker reales y rootless en CI
- Timeouts, logging, validación Pydantic, variables de entorno
- Empaquetado con `pyproject.toml`, tests (`pytest`), lint (`ruff`), types (`mypy`)

## Instalación rápida

```bash
git clone https://github.com/alejandrogarcialamazon/infraaudit.git
cd infraaudit
python3.12 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
infraaudit version
```

Tras `pip install -e .` el comando `infraaudit` queda disponible de inmediato.

## CLI

```bash
infraaudit validate inventory.yml
infraaudit run inventory.yml
infraaudit run inventory.yml --only docker
infraaudit run inventory.yml --only linux,network -o results.json -f html
infraaudit report results.json --format html
infraaudit list-checks
```

## Inventario (ejemplo)

```yaml
name: prod-audit
hosts:
  - id: web-01
    address: ${WEB_HOST}
    ssh:
      username: ${INFRAAUDIT_SSH_USER}
      private_key: ${INFRAAUDIT_SSH_KEY}
    docker: true

http_services:
  - id: api
    url: https://api.example.com/health
    expected_status: [200]

tcp_services:
  - id: pg
    host: db.example.com
    port: 5432

dns_records:
  - id: api-a
    name: api.example.com
    record_type: A
    expected: ["203.0.113.10"]
```

Ver `examples/inventory.example.yml` y `.env.example`. Las variables deben estar exportadas en el entorno; `.env` no se carga automáticamente. Para SSH, registrar previamente la clave del host en `~/.ssh/known_hosts` tras verificar su fingerprint.

## Modelo Finding

| Campo | Descripción |
| --- | --- |
| `severity` | `INFO` \| `LOW` \| `MEDIUM` \| `HIGH` \| `CRITICAL` |
| `check` | Identificador del check |
| `target` | Host / servicio / recurso |
| `message` | Descripción del hallazgo |
| `recommendation` | Acción sugerida |
| `evidence` | Datos crudos (dict) |

## Arquitectura (resumen)

```text
inventory.yml → AuditEngine → CheckRegistry → Findings → JSON/MD/HTML
                     │
                     ├─ SSH (Linux/Docker checks)
                     └─ Local (DNS/TCP/HTTP/TLS)
```

Documentación detallada:

- [Arquitectura](docs/architecture.md)
- [Crear nuevos checks](docs/creating-checks.md)
- [Instalación y ejecución](docs/installation.md)
- [Manual técnico vigente](docs/manual.md)
- [Manual PDF histórico (versión inicial)](docs/InfraAudit.pdf)
- [Evaluación y límites de la beta](docs/review.md)
- [Mejora 01: estados y cobertura](docs/MEJORA-01-ESTADOS-Y-COBERTURA.md)
- [Mejora 02: seguridad e inconclusos](docs/MEJORA-02-SEGURIDAD-E-INCONCLUSOS.md)
- [Mejora 03: protección de secretos](docs/MEJORA-03-PROTECCION-DE-SECRETOS.md)
- [Mejora 04: validación estricta](docs/MEJORA-04-VALIDACION-ESTRICTA.md)
- [Transporte SSH: plazos y evidencia acotada](docs/MEJORA-02-TRANSPORTE-SSH.md)

## Mejoras 05 a15 (1.1.0 beta)

- [Mejora 05: CPU y sincronización NTP](docs/MEJORA-05-CPU-Y-NTP.md)
- [Mejora 06: Diagnósticos Docker confiables](docs/MEJORA-06-DOCKER.md)
- [Mejora 07: HTTP y TLS coherentes](docs/MEJORA-07-HTTP-TLS.md)
- [Mejora 08: Resolución DNS tipada y acotada](docs/MEJORA-08-DNS.md)
- [Mejora 09: Ampliación de pruebas de integración](docs/MEJORA-09-INTEGRACION.md)
- [Mejora 10: Políticas de salida para automatización](docs/MEJORA-10-POLITICAS-DE-SALIDA.md)
- [Mejora 11: Diagnóstico previo](docs/MEJORA-11-DOCTOR.md)
- [Mejora 12: Filtros y vista previa](docs/MEJORA-12-FILTROS-Y-PLAN.md)
- [Mejora 13: Concurrencia, progreso y cancelación](docs/MEJORA-13-CONCURRENCIA.md)
- [Mejora 14: Reportes trazables y comparación](docs/MEJORA-14-REPORTES-Y-DIFF.md)
- [Mejora 15: Versiones y distribución reproducible](docs/MEJORA-15-DISTRIBUCION.md)

```bash
infraaudit doctor inventory.yml
infraaudit run inventory.yml --tag web --check linux.cpu --dry-run
infraaudit run inventory.yml --workers 4 --fail-on high --summary-json
infraaudit diff previous.json current.json
```

La instalación reproducible usa `pip install --require-hashes -r requirements-dev.lock`
y `pip install --no-deps --no-build-isolation -e .`. Ver CHANGELOG.md y los límites
de plataforma en la mejora15.

## Mejoras 16 y 17 (1.2.0 beta)

[Documentación consolidada: perfiles y excepciones temporales](docs/MEJORAS-16-17-PERFILES-Y-EXCEPCIONES.md).
Incluye precedencias, ejemplos, vencimientos, códigos de salida y compatibilidad.
Ver [inventario de demostración](examples/profiles-exceptions.example.yml) y
[evidencia de validación](docs/VALIDACION-16-17.md).

## Mejoras 18 a 20 (1.3.0 beta)

[Documentación consolidada: comandos SSH, Docker real y programación](docs/MEJORAS-18-20-COMANDOS-DOCKER-PROGRAMACION.md).
Incluye compatibilidad de plugins, pruebas aisladas, generación de unidades systemd,
registros y detección de tareas interrumpidas o antiguas. Ver [validación](docs/VALIDACION-18-20.md).

```bash
infraaudit schedule --help
infraaudit schedule generate inventory.yml --name diaria --on-calendar daily \
  --state-dir "$HOME/.local/state/infraaudit/diaria"
infraaudit schedule status --state-dir "$HOME/.local/state/infraaudit/diaria" \
  --max-age-seconds 90000
```

La generación no activa el timer ni audita los destinos. Revisar las unidades antes
de su activación; mantener el estado de ejecución en un filesystem local privado.

## Docker

```bash
docker compose build
docker compose run --rm infraaudit validate /work/examples/inventory.example.yml
```

## Desarrollo

```bash
pytest
ruff check src tests
mypy src
```

## Principios

1. Checks de diagnóstico sin remediación; catálogo SSH cerrado, sin aislamiento de plugins
2. **Sin secretos en código** — solo env vars / archivos de clave
3. **Extensible** — un check = una clase
4. **Entregable a cliente** — HTML autocontenido y Markdown limpio

## Licencia

MIT — ver [LICENSE](LICENSE).
