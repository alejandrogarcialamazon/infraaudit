# Changelog

## 1.2.0 — 2026-12-01 (beta)

- Mejora 16: perfiles por host o etiqueta, controles seleccionados y umbrales parciales.
- Resolución determinista, validación previa y políticas efectivas en reportes.
- Mejora 17: excepciones exactas con responsable, motivo y vencimiento con zona horaria.
- Evidencia y severidad conservadas; excepciones vigentes afectan solo el filtro de severidad.
- Esquema 3.1, resumen de excepciones y anotaciones JSON/Markdown/HTML.
- Diff distingue cambios de excepción y evita falsas resoluciones al cambiar políticas.
- Documentación consolidada y pruebas unitarias e integraciones HTTP/SSH en loopback.

## 1.1.0 — 2026-11-16 (beta)

- CPU por delta; evaluación conservadora de sincronización NTP.
- Snapshot Docker por host y consultas inspect limitadas a campos necesarios.
- HTTP/TLS con confianza, redirecciones y umbrales por servicio coherentes.
- DNS tipado A/AAAA/CNAME/MX/TXT sin depender de dig.
- Integraciones DNS y SSH reproducibles además de HTTP/TCP/TLS.
- Políticas de salida, doctor, filtros y dry-run.
- Concurrencia limitada, progreso y cancelación con evidencia parcial.
- Esquema 3.0, identidad de hallazgos, fingerprint de inventario, escritura atómica y diff.
- Locks Linux con versiones y hashes, pruebas del wheel y Docker en CI y checksums de release.

## 1.0.0 — base inicial

CLI y reportes; mejoras de estados, cobertura, confidencialidad, validación y transporte SSH.
