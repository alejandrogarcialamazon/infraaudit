# Evaluación vigente de InfraAudit — 02/12/2026

Versión 1.3.0 beta. La arquitectura separa configuración, transporte, checks,
motor y reportes. Las mejoras05 a15 del informe original están implementadas;
cada una dispone de su documento MEJORA-XX y de evidencia de validación en
[VALIDACION-05-15.md](VALIDACION-05-15.md).

Se incorporan mediciones CPU por intervalo, NTP conservador, consultas Docker
selectivas, DNS tipado, confianza y redirecciones HTTP/TLS, políticas de salida,
preflight, filtros/plan, concurrencia y cancelación, reportes atómicos comparables
y dependencias fijadas con hashes. Se conservan los estados independientes de
salud/ejecución y las medidas de confidencialidad previas.

Las mejoras 16 y 17 incorporan perfiles por host/etiqueta y excepciones temporales
sin eliminar evidencia. Ver [documentación consolidada](MEJORAS-16-17-PERFILES-Y-EXCEPCIONES.md)
y [validación](VALIDACION-16-17.md).

Las mejoras 18 a 20 añaden catálogo SSH, integración Docker real y programación
con registro verificable. Ver [documentación consolidada](MEJORAS-18-20-COMANDOS-DOCKER-PROGRAMACION.md)
y [validación](VALIDACION-18-20.md).

## Límites pendientes

- El catálogo SSH restringe el transporte oficial; no es un sandbox de plugins.
  Usar permisos mínimos y destinos autorizados; no hay remediaciones.
- El timeout SSH limita la espera local y puede dejar el proceso remoto en curso.
  La cancelación es cooperativa y espera operaciones activas con sus timeouts.
- CI incorpora daemons Docker reales 27.5.1, 28.0.4 y 28.0.4 rootless, además del
  protocolo controlado y la imagen. No se certifican otras versiones.
- La programación requiere Linux/systemd y estado local privado. Generar unidades
  no las activa. Revisar status con max-age para detectar ejecuciones atrasadas.
- Reportes con identidades históricas ambiguas no pueden compararse de forma
  fiable y se rechazan; los archivos anteriores siguen siendo legibles.
- La redacción no anonimiza toda la evidencia. Datos arbitrarios que no estén
  identificados como secretos pueden requerir revisión antes de compartirlos.
- Los locks se orientan a Linux CPython3.12-3.14. Otros sistemas necesitan su
  validación. Los plugins deben respetar el contrato de datos y ser seguros para
  ejecución concurrente entre hosts.
- No se carga .env automáticamente ni se incluye un scanner de vulnerabilidades,
  remediación, validación DNSSEC o una política de publicación PyPI automática.

## Compatibilidad

El esquema JSON nuevo es 3.1 e incluye fingerprint e identidad de hallazgos.
Las opciones anteriores y los reportes legacy se conservan. Cambian deliberadamente
los diagnósticos basados antes en datos acumulados o ambiguos; revisar las reglas
y cobertura al comparar contra auditorías previas. Ver CHANGELOG.md.
