# Validación de mejoras 18, 19 y 20

Fecha: 02/12/2026. Versión 1.3.0 beta. Linux, CPython 3.14.4.

## Verificación local

- Ruff: sin errores en src y tests.
- Mypy: sin errores en 31 archivos de código.
- `pytest --run-integration`: **376 passed, 3 skipped**.
- Se mantienen las 290 pruebas previas y se incorporan 84 unitarias y dos
  integraciones HTTP del programador.
- Las tres omisiones son los tests Docker que requieren `--run-docker`: este
  equipo no tiene Docker instalado. Su ejecución real corresponde a la matriz CI.
- Wheel instalado y probado en un venv limpio: CLI y generación de unidades pasivas correctas.
- Build sdist/wheel 1.3.0 correcto con `python -m build --no-isolation`.
- Las unidades generadas se validan con `systemd-analyze verify --user`, incluyendo
  rutas con espacios, comillas y caracteres que systemd podría expandir.
- Se comprueba exclusión mutua entre procesos y liberación del bloqueo tras matar
  un proceso de prueba; el estado se observa como interrumpido, nunca como éxito.

## Verificación Docker real en CI

El workflow `.github/workflows/ci.yml` añade tres variantes independientes de
Docker-in-Docker: 27.5.1, 28.0.4 y 28.0.4 rootless. Cada una ejecuta los tres tests
con `pytest --run-docker -m docker -s`. Los logs imprimen versión y modo del daemon
para dejar evidencia del entorno. CI exige además un reporte JUnit con exactamente
los tres tests aprobados, sin omisiones, mediante `scripts/check_docker_results.py`.
El resultado definitivo se verificará al
publicar esta entrega; este documento distingue la evidencia local ya obtenida
de la verificación remota.

Las pruebas de daemon incluyen los seis checks, contenedores con salud correcta
e incorrecta, privileged, un contenedor detenido con error, red y volumen, y
protección de evidencia selectiva. Los otros dos tests validan el diagnóstico de
socket inexistente y permiso Unix denegado usando la CLI Docker real.

## Reproducción

```bash
ruff check src tests
mypy src
pytest --run-integration
python -m build --no-isolation
# Solo en daemon dedicado y desechable, con CLI Docker y usuario no root:
INFRAAUDIT_DOCKER_TEST_ISOLATED=1 pytest --run-docker -m docker -s
```

Las auditorías del programador se prueban con HTTP efímero en loopback. No se
utilizó 192.168.89.89 ni se activó una tarea real de auditoría en este equipo.
La matriz no certifica versiones Docker distintas de las ensayadas.

[Documentación consolidada](MEJORAS-18-20-COMANDOS-DOCKER-PROGRAMACION.md).
