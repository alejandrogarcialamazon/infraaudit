# Validación — mejoras 16 y 17

Fecha: 01/12/2026. Versión: 1.2.0 beta. Esquema: 3.1.
Entorno local: Linux, CPython 3.14.4.

## Resultados

| Verificación | Resultado |
| --- | --- |
| Suite completa con integración habilitada | 290 passed, sin omisiones |
| Pruebas unitarias | 279; incluyen 41 nuevas de perfiles/excepciones |
| Integraciones | 11; incluyen 4 nuevas HTTP/SSH con excepción vigente/vencida |
| Ruff sobre src y tests | Sin errores |
| Mypy sobre src | Sin errores, 28 archivos |
| Construcción sdist y wheel sin aislamiento | Correcta, versión 1.2.0 |
| Validación del inventario público de perfiles | Correcta, sin conectar |
| Plan dry-run del inventario público | Correcto, sin conectar |
| Wheel instalado con dependencias fijadas y hashes en venv temporal limpio | Correcto |
| CLI instalada: version, validate y dry-run | Correcto; plan idéntico al de desarrollo |
| git diff --check | Sin errores |

## Comandos reproducibles

```bash
python -m pytest --run-integration
ruff check src tests
mypy src
python -m build --no-isolation
infraaudit validate examples/profiles-exceptions.example.yml
infraaudit run examples/profiles-exceptions.example.yml --dry-run
```

Para verificar distribución, crear un venv temporal nuevo, instalar
`requirements-runtime.lock` con `pip install --require-hashes`, instalar el wheel
con `pip install --no-deps` y repetir los tres comandos CLI de versión,
validación y plan. No se agrega ninguna dependencia nueva en esta entrega.

## Alcance de la evidencia

Las pruebas verifican precedencia global/perfil/host, etiquetas ambiguas,
configuración inválida, selección y omisión de controles, ejecución concurrente
sin contaminación de umbrales, identificadores exactos, vencimientos con zona
horaria y sus límites, conservación de evidencia y severidad, cobertura y
cancelación, round-trip JSON, reportes y comparación conservadora.

Las integraciones abren servicios efímeros solamente en loopback. HTTP devuelve
500 y el CLI genera JSON/HTML y regenera Markdown. SSH utiliza Paramiko real,
clave de host verificada y respuestas Docker controladas para comprobar perfil
por etiqueta y aceptación temporal de un hallazgo de seguridad concreto.

No se utilizó el host 192.168.89.89 ni se modificó infraestructura remota.
Las pruebas del protocolo Docker no equivalen a probar un daemon Docker real.
La matriz Python 3.12/3.13/3.14 y la imagen Docker se verifican además mediante el
workflow CI al publicar; los resultados locales anteriores no sustituyen esa matriz.

Contrato, configuración y límites:
[documentación consolidada](MEJORAS-16-17-PERFILES-Y-EXCEPCIONES.md).
