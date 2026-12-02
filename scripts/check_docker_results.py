#!/usr/bin/env python3
"""Rechazar falsos verdes de CI por tests Docker omitidos o no seleccionados."""

from __future__ import annotations

import sys
import xml.etree.ElementTree as ET
from pathlib import Path

EXPECTED = {
    "test_real_daemon_all_checks_and_selective_evidence",
    "test_real_cli_daemon_unavailable",
    "test_real_cli_socket_permission_denied",
}


def main(path: Path) -> None:
    cases = list(ET.parse(path).getroot().iter("testcase"))
    if len(cases) != len(EXPECTED) or {c.get("name") for c in cases} != EXPECTED:
        raise SystemExit("CI Docker incompleta: selección inesperada de pruebas")
    if any(c.find(tag) is not None for c in cases for tag in ("skipped", "failure", "error")):
        raise SystemExit("CI Docker inválida: prueba omitida o fallida")
    print("3 pruebas Docker ejecutadas y aprobadas, sin omisiones")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
