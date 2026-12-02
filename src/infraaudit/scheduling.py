"""Ejecuciones programadas locales con exclusión mutua y evidencia persistente."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import uuid
from collections.abc import Generator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from infraaudit import __version__
from infraaudit.engine import AuditEngine
from infraaudit.policy import exit_code
from infraaudit.reporting import write_report


class JobAlreadyRunningError(RuntimeError):
    """Otro proceso conserva el bloqueo de esta tarea."""


def _prepare(directory: Path) -> None:
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)


@contextmanager
def job_lock(directory: Path) -> Generator[None]:
    """flock local al sistema operativo; no utilizar como bloqueo distribuido."""
    if sys.platform != "linux":
        raise ValueError("La programación requiere Linux")
    import fcntl

    _prepare(directory)
    fd = os.open(directory / "job.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise JobAlreadyRunningError("Ya hay una auditoría activa para este estado") from exc
        yield
    finally:
        os.close(fd)


def _atomic_text(path: Path, text: str) -> None:
    _prepare(path.parent)
    fd, temporary = tempfile.mkstemp(prefix="." + path.name, dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def _json(path: Path, value: dict[str, Any]) -> None:
    _atomic_text(path, json.dumps(value, ensure_ascii=False, indent=2) + "\n")


def _event(directory: Path, value: dict[str, Any]) -> None:
    # O_APPEND, un solo registro pequeño por write; no contiene inventario ni secretos.
    payload = (json.dumps(value, ensure_ascii=False) + "\n").encode()
    fd = os.open(
        directory / "events.jsonl", os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600
    )
    try:
        if os.write(fd, payload) != len(payload):
            raise OSError("Registro de ejecución incompleto")
        os.fsync(fd)
    finally:
        os.close(fd)


def run_job(
    inventory: Path,
    state_dir: Path,
    *,
    fail_on: str = "critical",
    incomplete: str = "fail",
    workers: int = 1,
) -> int:
    """Ejecutar y registrar el resultado; 75 rechaza solapamientos sin reemplazar latest."""
    if fail_on not in {"info", "low", "medium", "high", "critical", "none"}:
        raise ValueError("fail_on inválido")
    if incomplete not in {"fail", "allow"} or not 1 <= workers <= 32:
        raise ValueError("Opciones de ejecución inválidas")
    state_dir = state_dir.expanduser().absolute()
    try:
        with job_lock(state_dir):
            return _run_locked(inventory, state_dir, fail_on, incomplete, workers)
    except JobAlreadyRunningError:
        _event(
            state_dir,
            {"event": "overlap_rejected", "at": datetime.now(UTC).isoformat(), "exit_code": 75},
        )
        return 75


def _run_locked(
    inventory: Path, state_dir: Path, fail_on: str, incomplete: str, workers: int
) -> int:
    identity = uuid.uuid4().hex
    run_dir = state_dir / "runs" / identity
    _prepare(run_dir)
    state: dict[str, Any] = {
        "schema_version": "1.0",
        "run_id": identity,
        "pid": os.getpid(),
        "tool_version": __version__,
        "status": "running",
        "started_at": datetime.now(UTC).isoformat(),
        "finished_at": None,
        "exit_code": None,
        "report_path": str(run_dir / "results.json"),
    }
    try:
        _json(run_dir / "run.json", state)
        _json(state_dir / "latest.json", state)
        _event(state_dir, {"event": "started", "run_id": identity, "at": state["started_at"]})
        report = AuditEngine.from_path(inventory, workers=workers).run(str(inventory))
        write_report(report, run_dir / "results.json", "json")
        code = exit_code(report, fail_on, incomplete)
        state["summary"] = report.summary()
        state["status"] = (
            "cancelled"
            if code == 130
            else "succeeded"
            if code == 0
            else "policy_failed"
            if code == 2
            else "incomplete"
        )
    except KeyboardInterrupt:
        code = 130
        state["status"] = "cancelled"
    except Exception as exc:
        code = 1
        state["status"] = "error"
        # No persistir mensajes arbitrarios que puedan contener secretos.
        state["error_type"] = type(exc).__name__
    state["exit_code"] = code
    state["finished_at"] = datetime.now(UTC).isoformat()
    _json(run_dir / "run.json", state)
    _json(state_dir / "latest.json", state)
    _event(
        state_dir,
        {
            "event": "finished",
            "run_id": identity,
            "at": state["finished_at"],
            "status": state["status"],
            "exit_code": code,
        },
    )
    return code


def job_status(state_dir: Path, max_age_seconds: int | None = None) -> dict[str, Any]:
    """Detectar último inicio sin fin y antigüedad sin confiar en reutilización de PID."""
    if max_age_seconds is not None and max_age_seconds < 1:
        raise ValueError("max_age_seconds debe ser positivo")
    state_dir = state_dir.expanduser().absolute()
    if not (state_dir / "latest.json").exists():
        return {"status": "never_run", "healthy": False}
    # Leer bajo lock cuando no hay ejecución; si está ocupado, snapshot atómico del escritor.
    locked = False
    try:
        with job_lock(state_dir):
            state = json.loads((state_dir / "latest.json").read_text())
    except JobAlreadyRunningError:
        locked = True
        state = json.loads((state_dir / "latest.json").read_text())
    if not isinstance(state, dict) or not isinstance(state.get("status"), str):
        raise ValueError("Estado de ejecución inválido")
    observed = dict(state)
    if state["status"] == "running" and not locked:
        observed["status"] = "interrupted"
    if locked:
        observed["status"] = "running"
    reference = state.get("finished_at") or state.get("started_at")
    if not isinstance(reference, str):
        raise ValueError("Estado sin fecha válida")
    timestamp = datetime.fromisoformat(reference)
    if timestamp.utcoffset() is None:
        raise ValueError("Estado sin zona horaria")
    age = (datetime.now(UTC) - timestamp).total_seconds()
    observed["stale"] = max_age_seconds is not None and age > max_age_seconds
    observed["healthy"] = observed["status"] == "succeeded" and not observed["stale"]
    return observed


def _unit_argument(value: str, *, executable: bool = False) -> str:
    if not value or any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise ValueError("Argumento de unidad inválido")
    value = value.replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%")
    if executable:
        value = value.replace("$", "$$")
    return '"' + value + '"'


def generate_units(
    inventory: Path,
    directory: Path,
    state_dir: Path,
    *,
    name: str,
    on_calendar: str,
    fail_on: str = "critical",
    incomplete: str = "fail",
    workers: int = 1,
    timeout_seconds: int = 3600,
    environment_file: Path | None = None,
) -> list[Path]:
    """Generar archivos revisables. Nunca instala ni activa timers."""
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}", name):
        raise ValueError("Nombre de tarea inválido")
    _unit_argument(on_calendar)
    if "%" in on_calendar or "\\" in on_calendar:
        raise ValueError("Calendario inválido")
    if not inventory.expanduser().is_file():
        raise ValueError("El inventario debe existir")
    if environment_file is not None and not environment_file.expanduser().is_file():
        raise ValueError("El archivo de entorno debe existir")
    if fail_on not in {"info", "low", "medium", "high", "critical", "none"}:
        raise ValueError("fail_on inválido")
    if incomplete not in {"fail", "allow"} or not 1 <= workers <= 32 or timeout_seconds < 1:
        raise ValueError("Opciones de tarea inválidas")
    analyzer = shutil.which("systemd-analyze")
    if analyzer is None:
        raise ValueError("Se requiere systemd-analyze para validar OnCalendar")
    try:
        checked = subprocess.run(
            [analyzer, "calendar", "--", on_calendar],
            capture_output=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ValueError("No se pudo validar OnCalendar") from exc
    if checked.returncode:
        raise ValueError("OnCalendar inválido")
    basename = "infraaudit-" + name
    arguments = [
        os.path.abspath(sys.executable),
        "-m",
        "infraaudit.cli",
        "schedule",
        "run",
        str(inventory.expanduser().resolve()),
        "--state-dir",
        str(state_dir.expanduser().resolve()),
        "--fail-on",
        fail_on,
        "--incomplete",
        incomplete,
        "--workers",
        str(workers),
    ]
    command = " ".join(_unit_argument(arg, executable=True) for arg in arguments)
    env_line = (
        ("EnvironmentFile=" + _unit_argument(str(environment_file.expanduser().resolve())) + "\n")
        if environment_file is not None
        else ""
    )
    working_directory = str(Path.cwd())
    _unit_argument(
        working_directory
    )  # Rechazar controles; esta directiva no usa quoting ExecStart.
    service = (
        "[Unit]\nDescription=InfraAudit " + name + "\n\n[Service]\nType=oneshot\n"
        "UMask=0077\nNoNewPrivileges=true\n"
        + "WorkingDirectory="
        + working_directory.replace("%", "%%")
        + "\n"
        + env_line
        + "ExecStart="
        + command
        + "\n"
        f"TimeoutStartSec={timeout_seconds}\nTimeoutStopSec=30\nKillSignal=SIGINT\n"
    )
    timer = (
        "[Unit]\nDescription=InfraAudit timer "
        + name
        + "\n\n[Timer]\nOnCalendar="
        + on_calendar
        + "\nPersistent=true\nAccuracySec=1s\nUnit="
        + basename
        + ".service\n\n[Install]\nWantedBy=timers.target\n"
    )
    directory = directory.expanduser().absolute()
    paths = [directory / (basename + suffix) for suffix in (".service", ".timer")]
    # El mismo bloqueo evita dos generadores concurrentes. No reemplazar unidades existentes.
    with job_lock(directory):
        if any(path.exists() or path.is_symlink() for path in paths):
            raise FileExistsError("Ya existen unidades con ese nombre")
        try:
            for path, contents in zip(paths, (service, timer), strict=True):
                _atomic_text(path, contents)
        except BaseException:
            for path in paths:
                path.unlink(missing_ok=True)
            raise
    return paths
