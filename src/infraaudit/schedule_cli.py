"""Subcomandos de programación: generar, ejecutar y consultar estado."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Annotated

import typer

from infraaudit.scheduling import generate_units, job_status, run_job

app = typer.Typer(help="Auditorías programadas con systemd (Linux).", no_args_is_help=True)


@app.command("generate")
def generate(
    inventory: Path,
    name: Annotated[str, typer.Option("--name")],
    on_calendar: Annotated[str, typer.Option("--on-calendar")],
    state_dir: Annotated[Path, typer.Option("--state-dir")],
    directory: Annotated[Path, typer.Option("--directory")] = Path("out/systemd"),
    fail_on: str = "critical",
    incomplete: str = "fail",
    workers: Annotated[int, typer.Option(min=1, max=32)] = 1,
    timeout_seconds: Annotated[int, typer.Option(min=1)] = 3600,
    environment_file: Path | None = None,
) -> None:
    """Generar .service/.timer sin activarlos ni conectar al inventario."""
    try:
        paths = generate_units(
            inventory,
            directory,
            state_dir,
            name=name,
            on_calendar=on_calendar,
            fail_on=fail_on,
            incomplete=incomplete,
            workers=workers,
            timeout_seconds=timeout_seconds,
            environment_file=environment_file,
        )
    except (OSError, ValueError, RuntimeError) as exc:
        typer.echo(f"No se generaron unidades: {type(exc).__name__}", err=True)
        raise typer.Exit(1) from None
    typer.echo(json.dumps({"files": [str(p) for p in paths], "activated": False}))


@app.command("run")
def run(
    inventory: Path,
    state_dir: Annotated[Path, typer.Option("--state-dir")],
    fail_on: str = "critical",
    incomplete: str = "fail",
    workers: Annotated[int, typer.Option(min=1, max=32)] = 1,
) -> None:
    """Ejecutar una auditoría, guardar evidencia y registrar inicio/fin/fallo."""
    try:
        code = run_job(
            inventory, state_dir, fail_on=fail_on, incomplete=incomplete, workers=workers
        )
    except (OSError, ValueError) as exc:
        typer.echo(f"No se pudo registrar la tarea: {type(exc).__name__}", err=True)
        raise typer.Exit(1) from None
    typer.echo(json.dumps({"state_dir": str(state_dir), "exit_code": code}))
    if code:
        raise typer.Exit(code)


@app.command("status")
def status(
    state_dir: Annotated[Path, typer.Option("--state-dir")],
    max_age_seconds: Annotated[int | None, typer.Option(min=1)] = None,
) -> None:
    """Estado verificable; código 1 si no hay éxito reciente o sigue ejecutándose."""
    try:
        state = job_status(state_dir, max_age_seconds)
    except (OSError, ValueError, TypeError) as exc:
        typer.echo(f"Estado ilegible: {type(exc).__name__}", err=True)
        raise typer.Exit(1) from None
    typer.echo(json.dumps(state, ensure_ascii=False))
    if not state["healthy"]:
        raise typer.Exit(1)
