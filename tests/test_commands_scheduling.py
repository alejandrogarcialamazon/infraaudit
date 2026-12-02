"""Catálogo cerrado y ciclo de vida persistente de auditorías programadas."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from typer.testing import CliRunner

from infraaudit.checks.base import CheckContext
from infraaudit.cli import app
from infraaudit.commands import (
    COMMANDS,
    INSPECT_FORMAT,
    AuditCommand,
    CommandRejectedError,
    command_text,
)
from infraaudit.config import HostConfig, Inventory, SSHAuth
from infraaudit.models import AuditReport, CheckResult
from infraaudit.scheduling import generate_units, job_lock, job_status, run_job
from infraaudit.ssh import SSHClient, SSHError


@pytest.mark.parametrize("operation", list(COMMANDS))
def test_every_catalog_operation_roundtrips(operation):
    assert command_text(AuditCommand(operation)) == COMMANDS[operation]
    assert command_text(COMMANDS[operation]) == COMMANDS[operation]


@pytest.mark.parametrize(
    "command",
    [
        "rm -rf /",
        "touch /tmp/file",
        "echo allowed",
        "docker run busybox",
        "docker ps; id",
        "hostname\nid",
        "hostname && reboot",
        "hostname | sh",
        "`hostname`",
        "$(hostname)",
        "PATH=/tmp hostname",
        "sudo hostname",
        "cat /etc/shadow",
        "python -c 'print(1)'",
        "docker inspect abcdef123456",
        "docker inspect --format '{{json .}}' abcdef123456",
        "true ",
        " true",
        "TRUE",
        "true\0",
        "hostname > /tmp/output",
        "true #comment",
    ],
)
def test_unknown_or_injected_raw_command_rejected_before_remote_execution(command):
    host = HostConfig(id="h", address="localhost", ssh=SSHAuth(username="test"))
    client = SSHClient(host)
    remote = MagicMock()
    client._client = remote
    with pytest.raises(SSHError, match="bloqueado"):
        client.run(command)
    remote.exec_command.assert_not_called()


@pytest.mark.parametrize(
    "ids",
    [
        (),
        ("short",),
        ("--privileged",),
        ("a" * 12 + ";id",),
        ("$(id)abcdef123",),
        ("a" * 12 + "\n",),
        ("a" * 65,),
        ("a" * 12,) * 4097,
    ],
)
def test_invalid_inspect_arguments(ids):
    with pytest.raises(CommandRejectedError):
        AuditCommand("docker.security_inspect", ids).render()


def test_inspect_exact_template_and_ids_only():
    value = command_text(AuditCommand("docker.security_inspect", ("abcdef123456", "A" * 64)))
    assert command_text(value) == value
    assert INSPECT_FORMAT in value
    assert ".Config.Env" not in value
    for changed in (
        value + ";true",
        value.replace(INSPECT_FORMAT, "{{json .}}"),
        value + " --size",
        value.replace("abcdef123456", "--help"),
    ):
        with pytest.raises(CommandRejectedError):
            command_text(changed)


def test_arguments_not_permitted_on_static_operation():
    with pytest.raises(CommandRejectedError):
        AuditCommand("linux.hostname", ("abcdef123456",)).render()
    with pytest.raises(CommandRejectedError):
        AuditCommand("unknown").render()


def test_check_context_also_enforces_catalog():
    remote = MagicMock()
    ctx = CheckContext(Inventory(), ssh=remote)
    with pytest.raises(CommandRejectedError):
        ctx.command("touch /tmp/test")
    remote.run.assert_not_called()


def ready_report():
    now = datetime.now(UTC)
    return AuditReport(
        inventory_path="test.yml",
        started_at=now,
        finished_at=now,
        network_results=[
            CheckResult(
                check_id="network.tcp", target="api", category="network", status="completed"
            )
        ],
    )


def fake_engine(monkeypatch, report):
    engine = MagicMock()
    engine.run.return_value = report
    monkeypatch.setattr("infraaudit.scheduling.AuditEngine.from_path", lambda *a, **kw: engine)
    return engine


def test_job_success_persists_start_end_report_and_private_permissions(tmp_path, monkeypatch):
    fake_engine(monkeypatch, ready_report())
    directory = tmp_path / "state"
    assert run_job(tmp_path / "inv.yml", directory) == 0
    status = job_status(directory)
    assert status["status"] == "succeeded" and status["healthy"]
    events = [json.loads(line) for line in (directory / "events.jsonl").read_text().splitlines()]
    assert [e["event"] for e in events] == ["started", "finished"]
    assert events[0]["run_id"] == events[1]["run_id"] == status["run_id"]
    assert AuditReport.model_validate_json(Path(status["report_path"]).read_text())
    assert json.loads((Path(status["report_path"]).parent / "run.json").read_text()) == json.loads(
        (directory / "latest.json").read_text()
    )
    for path in directory.rglob("*"):
        if path.is_file():
            assert path.stat().st_mode & 0o777 == 0o600
    assert directory.stat().st_mode & 0o777 == 0o700


@pytest.mark.parametrize(
    "code,status", [(1, "incomplete"), (2, "policy_failed"), (130, "cancelled")]
)
def test_job_preserves_exit_policy_and_records_failure(tmp_path, monkeypatch, code, status):
    fake_engine(monkeypatch, ready_report())
    monkeypatch.setattr("infraaudit.scheduling.exit_code", lambda *a: code)
    assert run_job(tmp_path / "inventory.yml", tmp_path / "state") == code
    assert job_status(tmp_path / "state")["status"] == status
    assert not job_status(tmp_path / "state")["healthy"]


def test_invalid_inventory_is_logged_without_exception_secrets(tmp_path, monkeypatch):
    def fail(*a, **kw):
        raise ValueError("password=DO_NOT_PUBLISH")

    monkeypatch.setattr("infraaudit.scheduling.AuditEngine.from_path", fail)
    directory = tmp_path / "state"
    assert run_job(tmp_path / "missing.yml", directory) == 1
    assert job_status(directory)["status"] == "error"
    for file in directory.rglob("*.json*"):
        assert "DO_NOT_PUBLISH" not in file.read_text()
    assert job_status(directory)["error_type"] == "ValueError"


def test_overlap_rejected_without_changing_latest(tmp_path):
    directory = tmp_path / "state"
    with job_lock(directory):
        latest = directory / "latest.json"
        latest.write_text('{"status":"running","started_at":"2026-12-01T00:00:00Z"}')
        original = latest.read_bytes()
        assert run_job(tmp_path / "inv.yml", directory) == 75
        assert latest.read_bytes() == original
        assert job_status(directory)["status"] == "running"
    assert job_status(directory)["status"] == "interrupted"
    assert "overlap_rejected" in (directory / "events.jsonl").read_text()


def test_crashed_process_releases_lock_but_is_not_reported_successful(tmp_path):
    directory = tmp_path / "state"
    code = """import sys, time
from pathlib import Path
from datetime import UTC, datetime
from infraaudit.scheduling import job_lock, _json
p=Path(sys.argv[1])
with job_lock(p):
    _json(p/'latest.json', {'status':'running', 'started_at':datetime.now(UTC).isoformat()})
    (p/'ready').touch()
    time.sleep(10)
"""
    env = dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parents[1] / "src"))
    process = subprocess.Popen([sys.executable, "-c", code, str(directory)], env=env)
    try:
        deadline = time.monotonic() + 5
        while not (directory / "ready").exists() and time.monotonic() < deadline:
            time.sleep(0.01)
        assert (directory / "ready").exists()
        assert job_status(directory)["status"] == "running"
        process.kill()
        process.wait(5)
        assert job_status(directory)["status"] == "interrupted"
        with job_lock(directory):
            pass
    finally:
        if process.poll() is None:
            process.kill()
            process.wait(5)


def test_status_missing_and_overdue(tmp_path):
    assert job_status(tmp_path / "missing") == {"status": "never_run", "healthy": False}
    directory = tmp_path / "state"
    directory.mkdir()
    at = (datetime.now(UTC) - timedelta(hours=2)).isoformat()
    (directory / "latest.json").write_text(json.dumps({"status": "succeeded", "finished_at": at}))
    state = job_status(directory, 3600)
    assert state["stale"] and not state["healthy"]
    assert job_status(directory)["healthy"]


def test_report_write_failure_is_not_success(tmp_path, monkeypatch):
    fake_engine(monkeypatch, ready_report())

    def fail(*args):
        raise OSError("disk failure")

    monkeypatch.setattr("infraaudit.scheduling.write_report", fail)
    assert run_job(tmp_path / "inv.yml", tmp_path / "state") == 1
    assert job_status(tmp_path / "state")["status"] == "error"


def test_each_run_keeps_its_own_evidence(tmp_path, monkeypatch):
    fake_engine(monkeypatch, ready_report())
    for _ in range(2):
        assert run_job(tmp_path / "inv.yml", tmp_path / "state") == 0
    assert len(list((tmp_path / "state" / "runs").glob("*/run.json"))) == 2
    assert len(list((tmp_path / "state" / "runs").glob("*/results.json"))) == 2


def test_generate_units_verified_by_systemd_with_literal_paths(tmp_path, monkeypatch):
    # Paths with spaces, quotes and systemd expansion tokens must remain literal.
    inventory = tmp_path / 'inv $HOME %x "quoted".yml'
    inventory.write_text("hosts: []")
    environment = tmp_path / "credentials %x.env"
    environment.write_text("AUDIT_USER=test\n")
    units = tmp_path / "units"
    working = tmp_path / 'working $HOME %x "quoted"'
    working.mkdir()
    monkeypatch.chdir(working)
    files = generate_units(
        inventory,
        units,
        tmp_path / "state",
        name="daily",
        on_calendar="*-*-* 11:00:00 America/Argentina/Buenos_Aires",
        environment_file=environment,
    )
    service, timer = [p.read_text() for p in files]
    assert "$$HOME" in service and "%%x" in service and '\\"quoted\\"' in service
    assert "Persistent=true" in timer
    assert os.path.abspath(sys.executable) in service
    assert "TimeoutStartSec=3600" in service
    checked = subprocess.run(
        ["systemd-analyze", "verify", "--user", *map(str, files)], capture_output=True, text=True
    )
    assert checked.returncode == 0, checked.stderr
    with pytest.raises(FileExistsError):
        generate_units(inventory, units, tmp_path / "state", name="daily", on_calendar="daily")
    assert files[0].read_text() == service


@pytest.mark.parametrize(
    "option",
    [
        {"name": "../escape"},
        {"name": "a\nb"},
        {"on_calendar": "daily\nUnit=evil.service"},
        {"on_calendar": "not-a-calendar"},
        {"workers": 0},
        {"fail_on": "bad"},
        {"timeout_seconds": 0},
        {"on_calendar": "%n"},
    ],
)
def test_generate_invalid_options_leave_no_units(tmp_path, option):
    inventory = tmp_path / "inventory.yml"
    inventory.write_text("hosts: []")
    options = {"name": "daily", "on_calendar": "daily", **option}
    with pytest.raises(ValueError):
        generate_units(inventory, tmp_path / "units", tmp_path / "state", **options)
    assert not list((tmp_path / "units").glob("*.service"))


def test_schedule_cli_reports_missing_job_and_invalid_inventory(tmp_path):
    runner = CliRunner()
    result = runner.invoke(app, ["schedule", "status", "--state-dir", str(tmp_path / "state")])
    assert result.exit_code == 1
    assert json.loads(result.stdout)["status"] == "never_run"
    result = runner.invoke(
        app,
        ["schedule", "run", str(tmp_path / "missing.yml"), "--state-dir", str(tmp_path / "state")],
    )
    assert result.exit_code == 1
    assert job_status(tmp_path / "state")["status"] == "error"


def test_schedule_cli_generates_only_passive_units(tmp_path):
    inventory = tmp_path / "inv.yml"
    inventory.write_text("hosts: []")
    result = CliRunner().invoke(
        app,
        [
            "schedule",
            "generate",
            str(inventory),
            "--name",
            "daily",
            "--on-calendar",
            "daily",
            "--state-dir",
            str(tmp_path / "state"),
            "--directory",
            str(tmp_path / "units"),
        ],
    )
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout)["activated"] is False
    assert not (tmp_path / "state").exists()


def test_docker_marker_not_skipped_because_of_parent_directory():
    from tests.conftest import pytest_collection_modifyitems

    config, item = MagicMock(), MagicMock()
    config.getoption.side_effect = lambda name: name == "--run-docker"
    # La carpeta integration también aparece en keywords: no equivale a un marker.
    item.keywords = {"integration": True, "docker": True}
    item.get_closest_marker.side_effect = lambda name: object() if name == "docker" else None
    pytest_collection_modifyitems(config, [item])
    item.add_marker.assert_not_called()


@pytest.mark.parametrize(
    "error,expected",
    [
        (
            "failed to connect to the docker API: dial unix /tmp/missing.sock: connect: "
            "no such file or directory",
            "daemon_unavailable",
        ),
        (
            "error during connect: dial unix /tmp/docker.sock: connect: connection refused",
            "daemon_unavailable",
        ),
        ("dial unix /tmp/docker.sock: connect: permission denied", "permission_denied"),
        ("template parsing error: no such file or directory", "command_inconclusive"),
    ],
)
def test_docker_cli_transport_errors_classified_without_false_security(error, expected):
    from infraaudit.checks.docker.containers import DockerVersionCheck
    from infraaudit.ssh import CommandResult

    host = HostConfig(id="test", address="localhost", ssh=SSHAuth(username="test"))
    remote = MagicMock()
    remote.run.return_value = CommandResult(COMMANDS["docker.version"], 1, "", error)
    result = DockerVersionCheck().run(
        CheckContext(Inventory(hosts=[host]), host=host, ssh=remote, target=host.id)
    )
    assert result.diagnostic_evidence["docker_status"] == expected
    assert not result.findings and not result.security_failed
