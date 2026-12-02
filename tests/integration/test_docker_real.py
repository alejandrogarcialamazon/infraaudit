"""Daemon Docker real y desechable; requiere dos opt-ins explícitos."""

from __future__ import annotations

import json
import os
import shlex
import socket
import subprocess
import time
import uuid

import pytest

from infraaudit.checks.base import CheckContext
from infraaudit.checks.docker import ALL_DOCKER_CHECKS
from infraaudit.checks.docker.containers import DockerVersionCheck
from infraaudit.commands import command_text
from infraaudit.config import HostConfig, Inventory, SSHAuth
from infraaudit.models import CheckStatus, Severity
from infraaudit.ssh import CommandResult

pytestmark = pytest.mark.docker


def docker(*args, check=True, env=None):
    return subprocess.run(
        ["docker", *args], capture_output=True, text=True, timeout=90, check=check, env=env
    )


class LocalDocker:
    """Transporte de test: mismo comando catalogado y CLI real, sin shell."""

    def __init__(self, env=None):
        self.env = env
        self.outputs = []

    def run(self, command):
        command = command_text(command)
        args = shlex.split(command)
        assert args[0] == "docker"
        result = docker(*args[1:], check=False, env=self.env)
        self.outputs.append(result.stdout)
        return CommandResult(command, result.returncode, result.stdout, result.stderr)


@pytest.fixture(scope="module")
def lab():
    assert os.environ.get("INFRAAUDIT_DOCKER_TEST_ISOLATED") == "1", (
        "Usar exclusivamente un daemon Docker desechable y confirmar "
        "INFRAAUDIT_DOCKER_TEST_ISOLATED=1"
    )
    assert not docker("ps", "-aq").stdout.strip(), "El daemon de pruebas debe estar vacío"
    info = json.loads(docker("info", "--format", "{{json .}}").stdout)
    print("Docker daemon:", info["ServerVersion"], info.get("SecurityOptions"))
    rootless = any("rootless" in x for x in info.get("SecurityOptions", []))
    expected = os.environ.get("INFRAAUDIT_EXPECT_ROOTLESS")
    if expected is not None:
        assert rootless == (expected == "1")
    prefix = "infraaudit-test-" + uuid.uuid4().hex[:10]
    names = {key: prefix + "-" + key for key in ("healthy", "unhealthy", "privileged", "stopped")}
    network, volume = prefix + "-network", prefix + "-volume"
    image = "busybox:1.37.0"
    try:
        docker("pull", image)
        docker("network", "create", network)
        docker("volume", "create", volume)
        for kind in ("healthy", "unhealthy"):
            docker(
                "run",
                "-d",
                "--name",
                names[kind],
                "--user",
                "1000:1000",
                "--restart",
                "on-failure",
                "--network",
                network,
                "--health-cmd",
                "true" if kind == "healthy" else "false",
                "--health-interval",
                "1s",
                "--health-timeout",
                "1s",
                "--health-retries",
                "1",
                "--env",
                "INFRAAUDIT_TEST_SECRET=not-for-evidence",
                image,
                "sleep",
                "300",
            )
        docker("run", "-d", "--name", names["privileged"], "--privileged", image, "sleep", "300")
        docker("run", "--name", names["stopped"], image, "sh", "-c", "exit 7", check=False)
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            states = [
                docker("inspect", "--format", "{{.State.Health.Status}}", names[k]).stdout.strip()
                for k in ("healthy", "unhealthy")
            ]
            if states == ["healthy", "unhealthy"]:
                break
            time.sleep(0.5)
        assert states == ["healthy", "unhealthy"]
        host = HostConfig(id="real", address="localhost", ssh=SSHAuth(username="test"))
        yield host, names, network, volume
    finally:
        # Solo recursos propios conocidos: nunca prune ni eliminar por búsqueda global.
        docker("rm", "-f", *names.values(), check=False)
        docker("network", "rm", network, check=False)
        docker("volume", "rm", volume, check=False)


def test_real_daemon_all_checks_and_selective_evidence(lab):
    host, names, network, volume = lab
    client = LocalDocker()
    ctx = CheckContext(Inventory(hosts=[host]), host=host, ssh=client, target=host.id)
    results = {check.check_id: check.run(ctx) for check in ALL_DOCKER_CHECKS}
    assert all(r.status == CheckStatus.COMPLETED for r in results.values()), [
        (r.check_id, r.status, r.reason) for r in results.values()
    ]
    security = results["docker.security"].findings
    assert any(
        f.target == "real:" + names["privileged"]
        and f.rule_id == "privileged"
        and f.severity == Severity.CRITICAL
        for f in security
    )
    assert any(
        f.target == "real:" + names["unhealthy"]
        and f.rule_id == "unhealthy"
        and f.severity == Severity.HIGH
        for f in security
    )
    assert any(
        f.target == "real:" + names["healthy"]
        and f.rule_id == "health_status"
        and f.severity == Severity.INFO
        for f in security
    )
    assert any(
        f.target == "real:" + names["stopped"] and f.severity == Severity.MEDIUM
        for f in results["docker.containers"].findings
    )
    assert network in str(results["docker.networks"].findings[0].evidence)
    assert volume in str(results["docker.volumes"].findings[0].evidence)
    assert "not-for-evidence" not in "\n".join(client.outputs)
    assert "not-for-evidence" not in "\n".join(r.model_dump_json() for r in results.values())


def test_real_cli_daemon_unavailable(tmp_path):
    env = dict(os.environ, DOCKER_HOST="unix://" + str(tmp_path / "absent.sock"))
    env.pop("DOCKER_CONTEXT", None)
    env.pop("DOCKER_TLS_VERIFY", None)
    host = HostConfig(id="unavailable", address="localhost", ssh=SSHAuth(username="test"))
    result = DockerVersionCheck().run(
        CheckContext(Inventory(hosts=[host]), host=host, ssh=LocalDocker(env), target=host.id)
    )
    assert result.status == CheckStatus.NOT_EVALUATED
    assert result.diagnostic_evidence["docker_status"] == "daemon_unavailable", (
        result.diagnostic_evidence
    )
    assert not result.findings and not result.security_failed


def test_real_cli_socket_permission_denied(tmp_path):
    assert os.geteuid() != 0, "Ejecutar esta prueba como usuario no root"
    path = tmp_path / "denied.sock"
    with socket.socket(socket.AF_UNIX) as server:
        server.bind(str(path))
        path.chmod(0)
        env = dict(os.environ, DOCKER_HOST="unix://" + str(path))
        env.pop("DOCKER_CONTEXT", None)
        env.pop("DOCKER_TLS_VERIFY", None)
        host = HostConfig(id="denied", address="localhost", ssh=SSHAuth(username="test"))
        result = DockerVersionCheck().run(
            CheckContext(Inventory(hosts=[host]), host=host, ssh=LocalDocker(env), target=host.id)
        )
    assert result.status == CheckStatus.NOT_EVALUATED
    assert result.diagnostic_evidence["docker_status"] == "permission_denied", (
        result.diagnostic_evidence
    )
    assert not result.findings and not result.security_failed
