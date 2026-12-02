"""Catálogo cerrado de operaciones remotas. No es un sandbox para código Python."""

from __future__ import annotations

import re
import shlex
from dataclasses import dataclass
from types import MappingProxyType


class CommandRejectedError(ValueError):
    """Operación o argumentos fuera del contrato auditado."""


COMMANDS = MappingProxyType(
    {
        "probe": "true",
        "linux.hostname": "hostname",
        "linux.distribution": (
            "cat /etc/os-release 2>/dev/null || cat /etc/redhat-release 2>/dev/null"
        ),
        "linux.kernel": "uname -r",
        "linux.uptime": "cat /proc/uptime",
        "linux.cpu": "cat /proc/stat",
        "linux.cores": "nproc",
        "linux.memory": "cat /proc/meminfo",
        "linux.load": "cat /proc/loadavg",
        "linux.filesystems": "df -P -x tmpfs -x devtmpfs -x squashfs",
        "linux.inodes": "df -Pi -x tmpfs -x devtmpfs -x squashfs",
        "linux.mounts": "findmnt -A -n -o TARGET,SOURCE,FSTYPE,OPTIONS",
        "linux.gateway": (
            "ip route show default 2>/dev/null || route -n 2>/dev/null | awk '/^0.0.0.0/ {print}'"
        ),
        "linux.dns": "cat /etc/resolv.conf 2>/dev/null",
        "linux.ntp_timedate": "LC_ALL=C timedatectl show -p NTPSynchronized --value 2>/dev/null",
        "linux.ntp_chrony": "chronyc tracking 2>/dev/null",
        "linux.listening_ports": "ss -tuln 2>/dev/null || netstat -tuln 2>/dev/null",
        "linux.systemd_failed": "systemctl --failed --no-legend --no-pager 2>/dev/null",
        "docker.version": "docker version --format '{{json .}}'",
        "docker.containers": "docker ps -a --format '{{json .}}'",
        "docker.containers_plain": "docker ps -a",
        "docker.running_ids": "docker ps -q",
        "docker.resources": (
            "docker stats --no-stream --format "
            "'{{.Name}}\t{{.CPUPerc}}\t{{.MemPerc}}\t{{.MemUsage}}'"
        ),
        "docker.networks": "docker network ls --format '{{.Name}}\t{{.Driver}}\t{{.Scope}}'",
        "docker.volumes": "docker volume ls --format '{{.Name}}\t{{.Driver}}'",
    }
)

INSPECT_FORMAT = (
    "{{json .Name}}|{{json .Config.User}}|"
    "{{if .Config.Healthcheck}}{{json (index .Config.Healthcheck.Test 0)}}"
    "{{else}}null{{end}}|"
    "{{json .HostConfig.Privileged}}|{{json .HostConfig.RestartPolicy}}|"
    "{{if .State.Health}}{{json .State.Health.Status}}{{else}}null{{end}}"
)


@dataclass(frozen=True)
class AuditCommand:
    """Operación conocida; solo inspect admite argumentos (IDs hexadecimales)."""

    operation: str
    container_ids: tuple[str, ...] = ()

    def render(self) -> str:
        if not isinstance(self.container_ids, tuple):
            raise CommandRejectedError("container_ids requiere una tupla")
        if self.operation == "docker.security_inspect":
            if not 1 <= len(self.container_ids) <= 4096 or any(
                not isinstance(item, str) or not re.fullmatch(r"[a-fA-F0-9]{12,64}", item)
                for item in self.container_ids
            ):
                raise CommandRejectedError("IDs Docker inválidos o fuera del límite 1..4096")
            return (
                "docker inspect --format '" + INSPECT_FORMAT + "' " + " ".join(self.container_ids)
            )
        if self.operation not in COMMANDS or self.container_ids:
            raise CommandRejectedError("Operación o argumentos no registrados")
        return COMMANDS[self.operation]


def command_text(command: str | AuditCommand) -> str:
    """Compatibilidad: solo acepta strings idénticos al catálogo o inspect canónico."""
    if isinstance(command, AuditCommand):
        return command.render()
    if not isinstance(command, str):
        raise CommandRejectedError("Tipo de comando inválido")
    if command in COMMANDS.values():
        return command
    if command.startswith("docker inspect --format "):
        try:
            argv = shlex.split(command)
            candidate = AuditCommand("docker.security_inspect", tuple(argv[4:])).render()
        except ValueError as exc:
            raise CommandRejectedError("Inspect inválido") from exc
        if candidate == command:
            return candidate
    raise CommandRejectedError("Comando fuera del catálogo de solo lectura")
