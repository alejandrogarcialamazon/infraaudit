"""Políticas por host, excepciones exactas y conservación de evidencia."""

from datetime import UTC, datetime, timedelta

import pytest
from pydantic import ValidationError
from typer.testing import CliRunner

from infraaudit.checks.linux.system import MemoryCheck
from infraaudit.checks.registry import CheckRegistry
from infraaudit.cli import app
from infraaudit.comparison import compare_reports
from infraaudit.config import FindingException, Inventory
from infraaudit.engine import AuditEngine
from infraaudit.exceptions import apply_exceptions
from infraaudit.models import AuditReport, CheckResult
from infraaudit.policy import exit_code
from infraaudit.reporting.html_report import HtmlReporter
from infraaudit.reporting.json_report import JsonReporter
from infraaudit.reporting.markdown_report import MarkdownReporter
from infraaudit.ssh import CommandResult

AT = datetime(2026, 12, 1, 12, tzinfo=UTC)


def host(id="h", **options):
    return {"id": id, "address": "localhost", "ssh": {"username": "audit"}, **options}


def exception(**options):
    return FindingException.model_validate(
        {
            "id": "maintenance",
            "check": "linux.memory",
            "target": "h",
            "rule_id": "memory",
            "owner": "Operations",
            "reason": "Capacity upgrade approved",
            "expires_at": AT + timedelta(days=1),
            **options,
        }
    )


def report():
    return AuditReport.model_validate(
        {
            "inventory_path": "test.yml",
            "started_at": AT,
            "finished_at": AT,
            "host_results": [
                {
                    "host_id": "h",
                    "hostname": "h",
                    "address": "localhost",
                    "check_results": [
                        {
                            "check_id": "linux.memory",
                            "category": "linux",
                            "target": "h",
                            "status": "completed",
                            "findings": [
                                {
                                    "check": "linux.memory",
                                    "target": "h",
                                    "rule_id": "memory",
                                    "severity": "CRITICAL",
                                    "kind": "operational",
                                    "message": "Memory 98%",
                                    "evidence": {"mem_percent": 98},
                                }
                            ],
                        }
                    ],
                }
            ],
        }
    )


def test_profile_precedence_and_isolation():
    inv = Inventory.model_validate(
        {
            "thresholds": {"mem_warn_percent": 70, "mem_crit_percent": 95},
            "profiles": {
                "web": {"thresholds": {"mem_warn_percent": 80}},
                "db": {"thresholds": {"mem_warn_percent": 88}},
            },
            "tag_profiles": {"web": "web", "db": "db"},
            "hosts": [
                host(tags=["web"], thresholds={"mem_warn_percent": 82}),
                host("db", tags=["web", "db"], profile="db"),
                host("plain"),
            ],
        }
    )
    assert [inv.resolve_host_policy(h)[1].mem_warn_percent for h in inv.hosts] == [82, 88, 70]
    assert [inv.resolve_host_policy(h)[0] for h in inv.hosts] == ["web", "db", None]
    assert inv.thresholds.mem_warn_percent == 70
    assert inv.profiles["web"].thresholds == {"mem_warn_percent": 80}


@pytest.mark.parametrize(
    "data",
    [
        {"hosts": [host(profile="missing")]},
        {"tag_profiles": {"web": "missing"}},
        {"profiles": {"x": {"checks": []}}},
        {"profiles": {"x": {"checks": ["unknown"]}}},
        {"profiles": {"x": {"checks": ["network.http"]}}},
        {"profiles": {"x": {"thresholds": {"mem_warning": 70}}}},
        {"profiles": {"x": {"thresholds": {"mem_warn_percent": 96}}}},
        {"hosts": [host(thresholds={"mem_warn_percent": -1})]},
        {"hosts": [host(thresholds={"load_warn_ratio": float("nan")})]},
        {"profiles": {"x": {"thresholds": {"tls_warn_days": 10.5}}}},
        {
            "profiles": {"a": {}, "b": {}},
            "tag_profiles": {"a": "a", "b": "b"},
            "hosts": [host(tags=["a", "b"])],
        },
    ],
)
def test_invalid_profile_rejected(data):
    with pytest.raises(ValidationError):
        Inventory.model_validate(data)


def test_same_profile_multiple_tags():
    inv = Inventory.model_validate(
        {
            "profiles": {"web": {}},
            "tag_profiles": {"frontend": "web", "prod": "web"},
            "hosts": [host(tags=["frontend", "prod"])],
        }
    )
    assert inv.resolve_host_policy(inv.hosts[0])[0] == "web"


def test_profile_plan_cli_and_no_ssh_for_excluded_checks(tmp_path, monkeypatch):
    path = tmp_path / "inventory.yml"
    path.write_text("""profiles:
  web:
    checks: [linux.memory]
hosts:
  - id: h
    address: localhost
    profile: web
    ssh: {username: audit}
""")

    def forbidden(*a, **kw):
        raise AssertionError("Must not connect")

    monkeypatch.setattr("infraaudit.engine.SSHClient.connect", forbidden)
    preview = CliRunner().invoke(app, ["run", str(path), "--dry-run"])
    assert preview.exit_code == 0, preview.output
    import json

    planned = json.loads(preview.stdout)
    assert all(row["profile"] == "web" for row in planned)
    assert next(r for r in planned if r["check"] == "linux.memory")["skip"] == ""
    assert next(r for r in planned if r["check"] == "linux.cpu")["skip"] == "profile"
    actual = AuditEngine.from_path(path, check_ids=["linux.cpu"]).run()
    assert actual.all_results[0].status.value == "skipped"
    assert actual.host_results[0].effective_thresholds["mem_warn_percent"] == 85


@pytest.mark.parametrize("workers", [1, 3])
def test_real_memory_check_different_policies_concurrently(monkeypatch, workers):
    registry = CheckRegistry()
    registry.register(MemoryCheck())
    inv = Inventory.model_validate(
        {
            "profiles": {
                "strict": {"thresholds": {"mem_warn_percent": 70, "mem_crit_percent": 80}}
            },
            "hosts": [host("strict", profile="strict"), host("default")],
        }
    )
    monkeypatch.setattr("infraaudit.engine.SSHClient.connect", lambda *a: None)
    monkeypatch.setattr("infraaudit.engine.SSHClient.close", lambda *a: None)
    monkeypatch.setattr(
        "infraaudit.engine.SSHClient.run",
        lambda self, cmd: CommandResult(cmd, 0, "MemTotal: 1000 kB\nMemAvailable: 150 kB\n", ""),
    )
    result = AuditEngine(inv, registry=registry, workers=workers).run()
    assert [f.severity.value for f in result.all_findings] == ["CRITICAL", "HIGH"]
    assert [h.profile for h in result.host_results] == ["strict", None]
    assert result.summary()["complete"]
    assert inv.thresholds.mem_crit_percent == 95


@pytest.mark.parametrize(
    "options",
    [
        {"rule_id": None},
        {"finding_id": "a" * 24},
        {"finding_id": "invalid", "rule_id": None},
        {"owner": " "},
        {"reason": ""},
        {"expires_at": "2026-12-31"},
        {"expires_at": "2026-12-31T12:00:00"},
        {"rule_id": ""},
        {"target": ""},
    ],
)
def test_invalid_exception_rejected(options):
    with pytest.raises(ValidationError):
        exception(**options)


@pytest.mark.parametrize("mode", ["id", "selector"])
def test_exact_exception_preserves_finding_and_assessment(mode):
    result = report()
    original = result.all_findings[0].model_dump(exclude={"exceptions", "excepted"})
    item = exception()
    if mode == "id":
        item = exception(rule_id=None, finding_id=result.all_findings[0].finding_id)
    apply_exceptions(result, [item], AT)
    finding = result.all_findings[0]
    assert finding.excepted
    assert finding.model_dump(exclude={"exceptions", "excepted"}) == original
    assert result.all_results[0].assessment.value == "failed"
    assert result.summary()["complete"]
    assert result.summary()["excepted_findings"] == 1
    assert result.summary()["unexcepted_findings"] == 0
    assert result.summary()["by_severity"]["CRITICAL"] == 1
    assert exit_code(result) == 0
    assert result.exceptions[0].matched_findings == [finding.finding_id]


@pytest.mark.parametrize("delta,expected", [(-1, 2), (0, 2), (1, 0)])
def test_exception_expiry_boundary(delta, expected):
    result = report()
    apply_exceptions(result, [exception(expires_at=AT + timedelta(seconds=delta))], AT)
    assert exit_code(result) == expected
    assert result.summary()["expired_exceptions"] == (expected == 2)


def test_timezone_offset_same_instant_is_expired():
    result = report()
    apply_exceptions(result, [exception(expires_at="2026-12-01T09:00:00-03:00")], AT)
    assert not result.all_findings[0].excepted


@pytest.mark.parametrize(
    "options",
    [
        {"target": "another"},
        {"check": "linux.cpu"},
        {"rule_id": "different"},
        {"rule_id": None, "finding_id": "a" * 24},
    ],
)
def test_exception_does_not_match_other_resources(options):
    result = report()
    apply_exceptions(result, [exception(**options)], AT)
    assert exit_code(result) == 2
    assert result.summary()["unmatched_exceptions"] == 1


def test_exception_never_waives_incomplete_or_cancelled():
    result = report()
    result.host_results[0].check_results.append(
        CheckResult(check_id="linux.cpu", target="h", category="linux", status="not_evaluated")
    )
    apply_exceptions(result, [exception()], AT)
    assert exit_code(result) == 1
    result.cancelled = True
    assert exit_code(result, incomplete="allow") == 130


def test_inventory_duplicate_and_unknown_exceptions_rejected():
    item = exception().model_dump()
    for items in ([item, item], [item, {**item, "id": "another"}], [{**item, "check": "unknown"}]):
        with pytest.raises(ValidationError):
            Inventory.model_validate({"exceptions": items})


def test_reapply_replaces_annotations_and_expiry_is_visible_in_diff():
    before = report()
    apply_exceptions(before, [exception()], AT)
    after = before.model_copy(deep=True)
    apply_exceptions(after, [exception()], AT + timedelta(days=1))
    comparison = compare_reports(before, after)
    identity = before.all_findings[0].finding_id
    assert comparison["persistent"] == comparison["exception_changed"] == [identity]
    assert comparison["resolved"] == []
    assert len(after.all_findings[0].exceptions) == 1


def test_reports_include_exceptions_and_roundtrip():
    result = report()
    apply_exceptions(result, [exception(owner="<script>alert(1)</script>")], AT)
    payload = JsonReporter().render(result)
    restored = AuditReport.model_validate_json(payload)
    assert restored.all_findings[0].excepted
    assert restored.exceptions[0].check == "linux.memory"
    assert restored.exceptions[0].target == "h"
    assert restored.exceptions[0].rule_id == "memory"
    assert exit_code(restored) == 0
    html = HtmlReporter().render(restored)
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;" in html
    assert "maintenance:active" in html
    markdown = MarkdownReporter().render(restored)
    assert "maintenance:active" in markdown
    assert "Capacity upgrade approved" in markdown
    assert "CRITICAL" in markdown


def test_changed_profile_cannot_falsely_resolve_a_finding():
    before = report()
    before.host_results[0].profile = "strict"
    before.host_results[0].effective_thresholds = {"mem_warn_percent": 70}
    after = before.model_copy(deep=True)
    after.host_results[0].effective_thresholds = {"mem_warn_percent": 90}
    after.all_results[0].findings = []
    result = compare_reports(before, after)
    assert not result["resolved"]
    assert result["not_comparable"] == [before.all_findings[0].finding_id]


def test_legacy_report_without_profiles_or_exceptions():
    result = report()
    assert result.host_results[0].profile is None
    assert result.exceptions == []
    assert exit_code(result) == 2
