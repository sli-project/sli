"""Recorded synthetic .NET API contracts. No network, AD, or product imports."""
import base64
import copy
import gzip
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock

import pytest


HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("lab_exercise", HERE.parent / "lab-exercise.py")
lab = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lab)
START = lab.stamp("2026-11-16T10:00:00Z")
MATCH = ["lab.x00000000000001"]


@pytest.fixture
def responses():
    return json.loads((HERE / "responses.json").read_text("utf-8"))


def test_quiet_state_uses_total_not_top_five(responses):
    home = responses["home"]
    assert lab.quiet_snapshot(home, START.isoformat())["problem_count"] == 7
    home["problems_found"]["count"] = 11
    assert lab.quiet_snapshot(home, START.isoformat())["within_ten"] is False
    home["problems_found"]["count"] = 0
    home["problems_found"]["state"] = "partial"
    assert lab.quiet_snapshot(home, START.isoformat())["within_ten"] is None


@pytest.mark.parametrize("count", [None, True, -1, "7"])
def test_quiet_does_not_invent_zero(responses, count):
    responses["home"]["problems_found"]["count"] = count
    with pytest.raises(lab.ExerciseError):
        lab.quiet_snapshot(responses["home"], START.isoformat())


def test_parses_queue_and_correlates_new_problem(responses):
    rows, cursor = lab.parse_page(responses["queue"])
    assert cursor is None
    assert lab.new_problems(rows, lab.ATTACKS[0], {}, START, MATCH) == rows
    assert not lab.new_problems(rows, lab.ATTACKS[1], {}, START, MATCH)
    assert not lab.new_problems(rows, lab.ATTACKS[0], {}, START, ["another-synthetic-account"])
    assert not lab.new_problems(rows, lab.ATTACKS[0], {41: rows[0]}, START, MATCH)
    assert not lab.new_problems(rows, lab.ATTACKS[0], {}, lab.stamp("2026-11-16T11:00:00Z"), MATCH)
    rows[0]["status"] = "closed"
    assert not lab.new_problems(rows, lab.ATTACKS[0], {}, START, MATCH)


def test_grouped_problem_can_repeat_but_assignment_is_not_an_attack(responses):
    old = copy.deepcopy(responses["queue"]["items"][0])
    old["last_seen_utc"] = "2026-11-16T09:00:00Z"
    assert lab.new_problems(responses["queue"]["items"], lab.ATTACKS[0], {41: old}, START, MATCH)
    old["updated_at"] = "2026-11-16T10:00:30Z"
    old["last_seen_utc"] = responses["queue"]["items"][0]["last_seen_utc"]
    assert not lab.new_problems(responses["queue"]["items"], lab.ATTACKS[0], {41: old}, START, MATCH)


def test_success_requires_success_presentation(responses):
    rows = responses["queue"]["items"]
    assert not lab.new_problems(rows, lab.ATTACKS[2], {}, START, MATCH)
    rows[0]["title_code"] = "security.problems.presentation.qw.password-success.title"
    assert lab.new_problems(rows, lab.ATTACKS[2], {}, START, MATCH)


@pytest.mark.parametrize("change", [{"state": "error"}, {"items": None}, {"has_more": True},
                                    {"items": ["private-response"]}, {"error": "private-response"}])
def test_invalid_page_is_not_empty_success(responses, change):
    responses["queue"].update(change)
    with pytest.raises(lab.ExerciseError, match="^api_contract_invalid$"):
        lab.parse_page(responses["queue"])


def test_paging_continues_and_rejects_repeated_cursor(responses):
    api = lab.Api("http://localhost:8443", "synthetic-token")
    page1 = {**responses["queue"], "has_more": True, "next_cursor": "second"}
    api.get = Mock(side_effect=[page1, {**responses["queue"], "items": []}])
    assert api.pages(lab.QUEUE) == responses["queue"]["items"]
    assert api.get.call_args_list[1].args[1]["cursor"] == "second"
    api.get = Mock(return_value=page1)
    with pytest.raises(lab.ExerciseError, match="api_contract_invalid"):
        api.pages(lab.QUEUE)


@pytest.mark.parametrize("url", ["http://example.test", "https://user:pass@example.test",
                                "https://example.test/?token=private", "https://example.test/#private"])
def test_token_transport_rejects_unsafe_urls(url):
    with pytest.raises(lab.ExerciseError):
        lab.Api(url, "synthetic-token")


def test_redirect_does_not_forward_credentials():
    with pytest.raises(lab.ExerciseError):
        lab.NoRedirect().redirect_request(None, None, 302, "", {}, "https://example.test")


def test_delivery_is_for_new_semantic_problem_not_a_test_message(responses):
    rows = responses["workspace"]["items"]
    assert lab.telegram_configured(responses["workspace"])
    assert lab.delivery_accepted(rows, 41, START, set())
    assert not lab.delivery_accepted(rows, 42, START, set())
    assert not lab.delivery_accepted(rows, 41, START, {rows[0]["id"]})
    for field, value in [("object_kind", "test_problem"), ("state", "delivery_unknown"),
                         ("channel", "smtp"), ("created_at", "2026-11-15T10:00:00Z")]:
        changed = [{**rows[0], field: value}]
        assert not lab.delivery_accepted(changed, 41, START, set())


def _decode_encoded_command(cmd):
    encoded = cmd[cmd.index("-EncodedCommand") + 1]
    assert len(encoded) < 32767
    return base64.b64decode(encoded).decode("utf-16-le")


def _assert_gzip_launcher(cmd, attack_number):
    launcher = _decode_encoded_command(cmd)
    assert "IO.Compression.GzipStream" in launcher
    assert "IO.StreamReader" in launcher
    assert "& ([scriptblock]::Create($s))" in launcher
    assert "ReadLine" not in launcher
    match = re.search(r"FromBase64String\('([A-Za-z0-9+/=]+)'\)", launcher)
    assert match is not None
    raw_gz = base64.b64decode(match.group(1), validate=True)
    script = gzip.decompress(raw_gz).decode("utf-8")
    assert f"Invoke-LabExerciseAttack {attack_number} $inventory" in script
    inv_match = re.search(r"FromBase64String\('([A-Za-z0-9+/=]+)'\)", script)
    assert inv_match is not None
    embedded_inventory = json.loads(base64.b64decode(inv_match.group(1), validate=True).decode("utf-8"))
    return script, embedded_inventory


def test_attack_runner_passes_key_path_without_reading_and_strips_token(monkeypatch):
    monkeypatch.setenv("SLI_OPERATOR_TOKEN", "synthetic-private-token")
    process = MagicMock()
    process.__enter__.return_value = process
    process.returncode = 0
    process.communicate.return_value = (b'{"executed":true,"restored":true,"reason":"","match_values":["LAB-DC01"]}', b'')
    popen = Mock(return_value=process)
    monkeypatch.setattr(lab.subprocess, "Popen", popen)
    args = SimpleNamespace(ssh_target="Administrator@192.0.2.10", identity_file=Path("nonexistent-synthetic-identity"), token_env="SLI_OPERATOR_TOKEN")
    assert lab.run_attack(9, args, {"domain": "example.test"})["executed"]
    call = popen.call_args
    assert call.args[0][0] == "ssh" and "nonexistent-synthetic-identity" in call.args[0]
    assert "StrictHostKeyChecking=yes" in call.args[0]
    assert "ServerAliveInterval=15" in call.args[0] and "ServerAliveCountMax=3" in call.args[0]
    assert call.kwargs["stdin"] is subprocess.DEVNULL
    assert not any(key.casefold() in {"sli_operator_token", "psmodulepath"} for key in call.kwargs["env"])
    assert process.communicate.call_args.args == ()
    assert "input" not in process.communicate.call_args.kwargs
    script, _ = _assert_gzip_launcher(call.args[0], 9)
    assert "synthetic-private-token" not in script


def test_attack_runner_local_uses_gzip_launcher_and_trims_inventory(monkeypatch):
    process = MagicMock()
    process.__enter__.return_value = process
    process.returncode = 0
    process.communicate.return_value = (b'{"executed":true,"restored":true,"reason":"","match_values":["LAB-DC01"]}', b'')
    popen = Mock(return_value=process)
    monkeypatch.setattr(lab.subprocess, "Popen", popen)
    args = SimpleNamespace(ssh_target=None, identity_file=None, token_env="SLI_OPERATOR_TOKEN")
    full_inventory = json.loads((HERE.parent / "lab-data.json").read_text("utf-8-sig"))
    assert len(full_inventory["users"]) > 15
    assert lab.run_attack(4, args, full_inventory)["executed"]
    call = popen.call_args
    cmd = call.args[0]
    assert cmd[0] == "powershell.exe"
    assert call.kwargs["stdin"] is subprocess.DEVNULL
    assert process.communicate.call_args.args == ()
    assert "input" not in process.communicate.call_args.kwargs
    script, embedded = _assert_gzip_launcher(cmd, 4)
    assert "Assert-LabDomain" in script
    assert set(embedded) == {"domain", "netbios", "marker", "users"}
    assert len(embedded["users"]) == 15
    assert all(u["enabled"] and not u["service"] and "display_name" in u for u in embedded["users"])


def test_attack_runner_trims_disabled_and_service_users_before_limit(monkeypatch):
    process = MagicMock()
    process.__enter__.return_value = process
    process.returncode = 0
    process.communicate.return_value = (b'{"executed":true,"restored":true,"reason":"","match_values":["LAB-DC01"]}', b'')
    popen = Mock(return_value=process)
    monkeypatch.setattr(lab.subprocess, "Popen", popen)
    args = SimpleNamespace(ssh_target=None, identity_file=None, token_env="SLI_OPERATOR_TOKEN")
    users = [
        {"sam": "lab.u000", "enabled": False, "service": False, "marker": "SLI-LAB-SYNTHETIC", "display_name": "Disabled"},
        {"sam": "lab.svc1", "enabled": True, "service": True, "marker": "SLI-LAB-SYNTHETIC", "display_name": "Service"},
        *[
            {"sam": f"lab.u{i:03d}", "enabled": True, "service": False, "marker": "SLI-LAB-SYNTHETIC", "display_name": f"User {i}"}
            for i in range(1, 20)
        ],
    ]
    inventory = {"schema_version": 1, "domain": "example.test", "netbios": "LAB", "marker": "SLI-LAB-SYNTHETIC", "departments": ["A"], "users": users}
    assert lab.run_attack(1, args, inventory)["executed"]
    _, embedded = _assert_gzip_launcher(popen.call_args.args[0], 1)
    assert set(embedded) == {"domain", "netbios", "marker", "users"}
    assert [u["sam"] for u in embedded["users"]] == [f"lab.u{i:03d}" for i in range(1, 16)]


def test_attack_runner_kills_hung_process_after_timeout(monkeypatch):
    clock = fake_clock(monkeypatch)
    process = MagicMock()
    process.__enter__.return_value = process

    def hang(input_bytes=None, timeout=None):
        clock[0] += timeout
        raise lab.subprocess.TimeoutExpired(cmd="ssh", timeout=timeout)

    process.communicate.side_effect = hang
    monkeypatch.setattr(lab.subprocess, "Popen", Mock(return_value=process))
    args = SimpleNamespace(ssh_target="Administrator@192.0.2.10", identity_file=Path("nonexistent-synthetic-identity"), token_env="SLI_OPERATOR_TOKEN")
    with pytest.raises(lab.ExerciseError, match="^attack_failed$"):
        lab.run_attack(9, args, {"domain": "example.test"})
    process.kill.assert_called_once_with()
    assert clock[0] == lab.ATTACK_TIMEOUT_SECONDS


def test_process_error_never_exposes_process_diagnostics(monkeypatch):
    monkeypatch.setattr(lab.subprocess, "Popen", Mock(side_effect=OSError("private-process-diagnostic")))
    args = SimpleNamespace(ssh_target=None, identity_file=None, token_env="SLI_OPERATOR_TOKEN")
    with pytest.raises(lab.ExerciseError, match="^attack_failed$"):
        lab.run_attack(9, args, {"domain": "example.test"})


def fake_clock(monkeypatch):
    now = [0.0]
    monkeypatch.setattr(lab.time, "monotonic", lambda: now[0])
    monkeypatch.setattr(lab.time, "sleep", lambda seconds: now.__setitem__(0, now[0] + seconds))
    monkeypatch.setattr(lab, "utc_now", lambda: START.isoformat())
    return now


def test_exercise_finds_one_problem_and_telegram_without_network(responses, monkeypatch):
    fake_clock(monkeypatch)
    api = SimpleNamespace(token="synthetic-token", get=Mock(return_value=responses["workspace"]),
                          pages=Mock(side_effect=[[], [], responses["queue"]["items"], responses["workspace"]["items"]]))
    monkeypatch.setattr(lab, "run_attack", Mock(return_value={"executed": True, "restored": True, "reason": "", "match_values": MATCH}))
    row, restored = lab.exercise(api, lab.ATTACKS[0], SimpleNamespace(domain_id=7, poll_seconds=10), {})
    assert restored and row["found"] and row["reason"] == ""
    assert row["telegram"] == "accepted" and row["problem_count"] == 1


def test_five_minute_window_and_unavailable_telegram_are_not_success(responses, monkeypatch):
    clock = fake_clock(monkeypatch)
    api = SimpleNamespace(token="synthetic-token", get=Mock(side_effect=lab.ExerciseError("api_unavailable")))
    api.pages = Mock(side_effect=[[], *([responses["queue"]["items"], lab.ExerciseError("api_unavailable")] * 30)])
    monkeypatch.setattr(lab, "run_attack", Mock(return_value={"executed": True, "restored": True, "reason": "", "match_values": MATCH}))
    row, _ = lab.exercise(api, lab.ATTACKS[0], SimpleNamespace(domain_id=7, poll_seconds=10), {})
    assert row["found"] and row["telegram"] == "unverified"
    assert row["reason"] == "telegram_unverified" and clock[0] == 300


def test_cleanup_failure_stops_following_attacks(responses, monkeypatch):
    fake_clock(monkeypatch)
    api = SimpleNamespace(get=Mock(return_value=responses["workspace"]), pages=Mock(return_value=[]))
    monkeypatch.setattr(lab, "run_attack", Mock(return_value={"executed": False, "restored": False, "reason": "cleanup_failed"}))
    row, restored = lab.exercise(api, lab.ATTACKS[0], SimpleNamespace(domain_id=7), {})
    assert not restored and row["reason"] == "cleanup_failed"
    monkeypatch.setattr(lab, "run_attack", Mock(side_effect=lab.ExerciseError("attack_failed")))
    row, restored = lab.exercise(api, lab.ATTACKS[0], SimpleNamespace(domain_id=7), {})
    assert not restored and row["reason"] == "cleanup_unverified"


def v3_home_payload(*, state="ok", total=7):
    groups = [{
        "key": "semantic.qw.password-brute-force:41",
        "title": "Подбирают пароль учётной записи",
        "title_message": None,
        "severity": "high",
        "total": total or 0,
        "occurrence_count": 1,
        "new_count": None,
        "last_seen_utc": "2026-11-16T10:00:12+00:00",
        "assigned_to": None,
        "assignee_state": "unassigned",
        "unassigned_count": 1,
        "day": "2026-11-16",
        "identity_state": "lookup_complete",
        "objects": [],
        "object_count": 0,
        "href": "/app/reports/security.problems?domain=7&population=open&rule_code=semantic.qw.password-brute-force",
    }] if total else []
    return {
        "contract_id": "sli.home-summary.v3",
        "time_zone": "UTC",
        "state": state,
        "groups": groups,
        "total": total,
        "new_count": None,
        "previous_login_at": None,
        "updated_at_utc": "2026-11-16T09:59:00+00:00",
        "remaining_groups": (total - len(groups)) if total is not None else None,
        "remaining_problems": (total - len(groups)) if total is not None else None,
        "href": "/app/reports/security.problems?domain=7&population=open",
        "warnings": [],
        "agent_link_warning": None,
    }


@pytest.mark.parametrize(("mode_args", "expect_attacks"), [
    (["--quiet-only"], False),
    (["--local"], True),
])
@pytest.mark.parametrize(("state", "total", "within_ten", "exit_code"), [
    ("empty", 0, True, 0),
    ("ok", 10, True, 0),
    ("ok", 11, False, 1),
    ("partial", None, None, 1),
    ("partial", 7, None, 1),
    ("stale", 7, None, 1),
    ("denied", None, None, 1),
    ("error", None, None, 1),
])
def test_quiet_only_and_full_drill_use_domain_home_total_v3(
        mode_args, expect_attacks, state, total, within_ten, exit_code, monkeypatch, tmp_path, capsys):
    api = Mock()
    api.get.return_value = v3_home_payload(state=state, total=total)
    monkeypatch.setattr(lab, "Api", Mock(return_value=api))
    monkeypatch.setenv("SLI_OPERATOR_TOKEN", "synthetic-token")
    attack = Mock(side_effect=AssertionError("attack must not run"))
    monkeypatch.setattr(lab, "run_attack", attack)
    if expect_attacks:
        exercise_mock = Mock(side_effect=lambda _api, item, _args, _inventory: (
            lab.result_row(item, found=True, minutes=0.5, title="Тестовая проблема", telegram="accepted", count=1),
            True,
        ))
    else:
        exercise_mock = Mock(side_effect=AssertionError("exercise must not run"))
    monkeypatch.setattr(lab, "exercise", exercise_mock)
    assert lab.main(["--api-url", "https://example.test", "--domain-id", "7",
                     "--results", str(tmp_path), *mode_args]) == exit_code
    api.get.assert_called_once_with("/api/v1/home/summary", {"contract": "v3", "domain_id": 7, "tz": "UTC"})
    if expect_attacks:
        assert exercise_mock.call_count == len(lab.ATTACKS)
    else:
        attack.assert_not_called()
        exercise_mock.assert_not_called()
    report = json.loads((tmp_path / "lab-exercise.json").read_text("utf-8"))
    assert report["quiet"]["problem_count"] == total
    assert report["quiet"]["within_ten"] is within_ten
    assert report["complete"] is True
    assert len(report["attacks"]) == (len(lab.ATTACKS) if expect_attacks else 0)
    printed_total = "—" if total is None else str(total)
    assert f"проблем на главной — {printed_total}" in capsys.readouterr().out


@pytest.mark.parametrize("mode_args", [["--quiet-only"], ["--local"]])
@pytest.mark.parametrize("payload", [
    {"contract_id": "sli.home-summary.v2", "problems_found": {"state": "ok", "count": 7}},
    {"contract_id": "sli.home-summary.v3", "state": "ok", "groups": []},
])
def test_quiet_only_and_full_drill_reject_invalid_home_contract(mode_args, payload, monkeypatch, tmp_path, capsys):
    api = Mock()
    api.get.return_value = payload
    monkeypatch.setattr(lab, "Api", Mock(return_value=api))
    monkeypatch.setenv("SLI_OPERATOR_TOKEN", "synthetic-token")
    exercise_mock = Mock(side_effect=AssertionError("exercise must not run on invalid home contract"))
    monkeypatch.setattr(lab, "exercise", exercise_mock)
    assert lab.main(["--api-url", "https://example.test", "--domain-id", "7",
                     "--results", str(tmp_path), *mode_args]) == 2
    exercise_mock.assert_not_called()
    assert not (tmp_path / "lab-exercise.json").exists()
    assert "lab_exercise_failed: api_contract_invalid" in capsys.readouterr().err


@pytest.mark.parametrize("payload", [
    None,
    [],
    {"contract_id": "sli.home-summary.v2", "problems_found": {"state": "ok", "count": 7}},
    {"contract_id": "sli.home-summary.v3", "state": "ok", "total": True},
    {"contract_id": "sli.home-summary.v3", "state": "ok", "total": -1},
    {"contract_id": "sli.home-summary.v3", "state": "ok", "total": None},
    {"contract_id": "sli.home-summary.v3", "state": "ok", "total": 0},
    {"contract_id": "sli.home-summary.v3", "state": "empty", "total": 1},
    {"contract_id": "sli.home-summary.v3", "state": "denied", "total": 0},
    {"contract_id": "sli.home-summary.v3", "state": "error", "total": 0},
    {"contract_id": "sli.home-summary.v3", "state": "unknown", "total": 0},
    {"contract_id": "sli.home-summary.v3", "state": "partial"},
    {"contract_id": "sli.home-summary.v3", "state": "ok", "total": 1, "groups": ["invalid"]},
])
def test_quiet_only_rejects_malformed_home_total(payload):
    with pytest.raises(lab.ExerciseError, match="^api_contract_invalid$"):
        lab.quiet_home_snapshot(payload, START.isoformat())


def test_markdown_json_escape_untrusted_titles_and_exclude_raw_responses(responses, tmp_path):
    title = lab.safe_title("<script>|\n`synthetic-token`", "synthetic-token")
    report = {"quiet": lab.quiet_snapshot(responses["home"], START.isoformat()), "attacks": [
        lab.result_row(lab.ATTACKS[0], found=True, minutes=1.5, title=title, telegram="accepted", count=1)]}
    lab.write_results(tmp_path, report)
    table = (tmp_path / "lab-exercise.md").read_text("utf-8")
    assert "| да | 1.50 |" in table and "&lt;script&gt;&#124;" in table
    assert "synthetic-token" not in table and "&#96;" in table
    saved = (tmp_path / "lab-exercise.json").read_text("utf-8")
    assert "synthetic-token" not in saved and "192.0.2.10" not in saved


def test_powershell_restores_state_with_mocked_ad_and_services():
    shell = shutil.which("powershell.exe")
    if shell is None:
        pytest.skip("Windows PowerShell 5.1 required")
    environment = {key: value for key, value in os.environ.items() if key.casefold() != "psmodulepath"}
    result = subprocess.run([shell, "-NoProfile", "-NonInteractive", "-File", str(HERE / "exercise-contract.ps1")],
                            capture_output=True, timeout=30, env=environment)
    assert result.returncode == 0, (result.stdout + result.stderr).decode(errors="replace")
    assert b"exercise_contracts_passed" in result.stdout
    assert b"private-error" not in result.stdout + result.stderr
