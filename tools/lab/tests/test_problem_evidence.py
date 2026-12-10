import json
from pathlib import Path

import pytest

from tools.lab import problem_evidence as evidence


CAPTURE = Path(__file__).with_name("captured-problems.json")
START = "2026-12-10T01:29:00Z"
ASREP = "semantic.qw.asrep-roasting"
LAB_ACCOUNT = "lab.x2174e434549143"


@pytest.fixture
def page():
    return json.loads(CAPTURE.read_text(encoding="utf-8"))


@pytest.mark.parametrize("rule, name, finding_id, last_seen", [
    (ASREP, LAB_ACCOUNT.upper(), 101409, "2026-12-10T01:29:16.289810+00:00"),
    ("semantic.qw.privileged-group-addition", "LAB.X1E54EF475BB844", 101417, "2026-12-10T01:34:17.080817+00:00"),
    ("semantic.security.dc_scheduled_task_created", "sli-lab-exercise-62937744e8a549e4ad81280962b6ed35",
     101424, "2026-12-10T01:49:28.752145+00:00"),
    ("semantic.qw.password-brute-force", "administrator", 1688, "2026-12-10T01:50:15.783640+00:00"),
])
def test_captured_rows(page, rule, name, finding_id, last_seen):
    result = evidence.evaluate(page, rule, name, START)
    assert result == {"has_more": True, "problems": [
        {"id": finding_id, "last_seen_utc": last_seen, "found": None, "minutes": None},
    ]}


def test_unrelated_brute_force_row_does_not_match_the_lab_account(page):
    assert evidence.evaluate(page, "semantic.qw.password-brute-force", LAB_ACCOUNT, START)["problems"] == []


def test_actor_text_and_corrected_start_are_used(page):
    row = page["items"][0]
    row.update(queue_participant=LAB_ACCOUNT + "1", actor_text="DEMO\\" + LAB_ACCOUNT)
    start = "2026-12-10T01:29:20.289810Z"
    assert evidence.evaluate(page, ASREP, LAB_ACCOUNT, start, clock_offset_seconds=4)["problems"]
    assert not evidence.evaluate(page, ASREP, LAB_ACCOUNT, start, clock_offset_seconds=3)["problems"]
    row["actor_text"] = None
    assert not evidence.evaluate(page, ASREP, LAB_ACCOUNT, START)["problems"]


@pytest.mark.parametrize("value", ["2026-12-10T08:50:15.78364099+0700", "2026-12-10T08:50:15.78364+07"])
def test_timestamp_accepts_variable_precision_and_offsets(value):
    assert evidence.timestamp(value, "last_seen_utc").isoformat() == "2026-12-10T01:50:15.783640+00:00"


@pytest.mark.parametrize("field, value, error", [
    ("id", "private-id", "row:id"),
    ("last_seen_utc", "private-value", "timestamp:last_seen_utc"),
    ("actor_text", ["private-value"], "object_matches:actor_text"),
])
def test_cli_contract_error_contains_only_check_and_field(page, field, value, error, tmp_path, capsys):
    page["items"][0].update(queue_participant=None, **{field: value})
    path = tmp_path / "capture.json"
    path.write_text(json.dumps(page), encoding="utf-8")

    assert evidence.main([str(path), "--rule-code", ASREP, "--object-name", LAB_ACCOUNT, "--started-at", START]) == 2
    assert json.loads(capsys.readouterr().out) == {"contract_error": error}


@pytest.mark.parametrize("finding_id, name, created_at, minute_text, found", [
    (101409, LAB_ACCOUNT, "2026-12-10T01:32:12Z", "2.93", True),
    (101409, LAB_ACCOUNT, "2026-12-10T01:34:16.289810Z", "5.00", True),
    (101417, "lab.x1e54ef475bb844", "2026-12-10T01:39:28Z", "5.18", False),
    (101424, "SLI-Lab-Exercise-62937744e8a549e4ad81280962b6ed35", "2026-12-10T01:54:42Z", "5.22", False),
])
def test_reports_real_publication_delay(page, finding_id, name, created_at, minute_text, found):
    # The curator recorded findings.created_at separately from the API page.
    row = next(item for item in page["items"] if item["id"] == finding_id)
    row["created_at"] = created_at
    result = evidence.evaluate(page, row["rule_code"], name, START)
    assert result["problems"][0]["found"] is found
    assert f"| {minute_text} |" in evidence.markdown(result)
    assert ("позже 5 мин" in evidence.markdown(result)) is not found
