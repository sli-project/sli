import json
import time

import pytest

from scripts.ci import beta_acceptance


@pytest.mark.parametrize(("line", "reason"), [
    ("SLI beta kit: SHA-256 verification failed", "installer_kit"),
    ("E: Failed to fetch https://example.invalid/private-path", "installer_apt_source"),
    ("E: Unable to correct problems, you have held broken packages.", "installer_apt_dependencies"),
    ("dpkg: error processing package sli-host (--configure):", "installer_dpkg"),
    ("unexpected diagnostic", "installer"),
])
def test_installer_failure_reports_only_a_known_reason(tmp_path, line, reason):
    log = tmp_path / "install.log"
    log.write_text(line + "\n", encoding="utf-8")

    result = beta_acceptance.probe("a" * 40, log, "installer", 3, time.monotonic())
    guest = tmp_path / "guest.json"
    guest.write_text(json.dumps(result), encoding="utf-8")
    normalized = beta_acceptance.read_guest_results(guest)

    assert normalized["install"]["status"] == "fail"
    assert normalized["install"]["reason"] == reason
    assert normalized["login"]["reason"] == normalized["quiet"]["reason"] == "not_reached"
    assert line not in json.dumps(normalized)


def test_installer_dependency_report_retains_only_bounded_package_fields(tmp_path):
    log = tmp_path / "install.log"
    log.write_text(
        " python3-psycopg:amd64 : Depends: libpq5 (>= 17.0) but 16.4-1 is to be installed\n"
        " sli : Depends: postgresql-18 but it is not going to be installed\n"
        "E: Unmet dependencies.\n"
        "unrelated installer message\n",
        encoding="utf-8",
    )
    checks = beta_acceptance.probe("a" * 40, log, "installer", 3, time.monotonic())
    checks["install"]["dependencies"].append({"package": "https://example.invalid/private-path", "dependency": "libpq5",
                                              "relation": None, "required": None, "selected": None})
    guest = tmp_path / "guest.json"
    guest.write_text(json.dumps(checks), encoding="utf-8")

    actual = beta_acceptance.read_guest_results(guest)["install"]
    assert actual["dependencies"] == [
        {"package": "python3-psycopg:amd64", "dependency": "libpq5", "relation": ">=", "required": "17.0", "selected": "16.4-1"},
        {"package": "sli", "dependency": "postgresql-18", "relation": None, "required": None, "selected": None},
    ]
    assert "unrelated installer message" not in json.dumps(actual)
    assert "private-path" not in json.dumps(actual)


def test_quiet_home_requires_an_observed_count():
    with pytest.raises(beta_acceptance.CheckFailed):
        beta_acceptance.quiet_counts({"problems": {"open_count": None}}, None)


@pytest.mark.parametrize("hygiene, other, status, reason", [
    (0, 0, "pass", None),
    (10, 0, "pass", None),
    (11, 0, "fail", "quiet_limits"),
    (0, 1, "fail", "quiet_limits"),
])
def test_check_six_reports_open_counts_and_applies_limits(hygiene, other, status, reason):
    total = hygiene + other
    home = {"domains": [], "domain_id": None, "problems": {"open_count": total, "items": []}, "weak_spots": {}}
    if total:
        home.update(domains=[{"id": 7}], domain_id=7)

    def read(params):
        assert total > 0
        assert params["domain_id"] == 7 and params["population"] == "open"
        items = [
            {"id": index, "rule_code": "qw.ad-hardening.machine-account-quota" if index <= hygiene else "unclassified"}
            for index in range(1, total + 1)
        ]
        return {"items": items, "has_more": False}

    quiet = beta_acceptance.blank_results("not_reached")["quiet"]
    beta_acceptance.check_quiet_home(home, read, quiet)

    assert quiet == {"status": status, "reason": reason, "open_count": total, "hygiene": hygiene, "other": other}


def test_quiet_home_classifies_the_entire_open_queue():
    home = {"domain_id": 7, "problems": {"open_count": 2, "items": [{"id": 1}]}, "weak_spots": {}}

    def read(params):
        assert params["domain_id"] == 7 and params["population"] == "open"
        if "cursor" not in params:
            return {
                "items": [{"id": 1, "rule_code": "qw.ad-hardening.machine-account-quota"}],
                "has_more": True,
                "next_cursor": "second-page",
            }
        assert params["cursor"] == "second-page"
        return {"items": [{"id": 2, "rule_code": "unclassified"}], "has_more": False}

    assert beta_acceptance.quiet_counts(home, read) == (1, 1)


@pytest.mark.parametrize("ids", [[1], [1, 1], [2, 3]])
def test_quiet_home_rejects_an_inconsistent_report(ids):
    home = {"domain_id": 7, "problems": {"open_count": 2, "items": [{"id": 1}]}, "weak_spots": {}}

    def read(_):
        return {"items": [{"id": row_id, "rule_code": "unclassified"} for row_id in ids], "has_more": False}

    with pytest.raises(beta_acceptance.CheckFailed):
        beta_acceptance.quiet_counts(home, read)


@pytest.mark.parametrize("vm_outcome", ["success", "failure"])
def test_report_preserves_the_three_checks_when_acceptance_fails(tmp_path, monkeypatch, vm_outcome):
    release = "beta-" + "a" * 12
    summary, outputs = tmp_path / "summary.md", tmp_path / "outputs.txt"
    for name, value in {
        "BETA_RESULTS": str(tmp_path),
        "GITHUB_STEP_SUMMARY": str(summary),
        "GITHUB_OUTPUT": str(outputs),
        "RELEASE": release,
        "COMMIT": "a" * 40,
        "KIT_SHA256": "b" * 64,
        "RELEASE_OUTCOME": "success",
        "KIT_OUTCOME": "success",
        "VM_OUTCOME": vm_outcome,
    }.items():
        monkeypatch.setenv(name, value)
    checks = beta_acceptance.blank_results("not_reached")
    checks["install"].update(status="pass", reason=None, commands=3, elapsed_ms=98_000, readiness_http=200)
    checks["quiet"].update(reason="quiet_limits", open_count=3, hygiene=2, other=1)
    (tmp_path / "guest.json").write_text(json.dumps(checks), encoding="utf-8")

    beta_acceptance.report()

    result = json.loads((tmp_path / "beta-acceptance.json").read_text(encoding="utf-8"))
    assert result["release"] == release
    assert set(result["checks"]) == {"1", "2", "6"}
    assert outputs.read_text(encoding="utf-8") == "passed=false\n"
    table = summary.read_text(encoding="utf-8")
    assert table.count("| **") == 3
    if vm_outcome == "success":
        assert result["checks"]["6"]["other"] == 1
        assert "| **PASS** | 3 commands" in table
    else:
        assert result["checks"]["1"]["commands"] is None
        assert table.count("**FAIL**") == 3
