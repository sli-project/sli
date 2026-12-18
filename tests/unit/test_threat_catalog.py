"""Compare the published coverage with the product's rule and report inventories."""

import json
import re
from datetime import date

import pytest
import yaml

from tools import threat_catalog as catalog

SERVER = catalog.ROOT / "server-dotnet/src/Sli.Server"
CONFIG = catalog.ROOT / "config"


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def entries():
    return read(catalog.SOURCE)


def references(entries, kind):
    return {key for row in entries for key in row["how_sli_sees_it"].get(kind, [])}


def test_server_problem_coverage(entries):
    # Scenario kinds are stored without the "semantic." finding prefix.
    # Read identifiers from the producers, not translated titles or documentation.
    semantic = SERVER / "Semantic"
    rules = set()
    for path in (semantic / "Detections").rglob("*.cs"):
        rules.update(re.findall(r'"((?:qw|security)\.[\w-]+)"', path.read_text(encoding="utf-8")))
    defaults = (semantic / "DefaultDetectionDefinitions.cs").read_text(encoding="utf-8")
    rules.update(re.findall(r'"scenario_kind"\s*:\s*"([^"]+)"', defaults))
    presentation = (SERVER / "Problems/ProblemPresentation.cs").read_text(encoding="utf-8")
    rules.update(re.findall(r'"(?:semantic\.)?(security\.[\w-]+)"', presentation))
    # DC catalog policies may ship before a dedicated presentation exists.
    for path in (CONFIG / "postgres_migrations").glob("*.sql"):
        if not path.name.endswith(".rollback.sql"):
            rules.update(re.findall(r'"scenario_kind"\s*:\s*"((?:security|qw)\.[\w.-]+)"',
                                    path.read_text(encoding="utf-8")))
    assert references(entries, "detections") == rules


def test_ad_and_workstation_checks(entries):
    ad = SERVER / "Ad"
    controls = read(ad / "control-templates.json")
    checks = {control["control_id"] for control in controls.values()}
    for group, templates in read(ad / "review-templates.json").items():
        checks.update(f"{group}.{key}" for key in templates)
    # Scope repeated review and inventory keys by the report that emits them.
    checks.update(f"user.{key}" for key, reason in read(ad / "user-reasons.json").items()
                  if reason["severity"] != "info")
    # Collection problems and missing inventory fields are not threats.
    quality = {"source_error", "unknown_type", "unknown_os", "unavailable_activity"}
    checks.update(f"computer.{key}" for key in read(ad / "computer-reasons.json") if key not in quality)
    hardening = (SERVER / "Reports/AdHardening.cs").read_text(encoding="utf-8")
    checks.update("ad_hardening." + key for key in re.findall(r'\bAdd\(\s*"(\w+)"', hardening))
    score = (SERVER / "Domains/HomeDomainScore.cs").read_text(encoding="utf-8")
    checks.update(re.findall(r'\bmethod\s*=\s*"([^"]+)"', score))
    overview = read(SERVER / "Workstations/definitions.json")["workstations.overview"]
    for param in overview["params"]:
        if param["key"] == "check_id":
            checks.update(option["value"] for option in param["options"])
    assert references(entries, "checks") == checks
    reports = read(SERVER / "Reporting/V2/report-definitions.json")
    assert references(entries, "reports") <= {report["key"] for report in reports}


def test_workstation_signal_events(entries):
    reader = (SERVER / "Workstations/WorkstationControlsReader.cs").read_text(encoding="utf-8")
    specs = re.findall(r'new\s*\(\s*"([\w.-]+)"\s*,\s*\[([\d,\s]+)\]', reader)
    assert references(entries, "signals") == {key for key, _ in specs}
    for key, numbers in specs:
        rows = [row for row in entries if key in row["how_sli_sees_it"].get("signals", [])]
        assert set(map(int, re.findall(r"\d+", numbers))) <= references(rows, "events"), key


def test_sigma_starter_coverage(entries):
    rules = [yaml.safe_load(path.read_text(encoding="utf-8"))
             for path in (CONFIG / "sigma/starter").rglob("*") if path.suffix in (".yml", ".yaml")]
    assert references(entries, "sigma") == {rule["id"] for rule in rules}


def test_windows_events_exist(entries):
    def event_ids(name):
        return {item["event_id"] for item in read(CONFIG / name)["entries"]}

    dc = event_ids("event_catalog.json")
    workstation = event_ids("workstations_event_catalog.json")
    # The Threats tab also consumes the workstation journal directly.
    reader = (SERVER / "Workstations/WorkstationControlsReader.cs").read_text(encoding="utf-8")
    for bucket in re.findall(r"array\[([\d,\s]+)\]", reader, re.IGNORECASE):
        workstation.update(map(int, bucket.split(",")))
    sources = {
        "dc_security": dc, "dc_other": dc, "ca_security": dc,
        "workstation": workstation | dc,
        "file_server": event_ids("file_audit_event_catalog.json"),
        "nps": event_ids("radius_event_catalog.json"),
    }
    for row in entries:
        known = set().union(*(sources.get(source, set()) for source in row["data_needed"]))
        assert references([row], "events") <= known, row["id"]


def test_status_and_evidence(entries):
    seen = set()
    for row in entries:
        key = row["id"]
        assert key and key not in seen, key
        seen.add(key)
        status = row["status"]
        assert status in catalog.STATUS, key
        assert row["area"] in catalog.AREAS, key
        assert row["data_needed"] and set(row["data_needed"]) <= catalog.DATA.keys(), key
        assert all(re.fullmatch(r"T\d{4}(?:\.\d{3})?", technique) for technique in row["attack"]), key
        how = row["how_sli_sees_it"]
        assert how.keys() <= {"detections", "checks", "reports", "signals", "sigma", "events", "attributes", "detail"}, key
        assert bool(how.get("events") or how.get("attributes")) == (status != "not_covered"), key
        if how:
            assert any(how.get(group) for group in ("detections", "checks", "reports", "signals", "sigma")), key
        assert bool(how) == bool(row["shown_as"]) == (status != "not_covered"), key
        assert ("verification" in row) == (status == "verified_lab"), key
        if proof := row.get("verification"):
            date.fromisoformat(proof["date"])
            assert "round" not in proof or proof["round"] > 0, key
        for lang in ("en", "ru"):
            assert row["title_" + lang].strip(), key
            for value in (row["shown_as"], how.get("detail"), row.get("verification"), row["gap"]):
                if value:
                    assert value[lang].strip() and "\n" not in value[lang], key
            if status in ("partial", "not_covered"):
                assert row["gap"].get(lang), key


@pytest.mark.parametrize("language", ["en", "ru"])
def test_published_page_matches_catalog(entries, language):
    page = catalog.ROOT / "docs" / f"THREATS.{language}.md"
    assert page.read_text(encoding="utf-8") == catalog.render(entries, language)
