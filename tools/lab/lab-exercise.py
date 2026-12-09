"""LAB acceptance exercises. Standard library only; all SLI requests are GETs.

Run with --help. Importing this module never contacts SLI or executes an attack.
"""
from __future__ import annotations

import argparse
import base64
import gzip
import html
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener


HERE = Path(__file__).resolve().parent
WINDOW_SECONDS = 300  # Acceptance criterion, never a service execution limit.
ATTACK_TIMEOUT_SECONDS = 180
QUEUE = "/api/v2/reports/security.problems/data"
FINDINGS = "/api/findings"
WORKSPACE = "/api/v1/notification-channels/workspace"
ATTACKS = (
    (1, "Подбор пароля", ("semantic.qw.password-brute-force",)),
    (2, "Подбор по многим учётным записям", ("semantic.qw.password-spray",)),
    (3, "Успешный вход после перебора", ("semantic.qw.password-brute-force", "semantic.qw.password-spray")),
    (4, "Kerberoasting", ("semantic.qw.kerberoasting",)),
    (5, "AS-REP", ("semantic.qw.asrep-roasting",)),
    (6, "Добавление в привилегированную группу", ("semantic.qw.privileged-group-addition", "semantic.security.privileged_group_member_added")),
    (7, "Очистка журнала безопасности", ("semantic.qw.security-log-cleared",)),
    (8, "Ослабление аудита", ("semantic.qw.audit-disabled", "semantic.security.audit_controls_changed")),
    (9, "Остановка агента SLI", ("semantic.qw.agent-tamper",)),
    (10, "Новая задача на контроллере домена", ("semantic.security.dc_scheduled_task_created",)),
)
REASONS = {
    "": "—",
    "attack_failed": "Имитация не выполнена",
    "cleanup_failed": "Не удалось вернуть состояние LAB; учения остановлены",
    "cleanup_unverified": "Нет подтверждения возврата состояния LAB; учения остановлены",
    "lab_simulation_busy": "На LAB уже идут учения",
    "api_unavailable": "API SLI не ответил",
    "api_contract_invalid": "Не удалось разобрать ответ API SLI",
    "not_found": "Проблема не появилась за 5 минут",
    "duplicate_problems": "Атака появилась несколькими проблемами",
    "presentation_missing": "Нет русского заголовка или действий",
    "telegram_unverified": "Нет подтверждения Telegram через API",
    "problem_time_unverified": "API SLI не подтвердил время публикации проблемы",
    "window_exceeded": "Проблема появилась позже 5 минут",
}
DIAGNOSTIC_MESSAGES = {
    "InvalidOperationException": "Operation could not be completed",
    "TimeoutException": "Operation timed out",
    "UnauthorizedAccessException": "Access denied",
}


class ExerciseError(Exception):
    """Only fixed diagnostic codes may leave a network/process boundary."""

    def __init__(self, reason, *, diagnostics=None):
        super().__init__(reason)
        self.diagnostics = diagnostics or {}


def stamp(value):
    try:
        result = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if result.tzinfo is None:
            raise ValueError()
        return result.astimezone(timezone.utc)
    except (AttributeError, TypeError, ValueError):
        raise ExerciseError("api_contract_invalid") from None


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def parse_page(payload):
    if (not isinstance(payload, dict) or payload.get("error") or
            payload.get("state") in {"error", "denied", "not_collected", "processing"} or
            not isinstance(payload.get("items"), list) or
            any(not isinstance(row, dict) for row in payload["items"]) or
            type(payload.get("has_more")) is not bool):
        raise ExerciseError("api_contract_invalid")
    cursor = payload.get("next_cursor")
    if payload["has_more"] and (not isinstance(cursor, str) or not cursor or len(cursor) > 8192):
        raise ExerciseError("api_contract_invalid")
    return payload["items"], cursor if payload["has_more"] else None


def quiet_snapshot(home, observed_at):
    try:
        count = home["problems_found"]["count"]
        state = home["problems_found"]["state"]
        if type(count) is not int or count < 0:
            raise ValueError()
    except (KeyError, TypeError, ValueError):
        raise ExerciseError("api_contract_invalid") from None
    return {"observed_at_utc": observed_at, "problem_count": count,
            "within_ten": count <= 10 if state in {"ok", "empty"} else None}


def quiet_home_snapshot(home, observed_at):
    if not isinstance(home, dict) or home.get("contract_id") != "sli.home-summary.v3" or "total" not in home:
        raise ExerciseError("api_contract_invalid")
    count = home["total"]
    state = home.get("state")
    if state not in ("ok", "empty", "partial", "stale", "denied", "error"):
        raise ExerciseError("api_contract_invalid")
    if count is not None and (type(count) is not int or count < 0):
        raise ExerciseError("api_contract_invalid")
    if (state == "ok" and not count) or (state == "empty" and count != 0) or (
            state in ("denied", "error") and count is not None):
        raise ExerciseError("api_contract_invalid")
    if "groups" in home and (
            not isinstance(home["groups"], list) or any(not isinstance(row, dict) for row in home["groups"])):
        raise ExerciseError("api_contract_invalid")
    return {"observed_at_utc": observed_at, "problem_count": count,
            "within_ten": count <= 10 if state in ("ok", "empty") else None}


def telegram_configured(payload):
    channels = payload.get("channels")
    if not isinstance(channels, list) or any(not isinstance(row, dict) for row in channels):
        raise ExerciseError("api_contract_invalid")
    telegram = [row for row in channels if row.get("kind") == "telegram"]
    if len(telegram) != 1 or type(telegram[0].get("enabled")) is not bool:
        raise ExerciseError("api_contract_invalid")
    return telegram[0]["enabled"]


def delivery_accepted_at(rows, finding_id, event_at, baseline):
    accepted = []
    for row in rows:
        if (row.get("channel") == "telegram" and row.get("object_kind") == "semantic_finding"
                and row.get("finding_id") == finding_id and row.get("state") == "accepted"
                and row.get("id") not in baseline):
            created = stamp(row.get("created_at"))
            if created >= event_at:
                finished = stamp(row.get("updated_at"))
                if finished < created:
                    raise ExerciseError("api_contract_invalid")
                accepted.append(finished)
    return min(accepted, default=None)


def object_matches(row, number, match_values):
    names = [row.get(field) for field in ("queue_participant", "target", "entity_text")]
    if number == 10:
        # The runner appends the task name after the host aliases.
        expected = {name.lstrip("\\").casefold() for name in match_values[2:] if name.strip()}
        return any(isinstance(name, str) and name.strip().lstrip("\\").casefold() in expected for name in names)

    if number in (7, 8, 9):
        names.append(row.get("source"))
    password = row.get("queue_attack")
    if isinstance(password, dict) and isinstance(password.get("accounts"), list):
        names.extend(password["accounts"])

    expected = {name.strip().casefold() for name in match_values if name.strip()}
    for name in names:
        if isinstance(name, str):
            literal = name.strip().casefold()
            if literal in expected:
                return True
            if number <= 6 and literal.rsplit("\\", 1)[-1].split("@", 1)[0] in expected:
                return True
    return False


def evidence_ids(value):
    return {entry["event_db_id"] for entry in value if isinstance(entry, dict)
            and type(entry.get("event_db_id")) is int and entry["event_db_id"] > 0}


def has_new_evidence(row, previous):
    current, old = row.get("evidence_total"), previous.get("evidence_total")
    if type(current) is int and type(old) is int and current > old >= 0:
        return True
    current, old = row.get("evidence"), previous.get("evidence")
    return isinstance(current, list) and isinstance(old, list) and bool(evidence_ids(current) - evidence_ids(old))


def problem_time(problem, previous, event_at):
    fields = ("published_at_utc", "updated_at") if previous is not None else (
        "published_at_utc", "created_at", "updated_at")
    for field in fields:
        if problem.get(field) is None:
            continue
        value = stamp(problem[field])
        if value >= event_at and (previous is None or not previous.get(field) or value > stamp(previous[field])):
            return value, field
    return None, None


def finding_detail(api, problem, domain_id, event_at, deadline):
    # The compact queue omits the update timestamp and problem description.
    payload = api.get(FINDINGS, {"source": "semantic-production", "domain": domain_id, "status": problem["status"],
                                 "time_from": event_at.isoformat(),
                                 "time_to": (event_at + timedelta(microseconds=1)).isoformat()}, deadline)
    items = payload.get("items")
    if not isinstance(items, list) or any(not isinstance(item, dict) for item in items):
        raise ExerciseError("api_contract_invalid")
    return next((item for item in items if item.get("id") == problem["id"]
                 and item.get("rule_code") == problem["rule_code"] and stamp(item.get("last_seen_utc")) == event_at), {})


def new_problems(rows, attack, baseline, started_at, match_values, *, dc_offset_seconds=0):
    earliest = started_at + timedelta(seconds=dc_offset_seconds)
    candidates = []
    for row in rows:
        if row.get("rule_code") not in attack[2] or row.get("status") not in {"new", "confirmed", "repeated"}:
            continue
        if type(row.get("id")) is not int or row["id"] <= 0:
            raise ExerciseError("api_contract_invalid")
        previous = baseline.get(row["id"])
        # updated_at alone can change because somebody assigned or closed a problem.
        last = stamp(row.get("last_seen_utc"))
        if last < earliest:
            continue
        if previous is not None and last <= stamp(previous.get("last_seen_utc")) and not has_new_evidence(row, previous):
            continue
        if not object_matches(row, attack[0], match_values):
            continue
        if attack[0] == 3:
            password = row.get("queue_attack")
            success = password.get("successful_sign_in") if isinstance(password, dict) else None
            if success is not True and (success is not None or
                                        row.get("title_code") != "security.problems.presentation.qw.password-success.title"):
                continue
        candidates.append(row)
    return candidates


def result_row(attack, *, found=False, minutes=None, title=None, telegram="unverified", reason="", count=0):
    return {"attack": attack[0], "name": attack[1], "found": found, "minutes": minutes,
            "event_at_utc": None, "problem_at_utc": None, "problem_time_source": None,
            "telegram_accepted_at_utc": None, "telegram_minutes": None,
            "title": title, "telegram": telegram, "problem_count": count, "reason": reason}


def safe_title(value, token=""):
    text = value if isinstance(value, str) else ""
    if token:
        text = text.replace(token, "[скрыто]")
    text = re.sub(r"adl_[A-Za-z0-9_-]+", "[скрыто]", text)
    return " ".join(text.split())[:512]


def stderr_diagnostics(stderr):
    if not stderr:
        return {}
    errors = []
    for line in stderr[:16384].splitlines():
        try:
            data = json.loads(line)
        except (ValueError, RecursionError):
            continue
        if not isinstance(data, dict):
            continue
        stage, kind = data.get("stage"), data.get("exception_type")
        if stage not in ("preflight", "execution", "cleanup", "transport") or not isinstance(kind, str):
            continue
        if kind in DIAGNOSTIC_MESSAGES:
            # Free-form process output can contain credentials or private host data.
            errors.append({"stage": stage, "exception_type": kind, "message": DIAGNOSTIC_MESSAGES[kind]})
            if len(errors) == 8:
                break
    return {"stderr_present": True, "stage_errors": errors}


def markdown(report):
    def cell(value):
        return html.escape(str(value), quote=False).replace("|", "&#124;").replace("`", "&#96;")

    quiet = report["quiet"]
    outcome = {True: "да", False: "нет", None: "—"}[quiet["within_ten"]]
    count = quiet["problem_count"] if quiet["problem_count"] is not None else "—"
    lines = [f"Тихое состояние ({quiet['observed_at_utc']}): проблем на главной — {count}; ≤10 — {outcome}."]
    if "dc_clock_offset_seconds" in report:
        offset = report["dc_clock_offset_seconds"]
        value = "—" if offset is None else f"{offset:+d}" if offset else "0"
        lines += ["", f"Смещение часов (контроллер − исполнитель), с — {value}."]
    lines += ["", "| Атака | Найдена | Минут | Заголовок проблемы | Telegram¹ | Итог |",
              "|---|---|---|---|---|---|"]
    labels = {"accepted": "да", "not_configured": "не настроен", "unverified": "—"}
    for row in report["attacks"]:
        delivery = labels[row["telegram"]]
        if row.get("telegram_minutes") is not None:
            delivery += f" ({row['telegram_minutes']:.2f} мин)"
        outcome = REASONS[row["reason"]]
        errors = row.get("stage_errors", [])
        if errors:
            outcome += " (" + ", ".join(f"{error['stage']} / {error['exception_type']} / {error['message']}"
                                        for error in errors) + ")"
        elif row.get("stderr_present"):
            outcome += " (есть вывод ошибок)"
        values = [f"{row['attack']}. {row['name']}", "да" if row["found"] else "нет",
                  "—" if row["minutes"] is None else f"{row['minutes']:.2f}", row["title"] or "—",
                  delivery, outcome]
        lines.append("| " + " | ".join(cell(value) for value in values) + " |")
    lines += ["", "¹ «Да» — Telegram принял сообщение по данным API SLI; прочтение получателем не проверяется."]
    return "\n".join(lines) + "\n"


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        # Never forward an operator token to another origin, even on a 302.
        raise ExerciseError("api_unavailable")


class Api:
    def __init__(self, base_url, token):
        parsed = urlsplit(base_url)
        loopback = parsed.hostname == "localhost"
        try:
            loopback |= ipaddress.ip_address(parsed.hostname).is_loopback
        except ValueError:
            pass
        if (parsed.scheme != "https" and not (parsed.scheme == "http" and loopback) or
                not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment or
                parsed.path not in {"", "/"}):
            raise ExerciseError("api_url_invalid")
        self.base = base_url.rstrip("/")
        self.token = token
        self.opener = build_opener(ProxyHandler({}), NoRedirect())

    def get(self, path, params=None, deadline=None):
        remaining = 30 if deadline is None else min(30, deadline - time.monotonic())
        if remaining <= 0:
            raise ExerciseError("window_exceeded")
        request = Request(self.base + path + ("?" + urlencode(params) if params else ""),
                          headers={"Authorization": "Bearer " + self.token, "Accept-Language": "ru",
                                   "Accept": "application/json"}, method="GET")
        try:
            with self.opener.open(request, timeout=remaining) as response:
                data = response.read(8 * 1024 * 1024 + 1)
                if len(data) > 8 * 1024 * 1024:
                    raise ExerciseError("api_contract_invalid")
                payload = json.loads(data)
                if not isinstance(payload, dict) or payload.get("error"):
                    raise ExerciseError("api_contract_invalid")
                return payload
        except (HTTPError, URLError, OSError, ValueError):
            raise ExerciseError("api_unavailable") from None

    def pages(self, path, params=None, deadline=None):
        params = dict(params or {})
        rows, cursors = [], set()
        while True:
            page, cursor = parse_page(self.get(path, params, deadline))
            rows.extend(page)
            if cursor is None:
                return rows
            if cursor in cursors:
                raise ExerciseError("api_contract_invalid")
            cursors.add(cursor)
            params["cursor"] = cursor


def _trim_inventory(inventory):
    users = [
        user for user in (inventory.get("users") or [])
        if isinstance(user, dict) and user.get("enabled") and not user.get("service")
    ][:15]
    return {
        "domain": inventory.get("domain"),
        "netbios": inventory.get("netbios"),
        "marker": inventory.get("marker"),
        "users": users,
    }


def run_attack(number, args, inventory):
    common = (HERE / "lab-common.ps1").read_text("utf-8-sig")
    attacks = (HERE / "lab-exercise-attack.ps1").read_text("utf-8-sig")
    data = base64.b64encode(
        json.dumps(_trim_inventory(inventory), ensure_ascii=True, separators=(",", ":")).encode()
    ).decode()
    script = ("[Console]::OutputEncoding = New-Object Text.UTF8Encoding($false)\n" + common + "\n" + attacks +
              "\ntry {\n$inventory = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('" + data +
              "')) | ConvertFrom-Json\nInvoke-LabExerciseAttack " + str(number) +
              " $inventory | ConvertTo-Json -Depth 6 -Compress\n} catch { "
              "'{\"executed\":false,\"restored\":true,\"reason\":\"attack_failed\",\"match_values\":[]}' }\n")
    compressed = base64.b64encode(gzip.compress(script.encode("utf-8"), mtime=0)).decode()
    # Pass the gzip-compressed script in -EncodedCommand with stdin closed:
    # Win32-OpenSSH 9.5 on LAB-DC01 hangs on large stdin ReadToEnd()/ReadLine().
    launcher = (
        f"$m=New-Object IO.MemoryStream(,[Convert]::FromBase64String('{compressed}'));"
        "$g=New-Object IO.Compression.GzipStream($m,[IO.Compression.CompressionMode]::Decompress);"
        "$r=New-Object IO.StreamReader($g,[Text.Encoding]::UTF8);"
        "$s=$r.ReadToEnd();$r.Dispose();$g.Dispose();$m.Dispose();"
        "& ([scriptblock]::Create($s))"
    )
    encoded = base64.b64encode(launcher.encode("utf-16-le")).decode()
    if len(encoded) >= 32000:
        raise ExerciseError("attack_failed")
    command = ["powershell.exe", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded]
    if args.ssh_target:
        if not re.fullmatch(r"(?:[A-Za-z0-9_.-]+@)?[A-Za-z0-9][A-Za-z0-9.-]*", args.ssh_target):
            raise ExerciseError("ssh_target_invalid")
        if not args.identity_file:
            raise ExerciseError("ssh_identity_required")
        command = ["ssh", "-i", str(args.identity_file), "-o", "BatchMode=yes", "-o",
                   "StrictHostKeyChecking=yes", "-o", "ConnectTimeout=10",
                   "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=3",
                   args.ssh_target] + command
    # The attack process and SSH do not need the SLI token.
    # A curator may launch Python from pwsh 7. Its module path breaks the
    # Windows PowerShell 5.1 security module; let 5.1 build its own defaults.
    child_env = {key: value for key, value in os.environ.items()
                 if key.casefold() not in {args.token_env.casefold(), "psmodulepath"}}
    diagnostics = {}
    try:
        with subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, env=child_env) as process:
            deadline = time.monotonic() + ATTACK_TIMEOUT_SECONDS
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    process.kill()
                    raise ExerciseError("attack_failed")
                try:
                    stdout, stderr = process.communicate(timeout=min(10, remaining))
                    break
                except subprocess.TimeoutExpired:
                    if time.monotonic() >= deadline:
                        process.kill()
                        raise ExerciseError("attack_failed") from None
                    print(f"Атака {number}: имитация выполняется; ожидаю возврата состояния LAB", file=sys.stderr, flush=True)
            diagnostics = stderr_diagnostics(stderr)
            if process.returncode:
                raise ExerciseError("attack_failed", diagnostics=diagnostics)
        result = json.loads(stdout.decode("utf-8-sig").strip())
        if (type(result.get("executed")) is not bool or type(result.get("restored")) is not bool or
                result.get("reason") not in {"", "attack_failed", "cleanup_failed", "lab_simulation_busy"} or
                not isinstance(result.get("match_values"), list) or
                any(not isinstance(v, str) or len(v) > 2048 for v in result["match_values"])):
            raise ExerciseError("attack_failed", diagnostics=diagnostics)
        return {"executed": result["executed"], "restored": result["restored"],
                "reason": result["reason"], "match_values": result["match_values"], **diagnostics}
    except (OSError, ValueError, AttributeError):
        raise ExerciseError("attack_failed", diagnostics=diagnostics) from None


def exercise(api, attack, args, inventory):
    params = {"domain": args.domain_id, "queue_view": "open", "fold": "false", "limit": 200, "tz": "UTC", "tab": "table"}
    offset_seconds = getattr(args, "dc_clock_offset_seconds", None) or 0
    dc_offset = timedelta(seconds=offset_seconds)
    baseline = {row["id"]: row for row in api.pages(QUEUE, params)}
    telegram, delivery_baseline = None, set()
    try:
        telegram = telegram_configured(api.get(WORKSPACE))
        delivery_baseline = {row["id"] for row in api.pages(WORKSPACE, {"channel": "telegram", "days": 1})}
    except ExerciseError:
        pass  # Missing read permission is not proof that the channel is unconfigured.
    start = stamp(utc_now())
    began = time.monotonic()
    deadline = began + WINDOW_SECONDS
    try:
        attempt = run_attack(attack[0], args, inventory)
    except ExerciseError as error:
        # A lost SSH connection does not prove that remote cleanup completed.
        return {**result_row(attack, reason="cleanup_unverified"), **error.diagnostics}, False
    diagnostics = {key: attempt[key] for key in ("stderr_present", "stage_errors") if key in attempt}
    if not attempt["restored"]:
        return {**result_row(attack, reason="cleanup_failed"), **diagnostics}, False
    if not attempt["executed"]:
        return {**result_row(attack, reason=attempt["reason"] or "attack_failed"), **diagnostics}, True
    row = result_row(attack, telegram="not_configured" if telegram is False else "unverified", reason="not_found")
    last_error = None
    observed = {}
    while time.monotonic() < deadline:
        print(f"Атака {attack[0]}: опрос SLI, {int(time.monotonic() - began)} с / 300 с", file=sys.stderr, flush=True)
        try:
            candidates = new_problems(api.pages(QUEUE, params, deadline), attack, baseline, start,
                                      attempt["match_values"], dc_offset_seconds=offset_seconds)
            for candidate in candidates:
                observed.setdefault(candidate["id"], candidate)
            if observed:
                problem = next(iter(observed.values()))
                finding_id = problem["id"]
                event_at = stamp(problem["last_seen_utc"])
                corrected_event_at = event_at - dc_offset
                title = safe_title(problem.get("title_text") or problem.get("title"), api.token)
                row.update(found=True, event_at_utc=event_at.isoformat(), title=title,
                           problem_count=len(observed), reason="presentation_missing")
                if len(observed) != 1:
                    row["reason"] = "duplicate_problems"
                else:
                    detail = problem
                    previous = baseline.get(finding_id)
                    problem_at, time_source = problem_time(problem, previous, corrected_event_at)
                    if not problem.get("what_happened") or problem_at is None:
                        try:
                            detail = {**problem, **finding_detail(api, problem, args.domain_id, event_at, deadline)}
                        except ExerciseError as error:
                            last_error = str(error)
                        problem_at, time_source = problem_time(detail, previous, corrected_event_at)
                    if re.search("[А-Яа-яЁё]", title) and detail.get("what_happened") and detail.get("next_text"):
                        row["reason"] = ""
                    row.update(problem_at_utc=problem_at.isoformat() if problem_at else None,
                               problem_time_source=time_source,
                               minutes=round((problem_at - corrected_event_at).total_seconds() / 60, 4) if problem_at else None)
                    if problem_at and (problem_at - corrected_event_at).total_seconds() > WINDOW_SECONDS:
                        row["reason"] = "window_exceeded"
                if telegram is not False:
                    deliveries = api.pages(WORKSPACE, {"channel": "telegram", "finding_id": finding_id, "days": 1}, deadline)
                    accepted = delivery_accepted_at(deliveries, finding_id, corrected_event_at, delivery_baseline)
                    row.update(telegram="accepted" if accepted else "unverified",
                               telegram_accepted_at_utc=accepted.isoformat() if accepted else None,
                               telegram_minutes=round((accepted - corrected_event_at).total_seconds() / 60, 4) if accepted else None)
                if (telegram is False or row["telegram"] == "accepted") and (row["minutes"] is not None or row["reason"]):
                    break
        except ExerciseError as error:
            last_error = str(error)
        time.sleep(min(args.poll_seconds, max(0, deadline - time.monotonic())))
    if row["found"] and not row["reason"]:
        if row["telegram"] == "unverified":
            row["reason"] = "telegram_unverified"
        elif row["minutes"] is None:
            row["reason"] = "problem_time_unverified"
    elif not row["found"] and last_error:
        row["reason"] = last_error
    return row, True


def write_results(directory, report):
    directory.mkdir(parents=True, exist_ok=True)
    # Fixed filenames, no API-controlled paths and no raw responses/credentials.
    (directory / "lab-exercise.json").write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    (directory / "lab-exercise.md").write_text(markdown(report), encoding="utf-8")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--api-url", required=True, help="SLI URL; HTTPS or HTTP loopback tunnel")
    parser.add_argument("--domain-id", required=True, type=int, help="SLI domain ID for LAB")
    parser.add_argument("--results", required=True, type=Path)
    parser.add_argument("--token-env", default="SLI_OPERATOR_TOKEN", help="Environment variable containing an adl_ API token")
    parser.add_argument("--quiet-only", action="store_true")
    target = parser.add_mutually_exclusive_group()
    target.add_argument("--ssh-target", help="Existing trusted SSH host for LAB-DC01")
    target.add_argument("--local", dest="on_dc", action="store_true", help="Run in Windows PowerShell 5.1 on LAB-DC01")
    parser.add_argument("--identity-file", type=Path, help="SSH key path (passed to SSH, never read by this script)")
    parser.add_argument("--poll-seconds", default=10, type=int, choices=range(1, 31), metavar="1..30")
    parser.add_argument("--dc-clock-offset-seconds", type=int,
                        help="Measured DC UTC minus runner UTC in seconds, used for report correlation")
    args = parser.parse_args(argv)
    report = None
    try:
        token = os.environ.get(args.token_env, "").strip()
        if not token or "\n" in token or "\r" in token:
            raise ExerciseError("operator_token_required")
        if args.domain_id <= 0 or not args.quiet_only and not (args.on_dc or args.ssh_target):
            raise ExerciseError("lab_target_required")
        if not args.quiet_only and args.ssh_target and not args.identity_file:
            raise ExerciseError("ssh_identity_required")
        api = Api(args.api_url, token)
        home = api.get("/api/v1/home/summary", {"contract": "v3", "domain_id": args.domain_id, "tz": "UTC"})
        report = {"schema_version": 1, "quiet": quiet_home_snapshot(home, utc_now()), "attacks": [], "complete": args.quiet_only}
        if not args.quiet_only:
            report["dc_clock_offset_seconds"] = args.dc_clock_offset_seconds
        write_results(args.results, report)
        if not args.quiet_only:
            inventory = json.loads((HERE / "lab-data.json").read_text("utf-8-sig"))
            for attack in ATTACKS:
                row, restored = exercise(api, attack, args, inventory)
                report["attacks"].append(row)
                write_results(args.results, report)
                if not restored:
                    break
            report["complete"] = len(report["attacks"]) == len(ATTACKS)
            write_results(args.results, report)
        print(markdown(report))
        passed = (report["quiet"]["within_ten"] is True if args.quiet_only
                  else all(row["found"] and not row["reason"] for row in report["attacks"]))
        return 0 if report["complete"] and passed else 1
    except ExerciseError as error:
        print("lab_exercise_failed: " + str(error), file=sys.stderr)
        return 2
    except (OSError, ValueError, KeyError, TypeError, OverflowError):
        print("lab_exercise_failed: local_or_api_contract_error", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
