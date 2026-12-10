"""LAB acceptance exercises. Standard library only; all SLI requests are GETs.

Run with --help. Importing this module never contacts SLI or executes an attack.
"""
from __future__ import annotations

import argparse
import base64
import gzip
import html
import http.client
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
WINDOW_SECONDS = 300  # Beta criterion: a problem within 5 minutes; never a service execution limit.
POLL_LIMIT_SECONDS = 900  # Keep polling past the criterion to report the real delay of late problems.
TELEGRAM_WAIT_SECONDS = 120  # After the problem appears, wait this long for the Telegram delivery.
ATTACK_TIMEOUT_SECONDS = 180
API_RETRY_DELAYS = (2, 4, 8)  # Three retries of a transient API failure.
TRANSIENT_HTTP = frozenset({408, 425, 429, 500, 502, 503, 504})
# Before an attack nothing on LAB has changed, so an unreachable stand is waited
# for. Stand upgrades on 10.12 held the API down for up to 51 minutes.
API_OUTAGE_WAIT_SECONDS = 3600
API_OUTAGE_POLL_SECONDS = 30
CLOSED_STATUSES = frozenset({"closed", "resolved", "dismissed", "false_positive"})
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
    "not_found": "Проблема не появилась за 15 минут",
    "duplicate_problems": "Атака появилась несколькими проблемами",
    "presentation_missing": "Нет русского заголовка или действий",
    "telegram_unverified": "Нет подтверждения Telegram через API",
    "window_exceeded": "Проблема появилась позже 5 минут",
    "open_problem_not_updated": "Открытая проблема по этому объекту уже была и не обновилась",
}
# Stage names written by lab-exercise-attack.ps1. Anything else on stderr is ignored.
STAGES = frozenset({
    "preflight", "execution", "cleanup", "transport", "create_user", "create_service_user", "failed_bind", "unlock",
    "success_bind", "service_ticket", "group_add", "group_restore", "log_backup", "log_clear",
    "audit_read", "audit_disable", "audit_restore", "agent_stop", "agent_restore", "task_register", "task_restore",
})
EXCEPTION_TYPE = re.compile(r"[A-Za-z_][A-Za-z0-9_.`+]{0,159}")
STAGE_CODE = re.compile(r"(?:exercise|lab)_[a-z0-9_]{1,60}")
ISO_TIME = re.compile(r"(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2})(?:[.,](\d{1,9}))?(Z|[+-]\d{2}(?::?\d{2})?)", re.I)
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


def contract_error(check):
    """The check names the rejected field or rule, never the rejected value."""
    return ExerciseError("api_contract_invalid", diagnostics={"contract_check": check})


def stamp(value, check="timestamp"):
    # Any ISO-8601 offset and 1-9 fraction digits: the API sends +00:00 and +07:00
    # rows with 5 or 6 digits, which Python 3.10 fromisoformat() rejects, and some
    # rows in PostgreSQL text form ("2026-12-10 14:07:22.249528+07").
    match = ISO_TIME.fullmatch(value.strip()) if isinstance(value, str) else None
    if match is None:
        raise contract_error(check)
    day, clock, fraction, zone = match.groups()
    zone = "+00:00" if zone.upper() == "Z" else zone if ":" in zone else zone[:3] + ":" + (zone[3:] or "00")
    try:
        result = datetime.fromisoformat(f"{day}T{clock}.{(fraction or '')[:6].ljust(6, '0')}{zone}")
    except ValueError:
        raise contract_error(check) from None
    return result.astimezone(timezone.utc)


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def parse_page(payload):
    if not isinstance(payload, dict):
        raise contract_error("page.type")
    if payload.get("error"):
        raise contract_error("page.error")
    if payload.get("state") in {"error", "denied", "not_collected", "processing"}:
        raise contract_error("page.state")
    if not isinstance(payload.get("items"), list) or any(not isinstance(row, dict) for row in payload["items"]):
        raise contract_error("page.items")
    if type(payload.get("has_more")) is not bool:
        raise contract_error("page.has_more")
    cursor = payload.get("next_cursor")
    if payload["has_more"] and (not isinstance(cursor, str) or not cursor or len(cursor) > 8192):
        raise contract_error("page.next_cursor")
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
    # The drill object: its synthetic account (sAMAccountName, SID or DN), the DC
    # host for attacks 7-9, or the temporary task name for attack 10.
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
        raise contract_error("findings.items")
    return next((item for item in items if item.get("id") == problem["id"]
                 and item.get("rule_code") == problem["rule_code"]
                 and stamp(item.get("last_seen_utc"), "findings.last_seen_utc") == event_at), {})


def new_problems(rows, attack, baseline, started_at, match_values, *, dc_offset_seconds=0, rejected=None):
    """Rows of the attack's rules that are new or updated after the start and name the drill object.

    started_at plus dc_offset_seconds is the attack start on the DC clock; problem
    timestamps come from DC events. An already open problem (the permanent LAB
    brute force and spray) counts only when it advanced after the start AND names
    the drill object, so background activity alone never passes. A row of the
    attack's rules that fails a check is skipped and counted in rejected[check].
    """
    earliest = started_at + timedelta(seconds=dc_offset_seconds)
    candidates = []
    for row in rows:
        if row.get("rule_code") not in attack[2] or row.get("status") in CLOSED_STATUSES:
            continue
        try:
            if type(row.get("id")) is not int or row["id"] <= 0:
                raise contract_error("row.id")
            previous = baseline.get(row["id"])
            # updated_at alone can change because somebody assigned or closed a problem.
            last = stamp(row.get("last_seen_utc"), "row.last_seen_utc")
            if last < earliest:
                continue
            if (previous is not None and last <= stamp(previous.get("last_seen_utc"), "baseline.last_seen_utc")
                    and not has_new_evidence(row, previous)):
                continue
        except ExerciseError as error:
            if rejected is None:
                raise
            check = error.diagnostics.get("contract_check", "row")
            rejected[check] = rejected.get(check, 0) + 1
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


def open_unchanged(rows, attack, match_values):
    """Open problems of the attack's rules about the drill object that did not advance.

    A repeat on a host with an open problem (attacks 7-9 target the DC itself) may
    be folded into it without updating it; that is not the same as nothing found.
    """
    return [row["id"] for row in rows if row.get("rule_code") in attack[2] and type(row.get("id")) is int
            and row.get("status") not in CLOSED_STATUSES and object_matches(row, attack[0], match_values)]


def result_row(attack, *, found=False, minutes=None, title=None, telegram="unverified", reason="", count=0):
    # found: the problem appeared within WINDOW_SECONDS; late: it appeared later,
    # within POLL_LIMIT_SECONDS, and minutes holds the real delay.
    return {"attack": attack[0], "name": attack[1], "found": found, "late": False, "minutes": minutes,
            "event_at_utc": None, "problem_at_utc": None, "problem_time_source": None, "problem_id": None,
            "telegram_accepted_at_utc": None, "telegram_minutes": None,
            "title": title, "telegram": telegram, "problem_count": count, "reason": reason}


def safe_title(value, token=""):
    text = value if isinstance(value, str) else ""
    if token:
        text = text.replace(token, "[скрыто]")
    text = re.sub(r"adl_[A-Za-z0-9_-]+", "[скрыто]", text)
    return " ".join(text.split())[:512]


def stderr_diagnostics(stderr):
    """Stage-tagged errors from lab-exercise-attack.ps1: one JSON object per stderr line.

    Only an allowlisted stage, a .NET type name, a fixed exercise_/lab_ code and
    integer error codes are kept. Free-form process output can contain
    credentials or private host data, so any other text is dropped.
    """
    if not stderr:
        return {}
    errors = []
    for line in stderr[:65536].splitlines():
        try:
            data = json.loads(line)
        except (ValueError, RecursionError):
            continue
        if not isinstance(data, dict):
            continue
        stage, kind = data.get("stage"), data.get("exception_type")
        if stage not in STAGES or not isinstance(kind, str) or not EXCEPTION_TYPE.fullmatch(kind):
            continue
        entry = {"stage": stage, "exception_type": kind}
        message = DIAGNOSTIC_MESSAGES.get(kind.rsplit(".", 1)[-1])
        if message:
            entry["message"] = message
        code = data.get("code")
        if isinstance(code, str) and STAGE_CODE.fullmatch(code):
            entry["code"] = code
        for field in ("native_error", "hresult"):
            if type(data.get(field)) is int and abs(data[field]) < 2 ** 32:
                entry[field] = data[field]
        errors.append(entry)
        if len(errors) == 8:
            break
    return {"stderr_present": True, "stage_errors": errors}


def describe_failure(row):
    parts = []
    for error in row.get("stage_errors", []):
        text = f"{error['stage']} / {error['exception_type']}"
        if error.get("code"):
            text += f" / {error['code']}"
        if "native_error" in error:
            text += f" / код {error['native_error']}"
        elif "hresult" in error and not error.get("code"):
            text += f" / 0x{error['hresult'] & 0xFFFFFFFF:08X}"
        if error.get("message"):
            text += f" / {error['message']}"
        parts.append(text)
    api_error = row.get("api_error") or {}
    if api_error.get("http_status"):
        parts.append(f"HTTP {api_error['http_status']}")
    elif api_error.get("exception_type"):
        parts.append(api_error["exception_type"])
    if api_error.get("api_attempts"):
        parts.append(f"попыток {api_error['api_attempts']}")
    gap_names = {"title": "русский заголовок", "what_happened": "«что случилось»", "next_text": "«что сделать»"}
    gaps = [gap_names[name] for name in row.get("presentation_gaps", []) if name in gap_names]
    if gaps:
        parts.append("нет: " + ", ".join(gaps))
    if row.get("open_problem_id"):
        parts.append(f"проблема {row['open_problem_id']}")
    checks = row.get("contract_checks") or {}
    parts.extend(f"проверка {name} ×{count}" for name, count in sorted(checks.items()))
    if row.get("telegram_check"):
        parts.append(f"Telegram: {row['telegram_check']}")
    if not parts and row.get("stderr_present") and row["reason"] in {"attack_failed", "cleanup_failed", "cleanup_unverified"}:
        parts.append("есть вывод ошибок")
    if row.get("api_wait_seconds"):
        parts.append(f"API ждали перед атакой {row['api_wait_seconds'] // 60} мин")
    if row.get("security_backup_path"):
        parts.append(f"резервная копия журнала: {row['security_backup_path']}")
    return parts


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
        if offset is not None and report.get("dc_clock_offset_uncertainty_seconds") is not None:
            value += f" ±{report['dc_clock_offset_uncertainty_seconds']}"
        lines += ["", f"Смещение часов (контроллер − исполнитель), с — {value}."]
    lines += ["", "| Атака | Найдена за 5 мин | Минут | Проблема | Заголовок проблемы | Telegram¹ | Итог |",
              "|---|---|---|---|---|---|---|"]
    labels = {"accepted": "да", "not_configured": "не настроен", "unverified": "—"}
    for row in report["attacks"]:
        delivery = labels[row["telegram"]]
        if row.get("telegram_minutes") is not None:
            delivery += f" ({row['telegram_minutes']:.2f} мин)"
        outcome = REASONS[row["reason"]]
        details = describe_failure(row)
        if details:
            outcome += " (" + "; ".join(details) + ")"
        found = "да" if row["found"] else "поздно" if row.get("late") else "нет"
        values = [f"{row['attack']}. {row['name']}", found,
                  "—" if row["minutes"] is None else f"{row['minutes']:.2f}",
                  row.get("problem_id") or "—", row["title"] or "—", delivery, outcome]
        lines.append("| " + " | ".join(cell(value) for value in values) + " |")
    lines += ["", "Минуты — от события атаки на контроллере (с поправкой на часы контроллера) до первого опроса, "
              "в котором проблема видна в очереди SLI (её читает главная); точность — интервал опроса. "
              "Опрос идёт до 15 минут, «поздно» — проблема появилась позже 5 минут.",
              "¹ «Да» — Telegram принял сообщение по данным API SLI; прочтение получателем не проверяется."]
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
        """GET with three retries of transient failures (connection, timeout, 408/429/5xx).

        A failure keeps only the HTTP status or the exception class and the number
        of attempts: messages and URLs can carry the token or private host data.
        """
        url = self.base + path + ("?" + urlencode(params) if params else "")
        failure = {}
        for attempt in range(len(API_RETRY_DELAYS) + 1):
            if attempt:
                delay = API_RETRY_DELAYS[attempt - 1]
                if deadline is not None and time.monotonic() + delay >= deadline:
                    break
                time.sleep(delay)
            remaining = 30 if deadline is None else min(30, deadline - time.monotonic())
            if remaining <= 0:
                if not failure:
                    raise ExerciseError("poll_deadline")
                break
            request = Request(url, headers={"Authorization": "Bearer " + self.token, "Accept-Language": "ru",
                                            "Accept": "application/json"}, method="GET")
            try:
                with self.opener.open(request, timeout=remaining) as response:
                    data = response.read(8 * 1024 * 1024 + 1)
            except ExerciseError:
                raise  # A redirect is refused, never retried.
            except HTTPError as error:
                failure = {"http_status": error.code, "api_attempts": attempt + 1}
                if error.fp is not None:
                    error.close()
                if error.code not in TRANSIENT_HTTP:
                    break
                continue
            except (URLError, OSError, http.client.HTTPException) as error:
                cause = error.reason if isinstance(error, URLError) and isinstance(error.reason, BaseException) else error
                failure = {"exception_type": type(cause).__name__, "api_attempts": attempt + 1}
                continue
            if len(data) > 8 * 1024 * 1024:
                raise contract_error("response.size")
            try:
                payload = json.loads(data)
            except (ValueError, RecursionError):
                raise contract_error("response.json") from None
            if not isinstance(payload, dict):
                raise contract_error("response.type")
            if payload.get("error"):
                raise contract_error("response.error")
            return payload
        raise ExerciseError("api_unavailable", diagnostics={"api_error": failure})

    def pages(self, path, params=None, deadline=None):
        params = dict(params or {})
        rows, cursors = [], set()
        while True:
            page, cursor = parse_page(self.get(path, params, deadline))
            rows.extend(page)
            if cursor is None:
                return rows
            if cursor in cursors:
                raise contract_error("page.next_cursor_repeated")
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
    script = ("[Console]::OutputEncoding = New-Object Text.UTF8Encoding($false)\n"
              "$ProgressPreference = 'SilentlyContinue'\n" + common + "\n" + attacks +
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
    command = _lab_command(args, encoded)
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
        started = result.get("started_at_utc")
        try:
            started = stamp(started, "attack.started_at_utc").isoformat() if started is not None else None
        except ExerciseError:
            started = None
        backup = result.get("security_backup_path")
        extra = {"security_backup_path": backup} if isinstance(backup, str) and 0 < len(backup) <= 2048 else {}
        return {"executed": result["executed"], "restored": result["restored"], "started_at_utc": started,
                "reason": result["reason"], "match_values": result["match_values"], **extra, **diagnostics}
    except (OSError, ValueError, AttributeError):
        raise ExerciseError("attack_failed", diagnostics=diagnostics) from None


def _api_failure(error):
    return {key: value for key, value in error.diagnostics.items() if key in ("api_error", "contract_check")}


def _row_failure(row, error):
    """Attach the fixed reason and its diagnostics (status, class or check; never values)."""
    row["reason"] = str(error) if str(error) in REASONS else "api_unavailable"
    diagnostics = _api_failure(error)
    if diagnostics.get("api_error"):
        row["api_error"] = diagnostics["api_error"]
    if diagnostics.get("contract_check"):
        row.setdefault("contract_checks", {})[diagnostics["contract_check"]] = 1
    return row


def stand_down(error):
    """True for a connection failure or transient HTTP status, not for a refusal or bad data."""
    failure = error.diagnostics.get("api_error") or {}
    return str(error) == "api_unavailable" and (
        "exception_type" in failure or failure.get("http_status") in TRANSIENT_HTTP)


def read_baseline(api, params, number):
    """Open queue before the attack; waits out a stand restart. Returns (rows by id, seconds waited)."""
    began = time.monotonic()
    while True:
        try:
            rows = api.pages(QUEUE, params)
            return {row["id"]: row for row in rows if type(row.get("id")) is int}, int(time.monotonic() - began)
        except ExerciseError as error:
            waited = time.monotonic() - began
            if not stand_down(error) or waited >= API_OUTAGE_WAIT_SECONDS:
                raise
            print(f"Атака {number}: API SLI недоступен, жду перед атакой ({int(waited)} с / "
                  f"{API_OUTAGE_WAIT_SECONDS} с)", file=sys.stderr, flush=True)
            time.sleep(API_OUTAGE_POLL_SECONDS)


def exercise(api, attack, args, inventory):
    params = {"domain": args.domain_id, "queue_view": "open", "fold": "false", "limit": 200, "tz": "UTC", "tab": "table"}
    offset_seconds = getattr(args, "dc_clock_offset_seconds", None) or 0
    poll_seconds = getattr(args, "poll_seconds", 10)
    dc_offset = timedelta(seconds=offset_seconds)
    try:
        baseline, api_wait_seconds = read_baseline(api, params, attack[0])
    except ExerciseError as error:
        # Nothing has run on LAB yet, so the state is intact.
        row = _row_failure(result_row(attack), error)
        if stand_down(error):
            row["api_wait_seconds"] = API_OUTAGE_WAIT_SECONDS
        return row, True
    telegram, delivery_baseline, telegram_check = None, set(), None
    try:
        telegram = telegram_configured(api.get(WORKSPACE))
        delivery_baseline = {row["id"] for row in api.pages(WORKSPACE, {"channel": "telegram", "days": 1})}
    except ExerciseError as error:
        # Missing read permission is not proof that the channel is unconfigured.
        telegram = None
        failure = error.diagnostics.get("api_error") or {}
        telegram_check = (f"HTTP {failure['http_status']}" if failure.get("http_status")
                          else failure.get("exception_type") or error.diagnostics.get("contract_check") or str(error))
    start = stamp(utc_now())
    began = time.monotonic()
    deadline = began + POLL_LIMIT_SECONDS
    try:
        attempt = run_attack(attack[0], args, inventory)
    except ExerciseError as error:
        # A lost SSH connection does not prove that remote cleanup completed.
        return {**result_row(attack, reason="cleanup_unverified"), **error.diagnostics}, False
    diagnostics = {key: attempt[key] for key in ("stderr_present", "stage_errors", "security_backup_path")
                   if key in attempt}
    if not attempt["restored"]:
        return {**result_row(attack, reason="cleanup_failed"), **diagnostics}, False
    if not attempt["executed"]:
        return {**result_row(attack, reason=attempt["reason"] or "attack_failed"), **diagnostics}, True
    # The DC's own start time gates DC event timestamps exactly; the runner start
    # plus the measured offset is the fallback. One second absorbs rounding.
    if attempt.get("started_at_utc"):
        gate, gate_offset = stamp(attempt["started_at_utc"]) - timedelta(seconds=1), 0
    else:
        gate, gate_offset = start, offset_seconds
    row = result_row(attack, telegram="not_configured" if telegram is False else "unverified", reason="not_found")
    if telegram_check:
        row["telegram_check"] = telegram_check
    if diagnostics.get("security_backup_path"):
        row["security_backup_path"] = diagnostics["security_backup_path"]
    if api_wait_seconds:
        row["api_wait_seconds"] = api_wait_seconds
    last_error = None
    observed = {}
    rejected = {}
    last_rows = []
    found_at = None
    while time.monotonic() < deadline:
        elapsed = int(time.monotonic() - began)
        print(f"Атака {attack[0]}: опрос SLI, {elapsed} с / {POLL_LIMIT_SECONDS} с", file=sys.stderr, flush=True)
        try:
            rows = api.pages(QUEUE, params, deadline)
            seen_at = stamp(utc_now())
            last_error = None
            last_rows = rows
            for candidate in new_problems(rows, attack, baseline, gate, attempt["match_values"],
                                          dc_offset_seconds=gate_offset, rejected=rejected):
                observed.setdefault(candidate["id"], (candidate, seen_at))
            if observed:
                problem, problem_seen_at = next(iter(observed.values()))
                finding_id = problem["id"]
                event_at = stamp(problem["last_seen_utc"], "row.last_seen_utc")
                corrected_event_at = event_at - dc_offset
                title = safe_title(problem.get("title_text") or problem.get("title"), api.token)
                row.update(event_at_utc=event_at.isoformat(), title=title, problem_id=finding_id,
                           problem_count=len(observed), reason="presentation_missing")
                detail = problem
                previous = baseline.get(finding_id)
                problem_at, time_source = problem_time(problem, previous, corrected_event_at)
                if not problem.get("what_happened") or problem_at is None:
                    try:
                        detail = {**problem, **finding_detail(api, problem, args.domain_id, event_at, deadline)}
                    except ExerciseError as error:
                        if str(error) != "poll_deadline":
                            last_error = error
                    problem_at, time_source = problem_time(detail, previous, corrected_event_at)
                # The home page reads this queue, so the poll that first saw the problem
                # is when it appeared (upper bound, poll-interval resolution). The
                # finding's own timestamp can be minutes earlier than the queue (10.12:
                # updated_at +3.3 min, visible in the queue +7 min); it is kept as info.
                if problem_at is not None:
                    row.update(server_at_utc=problem_at.isoformat(), server_time_source=time_source,
                               server_minutes=round((problem_at - corrected_event_at).total_seconds() / 60, 4))
                # A problem cannot be visible before its event; a negative value is only
                # the clock-offset uncertainty.
                delay = max(0.0, (problem_seen_at - corrected_event_at).total_seconds())
                late = delay > WINDOW_SECONDS
                row.update(found=not late, late=late, minutes=round(delay / 60, 4),
                           problem_at_utc=problem_seen_at.isoformat(), problem_time_source="observed")
                gaps = [name for name, present in (
                    ("title", re.search("[А-Яа-яЁё]", title)), ("what_happened", detail.get("what_happened")),
                    ("next_text", detail.get("next_text"))) if not present]
                row.pop("presentation_gaps", None)
                if late:
                    row["reason"] = "window_exceeded"
                elif len(observed) != 1:
                    row["reason"] = "duplicate_problems"
                elif gaps:
                    row["presentation_gaps"] = gaps
                else:
                    row["reason"] = ""
                if found_at is None:
                    found_at = time.monotonic()
                if telegram is True:
                    deliveries = api.pages(WORKSPACE, {"channel": "telegram", "finding_id": finding_id, "days": 1}, deadline)
                    accepted = delivery_accepted_at(deliveries, finding_id, corrected_event_at, delivery_baseline)
                    row.update(telegram="accepted" if accepted else "unverified",
                               telegram_accepted_at_utc=accepted.isoformat() if accepted else None,
                               telegram_minutes=round((accepted - corrected_event_at).total_seconds() / 60, 4) if accepted else None)
                if (telegram is not True or row["telegram"] == "accepted"
                        or time.monotonic() - found_at >= TELEGRAM_WAIT_SECONDS):
                    break
        except ExerciseError as error:
            if str(error) != "poll_deadline":
                last_error = error
        time.sleep(min(poll_seconds, max(0, deadline - time.monotonic())))
    if rejected:
        row["contract_checks"] = dict(sorted(rejected.items()))
    if row["problem_id"] is not None:
        if not row["reason"] and telegram is not False and row["telegram"] != "accepted":
            row["reason"] = "telegram_unverified"
    elif last_error is not None:
        _row_failure(row, last_error)
    elif rejected:
        row["reason"] = "api_contract_invalid"
    elif stale := open_unchanged(last_rows, attack, attempt["match_values"]):
        row.update(reason="open_problem_not_updated", open_problem_id=stale[0])
    return row, True


def write_results(directory, report):
    directory.mkdir(parents=True, exist_ok=True)
    # Fixed filenames, no API-controlled paths and no raw responses/credentials.
    (directory / "lab-exercise.json").write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    (directory / "lab-exercise.md").write_text(markdown(report), encoding="utf-8")


def _lab_command(args, encoded):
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
    return command


def measure_dc_offset(args, samples=3):
    """DC UTC minus runner UTC, seconds, from the sample with the shortest round trip.

    LAB-DC01 is not time-synchronised with the runner (about -42 s on 10.12), and
    problem timestamps come from DC events. Returns (offset, uncertainty) or (None, None).
    """
    encoded = base64.b64encode("[DateTime]::UtcNow.ToString('o')".encode("utf-16-le")).decode()
    command = _lab_command(args, encoded)
    child_env = {key: value for key, value in os.environ.items()
                 if key.casefold() not in {args.token_env.casefold(), "psmodulepath"}}
    best = None
    for _ in range(samples):
        try:
            before = datetime.now(timezone.utc)
            result = subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True, env=child_env, timeout=60)
            after = datetime.now(timezone.utc)
            lines = result.stdout.decode("utf-8", "replace").strip().splitlines()
            if result.returncode or not lines:
                continue
            remote = stamp(lines[-1], "dc.utc_now")
        except (OSError, subprocess.SubprocessError, ExerciseError):
            continue
        trip = (after - before).total_seconds()
        if best is None or trip < best[1]:
            best = ((remote - (before + (after - before) / 2)).total_seconds(), trip)
    if best is None:
        return None, None
    return int(round(best[0])), int(round(best[1] / 2 + 0.5))


def selected_attacks(text):
    if not text:
        return ATTACKS
    numbers = {int(part) for part in text.split(",") if part.strip().isdigit()}
    chosen = tuple(attack for attack in ATTACKS if attack[0] in numbers)
    if not chosen or len(chosen) != len([part for part in text.split(",") if part.strip()]):
        raise ExerciseError("attacks_invalid")
    return chosen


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
                        help="DC UTC minus runner UTC in seconds; measured over SSH when omitted")
    parser.add_argument("--attacks", default=os.environ.get("SLI_LAB_ATTACKS", ""),
                        help="Comma-separated attack numbers for a partial drill (default: all; env SLI_LAB_ATTACKS)")
    args = parser.parse_args(argv)
    # The report has symbols outside the Windows console code page (≤, ±, ¹);
    # printing must not turn a written report into a failed run.
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    report = None
    try:
        token = os.environ.get(args.token_env, "").strip()
        if not token or "\n" in token or "\r" in token:
            raise ExerciseError("operator_token_required")
        if args.domain_id <= 0 or not args.quiet_only and not (args.on_dc or args.ssh_target):
            raise ExerciseError("lab_target_required")
        if not args.quiet_only and args.ssh_target and not args.identity_file:
            raise ExerciseError("ssh_identity_required")
        attacks = selected_attacks(args.attacks)
        api = Api(args.api_url, token)
        home = api.get("/api/v1/home/summary", {"contract": "v3", "domain_id": args.domain_id, "tz": "UTC"})
        report = {"schema_version": 1, "quiet": quiet_home_snapshot(home, utc_now()), "attacks": [], "complete": args.quiet_only}
        if not args.quiet_only:
            if args.dc_clock_offset_seconds is None and args.ssh_target:
                offset, uncertainty = measure_dc_offset(args)
                args.dc_clock_offset_seconds = offset
                report["dc_clock_offset_uncertainty_seconds"] = uncertainty
            report["dc_clock_offset_seconds"] = args.dc_clock_offset_seconds
        write_results(args.results, report)
        if not args.quiet_only:
            inventory = json.loads((HERE / "lab-data.json").read_text("utf-8-sig"))
            for attack in attacks:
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
