"""Check detection evidence in a saved security.problems JSON page."""

import argparse
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import re


ACCEPTANCE_SECONDS = 300
SCHEDULED_TASK_RULE = "semantic.security.dc_scheduled_task_created"


class ContractError(ValueError):
    def __init__(self, check, field):
        super().__init__(f"{check}:{field}")


def timestamp(value, field):
    if not isinstance(value, str):
        raise ContractError("timestamp", field)
    # Python 3.10 requires three or six fractional digits and an extended offset.
    value = re.sub(r"[.,](\d+)(?=Z$|[+-])", lambda match: "." + match[1][:6].ljust(6, "0"), value)
    offset = re.search(r"[T ].*?([+-])(\d{2}):?(\d{2})?:?(\d{2})?$", value)
    if value.endswith("Z"):
        value = value[:-1] + "+00:00"
    elif offset:
        sign, hours, minutes, seconds = offset.groups()
        value = value[:offset.start(1)] + f"{sign}{hours}:{minutes or '00'}"
        if seconds is not None:
            value += f":{seconds}"
    try:
        result = datetime.fromisoformat(value)
        if result.tzinfo is not None:
            return result.astimezone(timezone.utc)
    except (ValueError, OverflowError):
        pass
    raise ContractError("timestamp", field)


def object_matches(row, object_name):
    expected = object_name.strip().lstrip("\\").casefold()
    if not expected:
        return False
    for field in ("queue_participant", "entity_text", "actor_text"):
        value = row.get(field)
        if value is None:
            continue
        if not isinstance(value, str):
            raise ContractError("object_matches", field)
        value = value.strip().casefold()
        if value.lstrip("\\") == expected:
            return True
        if row["rule_code"] == SCHEDULED_TASK_RULE:
            continue
        dn_names = re.findall(r"(?:^|,)\s*cn=([^,]+)(?=,)", value)
        if expected in dn_names:
            return True
        if not value.startswith("\\") and value.count("\\") == 1 and value.split("\\")[1] == expected:
            return True
    return False


def evaluate(page, rule_code, object_name, started_at, *, clock_offset_seconds=0):
    """Report matches and verified publication delays for one captured page."""
    if not isinstance(page, dict) or page.get("contract_id") != "sli.report-result.v2":
        raise ContractError("page", "contract_id")
    if page.get("report_key") != "security.problems":
        raise ContractError("page", "report_key")
    if page.get("state") not in ("ok", "empty"):
        raise ContractError("page", "state")
    if type(page.get("has_more")) is not bool:
        raise ContractError("page", "has_more")
    cursor = page.get("next_cursor")
    if page["has_more"] and (not isinstance(cursor, str) or not cursor or len(cursor) > 8192):
        raise ContractError("page", "next_cursor")
    if not isinstance(page.get("items"), list) or any(not isinstance(row, dict) for row in page["items"]):
        raise ContractError("page", "items")

    earliest = timestamp(started_at, "started_at") - timedelta(seconds=clock_offset_seconds)
    problems = []
    for row in page["items"]:
        if type(row.get("id")) is not int or row["id"] <= 0:
            raise ContractError("row", "id")
        if not isinstance(row.get("rule_code"), str) or not row["rule_code"]:
            raise ContractError("row", "rule_code")
        seen = timestamp(row.get("last_seen_utc"), "last_seen_utc")
        if row.get("first_seen_utc") is not None:
            timestamp(row["first_seen_utc"], "first_seen_utc")
        if row["rule_code"] != rule_code or seen < earliest or not object_matches(row, object_name):
            continue

        seconds = None
        for field in ("published_at_utc", "created_at"):
            if row.get(field) is not None:
                seconds = (timestamp(row[field], field) - seen).total_seconds()
                if seconds < 0:
                    raise ContractError("publication_time", field)
                break
        found = seconds <= ACCEPTANCE_SECONDS if seconds is not None else None
        problems.append({"id": row["id"], "last_seen_utc": seen.isoformat(), "found": found,
                         "minutes": round(seconds / 60, 4) if seconds is not None else None})
    return {"has_more": page["has_more"], "problems": problems}


def markdown(result):
    lines = ["| ID | Найдена | Минут | Итог |", "|---|---|---|---|"]
    for row in result["problems"]:
        found, minutes = row["found"], row["minutes"]
        if found is None:
            lines.append(f"| {row['id']} | — | — | Время публикации не получено |")
        else:
            lines.append(f"| {row['id']} | {'да' if found else 'нет'} | {minutes:.2f} | "
                         f"{'—' if found else 'позже 5 мин'} |")
    if result["has_more"]:
        lines.extend(["", "В сохранённом ответе есть указание на следующую страницу."])
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture", type=Path)
    parser.add_argument("--rule-code", required=True)
    parser.add_argument("--object-name", required=True)
    parser.add_argument("--started-at", required=True)
    parser.add_argument("--clock-offset-seconds", type=int, default=0)
    parser.add_argument("--format", choices=("json", "markdown"), default="json")
    args = parser.parse_args(argv)
    try:
        page = json.loads(args.capture.read_text(encoding="utf-8-sig"))
        result = evaluate(page, args.rule_code, args.object_name, args.started_at,
                          clock_offset_seconds=args.clock_offset_seconds)
    except ContractError as error:
        print(json.dumps({"contract_error": str(error)}))
        return 2
    except (UnicodeError, ValueError, RecursionError):
        print(json.dumps({"contract_error": "capture:json"}))
        return 2
    except (OSError, OverflowError) as error:
        print(json.dumps({"error_type": type(error).__name__}))
        return 2
    print(markdown(result) if args.format == "markdown" else json.dumps(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
