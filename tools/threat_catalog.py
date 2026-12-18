"""Render both threat coverage pages from config/threat_catalog.json."""

import json
from collections import Counter, defaultdict
from html import escape
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "config/threat_catalog.json"
STATUS = {
    "verified_lab": ("Verified in the lab", "Проверено на стенде"),
    "in_product_unverified": ("In product, unverified", "В продукте, без проверки на стенде"),
    "partial": ("Partial", "Частично"),
    "not_covered": ("Not covered", "Не выявляется"),
}
AREAS = {
    "logons": ("Passwords and logons", "Пароли и входы"),
    "tickets": ("Kerberos, NTLM and delegation", "Kerberos, NTLM и делегирование"),
    "directory": ("Replication, backdoors and privileges", "Репликация, скрытый доступ и привилегии"),
    "certificates": ("Active Directory Certificate Services", "Службы сертификатов AD"),
    "dc": ("Changes on domain controllers", "Изменения на контроллерах домена"),
    "infrastructure": ("Exploits and weak settings", "Уязвимости и слабые настройки"),
    "accounts": ("Users and computers", "Пользователи и компьютеры"),
    "files": ("File servers and recovery", "Файловые серверы и восстановление"),
    "endpoints": ("Processes, services and workstations", "Процессы, службы и рабочие станции"),
}
DATA = {
    "dc_security": ("DC Security", "Security контроллера"),
    "dc_other": ("Other DC logs", "Другие журналы контроллера"),
    "ad_snapshot": ("AD snapshot", "Снимок AD"),
    "workstation": ("Workstation", "Рабочая станция"),
    "file_server": ("File server", "Файловый сервер"),
    "ca_security": ("CA Security", "Security центра сертификации"),
    "ca_config": ("CA settings", "Параметры центра сертификации"),
    "nps": ("NPS Security", "Security сервера NPS"),
}


def cell(text):
    return escape(text, quote=False).replace("|", r"\|").replace("\n", " ")


def render(entries, lang):
    index = ("en", "ru").index(lang)

    def local(en, ru):
        return (en, ru)[index]

    counts = Counter(entry["status"] for entry in entries)
    groups = defaultdict(list)
    for entry in entries:
        groups[entry["area"]].append(entry)

    lines = [
        local("# SLI threat coverage", "# Какие угрозы выявляет SLI"), "",
        local("| Status | Threats |", "| Статус | Угрозы |"), "| --- | ---: |",
        *(f"| {name[index]} | {counts[key]} |" for key, name in STATUS.items()),
        "",
        local("Verification applies only to the scenario shown. Journal and report entries can require manual review. Sigma rules require activation.",
              "Проверка относится только к указанному сценарию. Записи в журналах и отчётах могут требовать ручной проверки. Правила Sigma нужно включить."),
        "",
    ]
    for area, rows in groups.items():
        lines.extend([
            f"## {AREAS[area][index]}", "",
            local("| Threat | How SLI sees it | Data needed | Status | Gap |",
                  "| Угроза | Как SLI выявляет | Что нужно | Статус | Пробел |"),
            "| --- | --- | --- | --- | --- |",
        ])
        for row in rows:
            title = cell(row["title_" + lang])
            if row["attack"]:
                title += "<br>" + ", ".join(row["attack"])
            how = row["how_sli_sees_it"]
            evidence = []
            if row["shown_as"]:
                evidence.append(cell(row["shown_as"][lang]))
            for group in ("detections", "checks", "signals", "reports", "sigma"):
                if group in how:
                    prefix = "Sigma " if group == "sigma" else ""
                    evidence.append(prefix + ", ".join(f"`{key}`" for key in how[group]))
            if "events" in how:
                evidence.append(local("Events ", "События ") + ", ".join(map(str, how["events"])))
            if "attributes" in how:
                evidence.append(", ".join(f"`{key}`" for key in how["attributes"]))
            if "detail" in how:
                evidence.append(cell(how["detail"][lang]))
            data = ", ".join(DATA[key][index] for key in row["data_needed"])
            status = STATUS[row["status"]][index]
            if proof := row.get("verification"):
                status += "<br>" + proof["date"]
                if "round" in proof:
                    status += local(", round ", ", раунд ") + str(proof["round"])
                status += "<br>" + cell(proof[lang])
            gap = cell(row["gap"].get(lang, "—"))
            lines.append(f"| {title} | {'<br>'.join(evidence) or '—'} | {data} | {status} | {gap} |")
        lines.append("")
    lines.append(local("Generated from", "Источник") + " [config/threat_catalog.json](../config/threat_catalog.json) · `python tools/threat_catalog.py`")
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    catalog = json.loads(SOURCE.read_text(encoding="utf-8"))
    for language in ("en", "ru"):
        path = ROOT / "docs" / f"THREATS.{language}.md"
        path.write_text(render(catalog, language), encoding="utf-8", newline="\n")
