"""Build median test durations from directories of CI XML reports.

Pass one directory per successful main push for .NET, containing all of its
shard XMLs. Use --single-run to refresh from one successful run.
Use --kind postgres for successful Python PostgreSQL matrix runs.
The resulting JSON maps .NET class names (or Python test paths) to seconds.
With --split-over, .NET classes longer than that many seconds are listed
per method instead, so one long class can be spread over several runners.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import json
import math
from pathlib import Path
from statistics import median
import xml.etree.ElementTree as ET


def run_durations(reports: list[Path], kind: str, *, methods: bool = False) -> Counter:
    totals: Counter = Counter()
    for report in reports:
        root = ET.parse(report).getroot()
        if kind == "dotnet":
            assemblies = root.findall("assembly")
            if root.tag != "assemblies" or not assemblies or any(
                int(assembly.get(status, "0"))
                for assembly in assemblies
                for status in ("failed", "errors", "skipped", "not-run")
            ):
                raise ValueError(f"Expected a passing xUnit report in {report}")
            cases = root.iter("test")
            key = "type"
        else:
            if root.tag not in {"testsuite", "testsuites"}:
                raise ValueError(f"Expected a JUnit report in {report}")
            cases = root.iter("testcase")
            key = "file"

        count = 0
        for case in cases:
            if kind == "dotnet" and case.get("result") != "Pass":
                raise ValueError(f"Non-passing xUnit case in {report}")
            if kind == "postgres":
                if case.find("failure") is not None or case.find("error") is not None:
                    raise ValueError(f"Failing JUnit case in {report}")
                if case.find("skipped") is not None:
                    continue
            name = case.get(key)
            if methods and name:
                name = f"{name}.{case.get('method')}"
            seconds = float(case.attrib["time"])
            if not name or not math.isfinite(seconds) or seconds < 0:
                raise ValueError(f"Invalid case duration or missing {key} in {report}")
            totals[name] += seconds
            count += 1
        if not count:
            raise ValueError(f"No passing test cases in {report}")
    return totals


def build_durations(
    runs: list[Path], kind: str, *, expected_shards: int | None = None, split_over: float | None = None,
    single_run: bool = False,
) -> dict[str, float]:
    distinct_runs = {run.resolve() for run in runs}
    if single_run and len(runs) != 1:
        raise ValueError("Supply exactly one run directory with --single-run")
    if not single_run and (len(distinct_runs) < 3 or len(distinct_runs) != len(runs)):
        raise ValueError("Supply at least three distinct run directories")
    samples: dict[str, list[float]] = defaultdict(list)
    method_samples: dict[str, list[float]] = defaultdict(list)
    seen_reports = set()
    for run in runs:
        reports = sorted(run.rglob("*.xml"))
        paths = {report.resolve() for report in reports}
        if not reports or len(paths) != len(reports) or seen_reports & paths:
            raise ValueError(f"Expected distinct XML reports in {run}")
        if expected_shards is not None and len(reports) != expected_shards:
            raise ValueError(f"Expected {expected_shards} shard reports in {run}, found {len(reports)}")
        seen_reports.update(paths)
        for name, seconds in run_durations(reports, kind).items():
            samples[name].append(seconds)
        if split_over is not None and kind == "dotnet":
            for name, seconds in run_durations(reports, kind, methods=True).items():
                method_samples[name].append(seconds)
    durations = {name: round(median(seconds), 6) for name, seconds in samples.items()}
    if split_over is not None:
        # The shard planner can spread a long class across runners only when
        # it knows the seconds of each method.
        for name, seconds in method_samples.items():
            owner = name.rsplit(".", 1)[0]
            if samples.get(owner) and median(samples[owner]) > split_over:
                durations[name] = round(median(seconds), 6)
        for owner in {name.rsplit(".", 1)[0] for name in method_samples}:
            if owner in durations and median(samples[owner]) > split_over:
                del durations[owner]
    return dict(sorted(durations.items()))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kind", choices=("dotnet", "postgres"), default="dotnet")
    parser.add_argument("--expected-shards", type=int, help="Require this many XML reports per run")
    parser.add_argument("--split-over", type=float, help="List each method of .NET classes longer than these seconds")
    parser.add_argument("--single-run", action="store_true", help="Refresh from one successful run")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("runs", nargs="+", type=Path)
    args = parser.parse_args()
    try:
        durations = build_durations(
            args.runs, args.kind, expected_shards=args.expected_shards, split_over=args.split_over,
            single_run=args.single_run,
        )
    except (OSError, ValueError, KeyError, ET.ParseError) as error:
        parser.error(str(error))
    args.output.write_text(json.dumps(durations, indent=2) + "\n", encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
