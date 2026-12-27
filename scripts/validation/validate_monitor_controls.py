#!/usr/bin/env python3

import argparse
import re
import sys
from pathlib import Path


def validate(directory, scenario):
    checks = []

    def check(name, condition):
        passed = bool(condition)
        checks.append(passed)
        print(f"[{'PASS' if passed else 'FAIL'}] {name}")

    output = (directory / "stdout.txt").read_text()

    report = dict(re.findall(
        r"^([a-z_]+)=([^\s]+)$",
        output,
        re.MULTILINE,
    ))

    final = [
        line for line in output.splitlines()
        if line.startswith("final logs_attempted=")
    ]

    if len(final) != 1:
        raise ValueError("Expected exactly one final record")

    stats = dict(re.findall(
        r"([a-z_]+)=([^\s]+)",
        final[0],
    ))

    def counter(name):
        value = int(stats[name])

        if value < 0:
            raise ValueError(f"Negative counter: {name}")

        return value

    periodic = int(report["periodic_attempted"])
    periodic_success = int(
        report["periodic_reporter_success"]
    )

    saturation = int(report["saturation_attempted"])
    saturation_success = int(
        report["saturation_reporter_success"]
    )

    workload_logs = int(report["expected_workload_logs"])

    drops = (
        counter("logs_dropped")
        + counter("errors_dropped")
    )

    log_file = directory / "logs" / "collector.log"
    error_file = directory / "logs" / "error.log"

    records = (
        log_file.read_text().splitlines()
        if log_file.exists() else []
    )

    periodic_records = [
        line for line in records
        if "[telemetry] periodic " in line
    ]

    warning_records = [
        line for line in records
        if "[telemetry] diagnostic saturation:" in line
    ]

    check("Periodic reporting exercised", periodic > 0)

    check(
        "Periodic success count bounded",
        0 <= periodic_success <= periodic,
    )

    check(
        "Saturation success count bounded",
        0 <= saturation_success <= saturation,
    )

    check(
        "No rejected diagnostic events",
        counter("logs_rejected") == 0
        and counter("errors_rejected") == 0,
    )

    check(
        "No diagnostic write failures",
        counter("log_write_errors") == 0
        and counter("error_write_errors") == 0,
    )

    if scenario == "healthy":
        check("File mode", report["mode"] == "file")

        check("No queue drops", drops == 0)

        check("No filtered logs",
              counter("logs_filtered") == 0)

        check(
            "All periodic reports successful",
            periodic_success == periodic,
        )

        check(
            "All periodic reports persisted",
            len(periodic_records) == periodic,
        )

        check(
            "No saturation warnings",
            saturation == 0 and not warning_records,
        )

        check(
            "Diagnostic files exist",
            log_file.is_file() and error_file.is_file(),
        )

    elif scenario == "warn-healthy":
        check("File mode", report["mode"] == "file")

        check("No queue drops", drops == 0)

        check(
            "All INFO events filtered",
            counter("logs_filtered")
            == workload_logs + periodic,
        )

        check(
            "Filtered reports counted as successful",
            periodic_success == periodic,
        )

        check(
            "No persisted periodic reports",
            not periodic_records,
        )

        check(
            "No saturation warnings",
            saturation == 0 and not warning_records,
        )

        check(
            "No persisted log events",
            counter("logs_written") == 0 and not records,
        )

    elif scenario == "warn-saturated":
        check("File mode", report["mode"] == "file")

        check("Queue saturation observed", drops > 0)

        check(
            "Only periodic INFO reports filtered",
            counter("logs_filtered") == periodic,
        )

        check(
            "Filtered reports counted as successful",
            periodic_success == periodic,
        )

        check(
            "No persisted periodic reports",
            not periodic_records,
        )

        check(
            "Saturation warnings attempted",
            saturation > 0,
        )

        check(
            "Successful warnings match persisted warnings",
            saturation_success == len(warning_records),
        )

        check(
            "All persisted log events have WARN severity",
            all(" [WARN] " in line for line in records),
        )

    elif scenario == "discard":
        check("Discard mode", report["mode"] == "discard")

        check("No queue drops", drops == 0)

        check(
            "All periodic reports successful",
            periodic_success == periodic,
        )

        check(
            "No saturation warnings attempted",
            saturation == 0,
        )

        check(
            "All workload and periodic logs discarded",
            counter("logs_discarded")
            == workload_logs + periodic,
        )

        check(
            "No queue allocation",
            counter("log_queue_capacity") == 0
            and counter("error_queue_capacity") == 0,
        )

        check(
            "No diagnostic files created",
            not log_file.exists() and not error_file.exists(),
        )

    print()
    print(f"Periodic attempts: {periodic}")
    print(f"Periodic reporter successes: {periodic_success}")
    print(f"Persisted periodic records: {len(periodic_records)}")
    print(f"Saturation attempts: {saturation}")
    print(f"Saturation reporter successes: {saturation_success}")
    print(f"Persisted saturation warnings: {len(warning_records)}")
    print(f"Total queue drops: {drops}")

    print()
    print(f"Runtime control checks: {sum(checks)}/{len(checks)}")
    print(f"VALIDATION: {'PASS' if all(checks) else 'FAIL'}")

    return all(checks)


def main():
    parser = argparse.ArgumentParser()

    parser.add_argument("directory", type=Path)

    parser.add_argument(
        "scenario",
        choices=[
            "healthy",
            "warn-healthy",
            "warn-saturated",
            "discard",
        ],
    )

    args = parser.parse_args()

    try:
        passed = validate(args.directory, args.scenario)
    except (OSError, ValueError, KeyError) as exc:
        print(f"Validation error: {exc}", file=sys.stderr)
        return 1

    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
