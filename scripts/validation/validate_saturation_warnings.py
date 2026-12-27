#!/usr/bin/env python3

import argparse
import re
import sys
from pathlib import Path


MAX_UINT64 = (1 << 64) - 1

WARNING_PATTERN = re.compile(
    r"(\S+) \[WARN\] \[telemetry\] "
    r"diagnostic saturation: "
    r"interval_logs_dropped=(\d+) "
    r"interval_errors_dropped=(\d+) "
    r"total_logs_dropped=(\d+) "
    r"total_errors_dropped=(\d+)"
)


def parse_warning(line):
    match = WARNING_PATTERN.fullmatch(line)

    if match is None:
        raise ValueError(
            f"Malformed saturation warning: {line}"
        )

    values = tuple(
        int(value) for value in match.groups()[1:]
    )

    if any(value > MAX_UINT64 for value in values):
        raise ValueError("Warning counter exceeds uint64")

    return values


def validate(directory, require_warning=False):
    checks = []

    def check(name, condition):
        passed = bool(condition)
        checks.append(passed)
        print(f"[{'PASS' if passed else 'FAIL'}] {name}")

    output = (directory / "stdout.txt").read_text()

    final_records = [
        line for line in output.splitlines()
        if line.startswith("final logs_attempted=")
    ]

    if len(final_records) != 1:
        raise ValueError(
            "Expected exactly one final statistics record"
        )

    stats = dict(re.findall(
        r"([a-z_]+)=([^\s]+)",
        final_records[0]
    ))

    report = dict(re.findall(
        r"^([a-z_]+)=([^\s]+)$",
        output,
        re.MULTILINE
    ))

    if report["mode"] != "file":
        raise ValueError(
            "Warning-content validation requires file mode"
        )

    final_logs = int(stats["logs_dropped"])
    final_errors = int(stats["errors_dropped"])

    attempted = int(report["saturation_attempted"])
    accepted = int(report["saturation_reporter_success"])

    if any(
        value < 0 or value > MAX_UINT64
        for value in (
            final_logs,
            final_errors,
            attempted,
            accepted,
        )
    ):
        raise ValueError("Invalid final counter")

    log_file = directory / "logs" / "collector.log"

    candidates = [
        line
        for line in log_file.read_text().splitlines()
        if "diagnostic saturation:" in line
    ]

    check(
        "Warning submissions bounded",
        0 <= accepted <= attempted
    )

    check(
        "Successful shutdown",
        stats["closed"] == "true"
        and stats["finished"] == "true"
    )

    check(
        "No invalid or rejected log events",
        int(stats["logs_invalid"]) == 0
        and int(stats["logs_rejected"]) == 0
    )

    check(
        "No log write failures",
        int(stats["log_write_errors"]) == 0
    )

    check(
        "Accepted warnings match persisted warnings",
        accepted == len(candidates)
    )

    if require_warning:
        check(
            "At least one warning persisted",
            len(candidates) > 0
        )

    previous_logs = 0
    previous_errors = 0

    interval_logs_sum = 0
    interval_errors_sum = 0

    for index, line in enumerate(candidates, start=1):
        prefix = f"Warning {index}"

        try:
            (
                interval_logs,
                interval_errors,
                total_logs,
                total_errors,
            ) = parse_warning(line)

        except ValueError as exc:
            check(f"{prefix}: valid format", False)
            print(f"  {exc}")
            continue

        check(
            f"{prefix}: valid format and counter range",
            True
        )

        check(
            f"{prefix}: positive interval loss",
            interval_logs > 0 or interval_errors > 0
        )

        check(
            f"{prefix}: cumulative counters nondecreasing",
            total_logs >= previous_logs
            and total_errors >= previous_errors
        )

        check(
            f"{prefix}: interval bounded by cumulative loss",
            interval_logs <= total_logs
            and interval_errors <= total_errors
        )

        check(
            f"{prefix}: interval bounded by observed change",
            interval_logs <= total_logs - previous_logs
            and interval_errors <= total_errors - previous_errors
        )

        check(
            f"{prefix}: cumulative loss bounded by final totals",
            total_logs <= final_logs
            and total_errors <= final_errors
        )

        previous_logs = total_logs
        previous_errors = total_errors

        interval_logs_sum += interval_logs
        interval_errors_sum += interval_errors

    check(
        "Persisted interval losses bounded by final losses",
        interval_logs_sum <= final_logs
        and interval_errors_sum <= final_errors
    )

    print("\n=== WARNING DELIVERY ===")
    print(f"Attempted warnings: {attempted}")
    print(f"Accepted warnings: {accepted}")
    print(f"Persisted warnings: {len(candidates)}")
    print(f"Unsuccessful submissions: {attempted - accepted}")

    delivery = (
        100 * len(candidates) / attempted
        if attempted else 0.0
    )

    print(f"Delivery percentage: {delivery:.4f}%")

    print("\n=== LOSS OBSERVATIONS ===")
    print(f"Final log drops: {final_logs}")
    print(f"Final error drops: {final_errors}")

    print(f"Last observed log drops: {previous_logs}")
    print(f"Last observed error drops: {previous_errors}")

    print(
        f"Log drops after last persisted observation: "
        f"{final_logs - previous_logs}"
    )

    print(
        f"Error drops after last persisted observation: "
        f"{final_errors - previous_errors}"
    )

    passed = sum(checks)

    print(f"\nWarning-content checks: {passed}/{len(checks)}")
    print(f"VALIDATION: {'PASS' if all(checks) else 'FAIL'}")

    return all(checks)


def main():
    parser = argparse.ArgumentParser()

    parser.add_argument("directory", type=Path)

    parser.add_argument(
        "--require-warning",
        action="store_true"
    )

    args = parser.parse_args()

    try:
        passed = validate(
            args.directory,
            args.require_warning
        )
    except (OSError, ValueError, KeyError) as exc:
        print(f"Validation error: {exc}", file=sys.stderr)
        return 1

    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
