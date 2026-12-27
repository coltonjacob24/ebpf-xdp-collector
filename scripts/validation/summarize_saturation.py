#!/usr/bin/env python3

import csv
import re
import statistics
import sys
from pathlib import Path


def duration_seconds(value):
    units = {
        "ns": 1e-9,
        "us": 1e-6,
        "µs": 1e-6,
        "ms": 1e-3,
        "s": 1,
        "m": 60,
        "h": 3600,
    }

    pattern = r"(\d+(?:\.\d+)?)(ns|us|µs|ms|s|m|h)"
    matches = list(re.finditer(pattern, value))

    if not matches or "".join(
        match.group(0) for match in matches
    ) != value:
        raise ValueError(f"Invalid duration: {value}")

    return sum(
        float(match.group(1)) * units[match.group(2)]
        for match in matches
    )


def extract_fields(text):
    return dict(re.findall(
        r"([a-z_]+)=([^\s]+)", text
    ))


def resource_value(text, label):
    pattern = rf"^\s*{re.escape(label)}:\s*(.+)$"
    match = re.search(pattern, text, re.MULTILINE)

    if match is None:
        raise ValueError(f"Missing resource metric: {label}")

    return match.group(1).strip()


def read_experiment(directory):
    output = (directory / "stdout.txt").read_text()
    resources = (directory / "resources.txt").read_text()

    fields = extract_fields(output)

    metadata = extract_fields(
        (directory / "metadata.txt").read_text()
    )

    row = {
        "scenario": directory.name,
        "round": int(metadata["round"]),
        "capacity": int(metadata["capacity"]),
        "exit_code": int(
            (directory / "exit_code.txt").read_text()
        ),
        "validation_exit_code": int(
            (directory / "validation_exit_code.txt").read_text()
        ),
    }

    if row["exit_code"] or row["validation_exit_code"]:
        raise ValueError(f"Failed experiment: {directory}")

    counters = [
        "logs_attempted",
        "logs_accepted",
        "logs_dropped",
        "logs_written",
        "logs_rejected",
        "log_write_errors",
        "log_queue_capacity",
        "log_queue_peak",
        "errors_attempted",
        "errors_accepted",
        "errors_dropped",
        "errors_written",
        "errors_rejected",
        "error_write_errors",
        "error_queue_capacity",
        "error_queue_peak",
    ]

    for key in counters:
        row[key] = int(fields[key])

    for key in ("log_queue_capacity", "error_queue_capacity"):
        if row[key] != row["capacity"]:
            raise ValueError(f"Unexpected queue capacity: {directory}")

    for key in (
        "producer_duration",
        "shutdown_duration",
        "total_duration",
    ):
        row[key + "_ms"] = duration_seconds(fields[key]) * 1000

    for key in (
        "workload_submission_rate",
        "effective_write_rate",
    ):
        row[key] = float(fields[key])

    row["log_drop_percent"] = (
        100 * row["logs_dropped"] / row["logs_attempted"]
    )

    row["error_drop_percent"] = (
        100 * row["errors_dropped"] / row["errors_attempted"]
    )

    row["combined_drop_percent"] = (
        100 * (row["logs_dropped"] + row["errors_dropped"])
        / (row["logs_attempted"] + row["errors_attempted"])
    )

    row["total_written"] = (
        row["logs_written"] + row["errors_written"]
    )

    row["max_rss_kib"] = int(resource_value(
        resources,
        "Maximum resident set size (kbytes)",
    ))

    row["cpu_percent"] = float(resource_value(
        resources,
        "Percent of CPU this job got",
    ).rstrip("%"))

    row["user_cpu_seconds"] = float(resource_value(
        resources, "User time (seconds)"
    ))

    row["system_cpu_seconds"] = float(resource_value(
        resources, "System time (seconds)"
    ))

    return row


def write_csv(path, rows):
    if not rows:
        raise ValueError("No experiment records")

    with path.open("x", newline="") as output:
        writer = csv.DictWriter(
            output, fieldnames=list(rows[0])
        )

        writer.writeheader()
        writer.writerows(rows)


def summarize(rows):
    metrics = [
        "log_drop_percent",
        "error_drop_percent",
        "combined_drop_percent",
        "total_written",
        "workload_submission_rate",
        "effective_write_rate",
        "producer_duration_ms",
        "shutdown_duration_ms",
        "total_duration_ms",
        "max_rss_kib",
        "cpu_percent",
    ]

    results = []

    for capacity in sorted({row["capacity"] for row in rows}):
        group = [
            row for row in rows
            if row["capacity"] == capacity
        ]

        for metric in metrics:
            values = [row[metric] for row in group]

            mean = statistics.mean(values)

            deviation = (
                statistics.stdev(values)
                if len(values) > 1 else 0
            )

            results.append({
                "capacity": capacity,
                "metric": metric,
                "repetitions": len(values),
                "mean": mean,
                "median": statistics.median(values),
                "minimum": min(values),
                "maximum": max(values),
                "sample_stddev": deviation,
                "cv_percent": (
                    100 * deviation / mean if mean else 0
                ),
            })

    return results


def main():
    if len(sys.argv) != 2:
        print("Usage: summarize_saturation.py RUN_DIRECTORY")
        return 1

    root = Path(sys.argv[1])

    rows = [
        read_experiment(directory)
        for directory in sorted(
            (root / "experiments").iterdir()
        )
        if directory.is_dir()
    ]

    capacities = [1, 16, 64, 256, 1024, 4096, 16384]

    expected = {
        (round_number, capacity)
        for round_number in range(1, 6)
        for capacity in capacities
    }

    observed = {
        (row["round"], row["capacity"])
        for row in rows
    }

    if len(rows) != 35 or observed != expected:
        raise ValueError("Incomplete or duplicated experimental matrix")

    summary = summarize(rows)

    write_csv(root / "measurements.csv", rows)
    write_csv(root / "summary.csv", summary)

    print("=== SATURATION EXPERIMENT SUMMARY ===")
    print(f"Validated experiments: {len(rows)}")
    print(f"Total log attempts: {sum(r['logs_attempted'] for r in rows)}")
    print(f"Total error attempts: {sum(r['errors_attempted'] for r in rows)}")
    print(f"Total persisted records: {sum(r['total_written'] for r in rows)}")
    print()

    print(
        f"{'Capacity':>8} "
        f"{'Log drop %':>12} "
        f"{'Error drop %':>12} "
        f"{'Written/s':>12} "
        f"{'Drain ms':>10} "
        f"{'RSS MiB':>9}"
    )

    for capacity in capacities:
        group = [
            row for row in rows
            if row["capacity"] == capacity
        ]

        def avg(key):
            return statistics.mean(
                row[key] for row in group
            )

        print(
            f"{capacity:8d} "
            f"{avg('log_drop_percent'):12.4f} "
            f"{avg('error_drop_percent'):12.4f} "
            f"{avg('effective_write_rate'):12.2f} "
            f"{avg('shutdown_duration_ms'):10.3f} "
            f"{avg('max_rss_kib') / 1024:9.2f}"
        )

    print("\nStatistical analysis: PASS")

    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, KeyError) as exc:
        print(f"Analysis failed: {exc}", file=sys.stderr)
        sys.exit(1)
