#!/usr/bin/env python3

import os
import random
import shlex
import shutil
import statistics
import subprocess
import sys
import tempfile

from datetime import datetime, timezone
from pathlib import Path

from summarize_saturation import (
    duration_seconds,
    extract_fields,
    resource_value,
    write_csv,
)


ROOT = Path(__file__).resolve().parents[2]

PRODUCERS = [1, 2, 4, 8, 16, 32]
REPETITIONS = 5
MESSAGES = 100000

LOG_CAPACITY = 4096
ERROR_CAPACITY = 1024

SEED = 2503

METRICS = [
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
    "user_cpu_seconds",
    "system_cpu_seconds",
    "voluntary_context_switches",
    "involuntary_context_switches",
]


def timestamp():
    return datetime.now(timezone.utc).isoformat()


def capture(command, destination):
    with destination.open("w") as output:
        subprocess.run(
            command,
            cwd=ROOT,
            stdout=output,
            stderr=subprocess.STDOUT,
            check=True,
        )


def record_action(run, action):
    with (run / "chain_of_custody.txt").open("a") as output:
        output.write(
            f"{timestamp()} | "
            f"{os.getuid()} | "
            f"XDP-2.5g.3-{run.name} | "
            f"{action}\n"
        )


def read_measurements(directory, producers, round_number):
    fields = extract_fields(
        (directory / "stdout.txt").read_text()
    )

    resources = (directory / "resources.txt").read_text()

    row = {
        "scenario": directory.name,
        "round": round_number,
        "producers": producers,
        "messages_per_producer": MESSAGES,
    }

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

    if row["log_queue_capacity"] != LOG_CAPACITY:
        raise ValueError("Unexpected log queue capacity")

    if row["error_queue_capacity"] != ERROR_CAPACITY:
        raise ValueError("Unexpected error queue capacity")

    expected = producers * MESSAGES

    if row["logs_attempted"] != expected:
        raise ValueError("Unexpected log attempt count")

    if row["errors_attempted"] != expected:
        raise ValueError("Unexpected error attempt count")

    for key in (
        "producer_duration",
        "shutdown_duration",
        "total_duration",
    ):
        row[key + "_ms"] = (
            duration_seconds(fields[key]) * 1000
        )

    for key in (
        "workload_submission_rate",
        "effective_write_rate",
    ):
        row[key] = float(fields[key])

    row["log_drop_percent"] = (
        100 * row["logs_dropped"] / expected
    )

    row["error_drop_percent"] = (
        100 * row["errors_dropped"] / expected
    )

    row["combined_drop_percent"] = (
        100 * (
            row["logs_dropped"] + row["errors_dropped"]
        ) / (2 * expected)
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
        resources,
        "User time (seconds)",
    ))

    row["system_cpu_seconds"] = float(resource_value(
        resources,
        "System time (seconds)",
    ))

    row["voluntary_context_switches"] = int(resource_value(
        resources,
        "Voluntary context switches",
    ))

    row["involuntary_context_switches"] = int(resource_value(
        resources,
        "Involuntary context switches",
    ))

    return row


def run_case(run, round_number, producers):
    name = (
        f"round-{round_number:02d}-"
        f"producers-{producers:02d}"
    )

    directory = run / "experiments" / name
    directory.mkdir()

    expected = producers * MESSAGES

    command = [
        "/usr/bin/time",
        "-v",
        "-o", str(directory / "resources.txt"),
        "timeout",
        "--kill-after=5s",
        "120s",
        str(run / "bin" / "logging-test"),
        "-mode=file",
        f"-producers={producers}",
        f"-messages={MESSAGES}",
        "-interval=0",
        "-error-every=1",
        "-log-level=info",
        "-event-level=info",
        f"-log-buffer={LOG_CAPACITY}",
        f"-err-buffer={ERROR_CAPACITY}",
        "-stats-interval=0",
        f"-dir={directory / 'logs'}",
    ]

    (directory / "command.txt").write_text(
        shlex.join(command) + "\n"
    )

    (directory / "metadata.txt").write_text(
        f"round={round_number}\n"
        f"producers={producers}\n"
        f"messages={MESSAGES}\n"
    )

    record_action(run, f"Started {name}")

    (directory / "start_time.txt").write_text(
        timestamp() + "\n"
    )

    with (
        (directory / "stdout.txt").open("w") as stdout,
        (directory / "stderr.txt").open("w") as stderr,
    ):
        result = subprocess.run(
            command,
            cwd=ROOT,
            stdout=stdout,
            stderr=stderr,
        )

    (directory / "exit_code.txt").write_text(
        f"{result.returncode}\n"
    )

    (directory / "end_time.txt").write_text(
        timestamp() + "\n"
    )

    validator = [
        sys.executable,
        str(run / "tools" / "validate_logging_test.py"),
        str(directory),
        "--mode", "file",
        "--logs", str(expected),
        "--errors", str(expected),
    ]

    with (directory / "validation.txt").open("w") as output:
        validation = subprocess.run(
            validator,
            stdout=output,
            stderr=subprocess.STDOUT,
        )

    (directory / "validation_exit_code.txt").write_text(
        f"{validation.returncode}\n"
    )

    if result.returncode or validation.returncode:
        (directory / "result.txt").write_text("FAIL\n")
        record_action(run, f"Failed {name}")
        raise RuntimeError(f"Experiment failed: {name}")

    row = read_measurements(
        directory, producers, round_number
    )

    (directory / "result.txt").write_text("PASS\n")

    record_action(run, f"Validated {name}")

    print(
        f"{name}: PASS | "
        f"drop={row['combined_drop_percent']:.4f}% | "
        f"writes/s={row['effective_write_rate']:.2f}",
        flush=True,
    )

    return row


def summarize(rows):
    summary = []

    for producers in PRODUCERS:
        group = [
            row for row in rows
            if row["producers"] == producers
        ]

        if len(group) != REPETITIONS:
            raise ValueError("Incomplete experimental group")

        for metric in METRICS:
            values = [row[metric] for row in group]

            mean = statistics.mean(values)
            deviation = statistics.stdev(values)

            summary.append({
                "producers": producers,
                "metric": metric,
                "repetitions": len(values),
                "mean": mean,
                "median": statistics.median(values),
                "minimum": min(values),
                "maximum": max(values),
                "sample_stddev": deviation,
                "cv_percent": (
                    100 * deviation / mean
                    if mean else 0
                ),
            })

    return summary


def print_summary(rows):
    print("\n=== CONCURRENCY EXPERIMENT SUMMARY ===")

    print(f"Validated experiments: {len(rows)}")

    print(
        "Total log attempts:",
        sum(row["logs_attempted"] for row in rows),
    )

    print(
        "Total error attempts:",
        sum(row["errors_attempted"] for row in rows),
    )

    print(
        "Total persisted records:",
        sum(row["total_written"] for row in rows),
    )

    print()

    print(
        f"{'Producers':>9} "
        f"{'Submit/s':>12} "
        f"{'Write/s':>12} "
        f"{'Drop %':>9} "
        f"{'Drain ms':>10} "
        f"{'RSS MiB':>9} "
        f"{'CPU %':>8}"
    )

    for producers in PRODUCERS:
        group = [
            row for row in rows
            if row["producers"] == producers
        ]

        def avg(key):
            return statistics.mean(
                row[key] for row in group
            )

        print(
            f"{producers:9d} "
            f"{avg('workload_submission_rate'):12.2f} "
            f"{avg('effective_write_rate'):12.2f} "
            f"{avg('combined_drop_percent'):9.4f} "
            f"{avg('shutdown_duration_ms'):10.3f} "
            f"{avg('max_rss_kib') / 1024:9.2f} "
            f"{avg('cpu_percent'):8.2f}"
        )

    print("\nStatistical analysis: PASS")


def execute(run):
    for name in ("bin", "tools", "experiments"):
        (run / name).mkdir()

    record_action(run, "Acquisition initialized")

    capture(
        ["git", "rev-parse", "HEAD"],
        run / "commit.txt",
    )

    capture(
        ["git", "status", "--short"],
        run / "git-status.txt",
    )

    capture(
        ["git", "diff", "HEAD"],
        run / "source-diff.patch",
    )

    with (run / "environment.txt").open("w") as output:
        output.write(f"UTC: {timestamp()}\n")
        output.write(f"Random seed: {SEED}\n")
        output.write(
            f"GOMAXPROCS: "
            f"{os.environ.get('GOMAXPROCS', 'unset')}\n"
        )

        for command in (
            ["id", "-un"],
            ["hostname"],
            ["go", "version"],
            ["uname", "-a"],
            ["lscpu"],
            ["nproc"],
            ["free", "-h"],
            ["df", "-h", str(run)],
        ):
            output.flush()

            subprocess.run(
                command,
                stdout=output,
                stderr=subprocess.STDOUT,
                check=True,
            )

    for name in (
        "validate_logging_test.py",
        "summarize_saturation.py",
        "run_concurrency_validation.py",
    ):
        shutil.copy2(
            ROOT / "scripts" / "validation" / name,
            run / "tools" / name,
        )

    subprocess.run(
        [
            "go", "build",
            "-o", str(run / "bin" / "logging-test"),
            "./cmd/logging-test",
        ],
        cwd=ROOT,
        check=True,
    )

    tools = [
        "bin/logging-test",
        *[
            str(path.relative_to(run))
            for path in sorted((run / "tools").iterdir())
        ],
    ]

    with (run / "tools.sha256").open("w") as output:
        subprocess.run(
            ["sha256sum", *tools],
            cwd=run,
            stdout=output,
            check=True,
        )

    subprocess.run(
        ["sha256sum", "-c", "tools.sha256"],
        cwd=run,
        check=True,
    )

    record_action(run, "Executable and tools verified")

    rng = random.Random(SEED)
    order = []

    for round_number in range(1, REPETITIONS + 1):
        group = PRODUCERS.copy()
        rng.shuffle(group)

        order.extend(
            (round_number, producers)
            for producers in group
        )

    (run / "experiment-order.txt").write_text(
        "".join(f"{r} {p}\n" for r, p in order)
    )

    rows = []

    import time

    for round_number, producers in order:
        rows.append(
            run_case(run, round_number, producers)
        )

        time.sleep(1)

    if len(rows) != 30:
        raise ValueError("Incomplete experimental matrix")

    if sum(row["logs_attempted"] for row in rows) != 31500000:
        raise ValueError("Unexpected aggregate log count")

    if sum(row["errors_attempted"] for row in rows) != 31500000:
        raise ValueError("Unexpected aggregate error count")

    write_csv(run / "measurements.csv", rows)
    write_csv(run / "summary.csv", summarize(rows))

    from contextlib import redirect_stdout

    with (run / "analysis.txt").open("w") as output:
        with redirect_stdout(output):
            print_summary(rows)

    print_summary(rows)

    subprocess.run(
        ["sha256sum", "-c", "tools.sha256"],
        cwd=run,
        check=True,
    )


def main():
    os.umask(0o077)

    os.environ["LC_ALL"] = "C"
    os.environ["TZ"] = "UTC"

    base = (
        Path(sys.argv[1])
        if len(sys.argv) > 1
        else Path.home()
        / "ebpf-validation"
        / "phase-2.5g"
        / "concurrency"
    ).resolve()

    base.mkdir(parents=True, exist_ok=True)

    run = Path(tempfile.mkdtemp(
        prefix="matrix.",
        dir=base,
    ))

    (base / "latest-matrix.txt").write_text(
        str(run) + "\n"
    )

    result = 1

    try:
        execute(run)
        result = 0

    except Exception as exc:
        print(f"Experiment failed: {exc}", file=sys.stderr)

        (run / "failure.txt").write_text(
            repr(exc) + "\n"
        )

    finally:
        (run / "suite_exit_code.txt").write_text(
            f"{result}\n"
        )

        record_action(
            run,
            f"Experimental execution completed: {result}",
        )

        print(f"Evidence directory: {run}")
        print(f"Suite exit code: {result}")

    return result


if __name__ == "__main__":
    sys.exit(main())

