#!/usr/bin/env python3

import argparse
import re
import sys
from pathlib import Path


def validate(directory, mode, expected_logs, expected_errors,
             expected_filtered, require_periodic, require_drops):

    checks = []

    def check(name, condition):
        checks.append(bool(condition))
        print(f"[{'PASS' if condition else 'FAIL'}] {name}")

    output = (directory / "stdout.txt").read_text()
    stderr = (directory / "stderr.txt").read_text()
    exit_code = int((directory / "exit_code.txt").read_text())

    final = [
        line for line in output.splitlines()
        if line.startswith("final logs_attempted=")
    ]

    shutdown = [
        line for line in stderr.splitlines()
        if "[telemetry] shutdown mode=" in line
    ]

    check("Executable exit code", exit_code == 0)
    check("Successful result", "RESULT: PASS" in output)
    check("Single final statistics record", len(final) == 1)
    check("Single shutdown record", len(shutdown) == 1)

    if len(final) != 1 or len(shutdown) != 1:
        return False

    def fields(text):
        return dict(re.findall(
            r"([a-z_]+)=([^\s]+)", text
        ))

    stats = fields(final[0])
    summary = fields(shutdown[0])
    report = fields(output)

    def n(key):
        return int(stats[key])

    check("Shutdown accounting valid",
          summary.get("accounting_valid") == "true")

    check("Diagnostic producers stopped",
          summary.get("producers_stopped") == "true")

    check("Telemetry close successful",
          summary.get("telemetry_close_ok") == "true")

    check("Telemetry mode correct",
          summary.get("mode") == mode)

    check("Final and shutdown snapshots agree",
          all(summary.get(k) == v
              for k, v in stats.items()))

    periodic = int(report["periodic_attempted"])
    saturation = int(report["saturation_attempted"])

    check("Expected workload logs",
          int(report["expected_workload_logs"])
          == expected_logs)

    check("Expected workload errors",
          int(report["expected_workload_errors"])
          == expected_errors)

    check("Total log attempts",
          n("logs_attempted")
          == expected_logs + periodic + saturation)

    check("Total error attempts",
          n("errors_attempted") == expected_errors)

    check("Log attempt reconciliation",
          n("logs_attempted") ==
          n("logs_filtered") +
          n("logs_invalid") +
          n("logs_forwarded"))

    check("Error attempt reconciliation",
          n("errors_attempted") ==
          n("errors_forwarded"))

    check("Log forwarding reconciliation",
          n("logs_forwarded") ==
          n("logs_discarded") +
          n("logs_accepted") +
          n("logs_dropped") +
          n("logs_rejected"))

    check("Error forwarding reconciliation",
          n("errors_forwarded") ==
          n("errors_discarded") +
          n("errors_accepted") +
          n("errors_dropped") +
          n("errors_rejected"))

    check("Log consumer drain",
          n("logs_accepted") == n("logs_received"))

    check("Error consumer drain",
          n("errors_accepted") == n("errors_received"))

    check("Log write reconciliation",
          n("logs_received") ==
          n("logs_written") + n("log_write_errors"))

    check("Error write reconciliation",
          n("errors_received") ==
          n("errors_written") + n("error_write_errors"))

    check("No invalid events",
          n("logs_invalid") == 0)

    check("No rejected events",
          n("logs_rejected") == 0 and
          n("errors_rejected") == 0)

    check("No write failures",
          n("log_write_errors") == 0 and
          n("error_write_errors") == 0)

    check("Queues empty",
          n("log_queue_depth") == 0 and
          n("error_queue_depth") == 0)

    check("Expected minimum filtered workload",
          n("logs_filtered") >= expected_filtered)

    check("Periodic reporter success bounded",
          int(report["periodic_reporter_success"])
          <= periodic)

    check("Saturation reporter success bounded",
          int(report["saturation_reporter_success"])
          <= saturation)

    if require_periodic:
        check("Periodic reporting exercised",
              periodic > 0)

    if require_drops:
        check("Queue saturation exercised",
              n("logs_dropped") +
              n("errors_dropped") > 0)

    log_file = directory / "logs" / "collector.log"
    error_file = directory / "logs" / "error.log"

    if mode == "file":
        check("Manager closed",
              stats["closed"] == "true")

        check("Manager finished",
              stats["finished"] == "true")

        check("No intentional discards",
              n("logs_discarded") == 0 and
              n("errors_discarded") == 0)

        check("Log queue peak valid",
              0 <= n("log_queue_peak")
              <= n("log_queue_capacity"))

        check("Error queue peak valid",
              0 <= n("error_queue_peak")
              <= n("error_queue_capacity"))

        check("Diagnostic files exist",
              log_file.is_file() and
              error_file.is_file())

        if log_file.is_file() and error_file.is_file():
            logs = log_file.read_text().splitlines()
            errors = error_file.read_text().splitlines()

            check("Persisted log count",
                  len(logs) == n("logs_written"))

            check("Persisted error count",
                  len(errors) == n("errors_written"))

            workload_records = [
                line for line in logs
                if re.search(
                    r"\[producer-\d+\] message=\d+$",
                    line
                )
            ]

            periodic_records = [
                line for line in logs
                if "[telemetry] periodic " in line
            ]

            saturation_records = [
                line for line in logs
                if "[telemetry] diagnostic saturation:" in line
            ]            

            check("All log records classified",
                  len(workload_records) +
                  len(periodic_records) +
                  len(saturation_records) == len(logs))

            workload_identities = [
   		  re.search(
        	      r"\[producer-(\d+)\] message=(\d+)$",
                      line
    		  ).groups()
                  for line in workload_records
            ]

            check("No duplicate workload log records",
                  len(set(workload_identities))
                  == len(workload_identities))
                                       
            check("Persisted periodic count bounded",
                  len(periodic_records) <= periodic)

            check("Persisted saturation count bounded",
                  len(saturation_records) <= saturation)

            print(f"Persisted workload logs: "
                  f"{len(workload_records)}")
            print(f"Persisted periodic reports: "
                  f"{len(periodic_records)}")
            print(f"Persisted saturation warnings: "
                  f"{len(saturation_records)}")

    else:
        check("No diagnostic files created",
              not log_file.exists() and
              not error_file.exists())

        check("No manager lifecycle",
              stats["closed"] == "false" and
              stats["finished"] == "false")

        check("All forwarded logs discarded",
              n("logs_discarded") ==
              n("logs_forwarded"))

        check("All forwarded errors discarded",
              n("errors_discarded") ==
              n("errors_forwarded"))

        check("No queue allocation",
              n("log_queue_capacity") == 0 and
              n("error_queue_capacity") == 0)

        check("No manager activity",
              all(n(key) == 0 for key in (
                  "logs_accepted",
                  "errors_accepted",
                  "logs_received",
                  "errors_received",
                  "logs_written",
                  "errors_written",
                  "logs_dropped",
                  "errors_dropped",
              )))

    passed = sum(checks)

    print(f"\nIndependent checks: {passed}/{len(checks)}")
    print(f"VALIDATION: "
          f"{'PASS' if all(checks) else 'FAIL'}")

    return all(checks)


def main():
    parser = argparse.ArgumentParser()

    parser.add_argument("directory", type=Path)
    parser.add_argument("--mode", choices=["file", "discard"],
                        required=True)
    parser.add_argument("--logs", type=int, required=True)
    parser.add_argument("--errors", type=int, required=True)
    parser.add_argument("--filtered", type=int, default=0)
    parser.add_argument("--require-periodic",
                        action="store_true")
    parser.add_argument("--require-drops",
                        action="store_true")

    args = parser.parse_args()

    try:
        passed = validate(
            args.directory,
            args.mode,
            args.logs,
            args.errors,
            args.filtered,
            args.require_periodic,
            args.require_drops,
        )
    except (OSError, ValueError, KeyError) as exc:
        print(f"Validation error: {exc}", file=sys.stderr)
        return 1

    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())

