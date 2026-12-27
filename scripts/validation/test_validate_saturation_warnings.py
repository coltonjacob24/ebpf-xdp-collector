#!/usr/bin/env python3

import contextlib
import io
import tempfile
import unittest
from pathlib import Path

from validate_saturation_warnings import (
    MAX_UINT64,
    parse_warning,
    validate,
)


def warning(
    interval_logs=10,
    interval_errors=5,
    total_logs=10,
    total_errors=5,
):
    return (
        "2026-12-27T20:00:00.000000001Z "
        "[WARN] [telemetry] diagnostic saturation: "
        f"interval_logs_dropped={interval_logs} "
        f"interval_errors_dropped={interval_errors} "
        f"total_logs_dropped={total_logs} "
        f"total_errors_dropped={total_errors}"
    )


class TestWarningParser(unittest.TestCase):

    def test_valid_warning(self):
        self.assertEqual(
            parse_warning(warning()),
            (10, 5, 10, 5),
        )

    def test_maximum_uint64(self):
        self.assertEqual(
            parse_warning(
                warning(MAX_UINT64, 0, MAX_UINT64, 0)
            ),
            (MAX_UINT64, 0, MAX_UINT64, 0),
        )

    def test_wrong_severity(self):
        with self.assertRaises(ValueError):
            parse_warning(
                warning().replace("[WARN]", "[INFO]")
            )

    def test_wrong_component(self):
        with self.assertRaises(ValueError):
            parse_warning(
                warning().replace(
                    "[telemetry]", "[collector]"
                )
            )

    def test_negative_counter(self):
        with self.assertRaises(ValueError):
            parse_warning(warning(interval_logs=-1))

    def test_counter_overflow(self):
        with self.assertRaises(ValueError):
            parse_warning(
                warning(total_logs=MAX_UINT64 + 1)
            )

    def test_missing_field(self):
        with self.assertRaises(ValueError):
            parse_warning(
                warning().replace(
                    " total_errors_dropped=5", ""
                )
            )

    def test_extra_field(self):
        with self.assertRaises(ValueError):
            parse_warning(
                warning() + " unexpected=1"
            )

    def test_nonnumeric_counter(self):
        with self.assertRaises(ValueError):
            parse_warning(
                warning().replace(
                    "interval_logs_dropped=10",
                    "interval_logs_dropped=abc",
                )
            )


class TestWarningValidation(unittest.TestCase):

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)

        self.directory = Path(self.temp.name)

        (self.directory / "logs").mkdir()

    def write_evidence(
        self,
        records=None,
        attempted=1,
        accepted=1,
        final_logs=100,
        final_errors=50,
        closed="true",
        finished="true",
        invalid=0,
        rejected=0,
        write_errors=0,
        mode="file",
    ):
        if records is None:
            records = [warning()]

        output = (
            f"mode={mode}\n"
            f"saturation_attempted={attempted}\n"
            f"saturation_reporter_success={accepted}\n"
            "final logs_attempted=1000 "
            f"logs_dropped={final_logs} "
            f"errors_dropped={final_errors} "
            f"logs_invalid={invalid} "
            f"logs_rejected={rejected} "
            f"log_write_errors={write_errors} "
            f"closed={closed} "
            f"finished={finished}\n"
        )

        (self.directory / "stdout.txt").write_text(
            output,
            encoding="utf-8",
        )

        content = "".join(
            record + "\n" for record in records
        )

        (
            self.directory / "logs" / "collector.log"
        ).write_text(
            content,
            encoding="utf-8",
        )

    def run_validation(self, require_warning=True):
        output = io.StringIO()

        with contextlib.redirect_stdout(output):
            result = validate(
                self.directory,
                require_warning=require_warning,
            )

        return result, output.getvalue()

    def assert_validation(self, expected, **kwargs):
        self.write_evidence(**kwargs)

        result, output = self.run_validation()

        self.assertEqual(result, expected, output)

    def test_valid_single_warning(self):
        self.assert_validation(True)

    def test_valid_consecutive_warnings(self):
        self.assert_validation(
            True,
            records=[
                warning(10, 5, 10, 5),
                warning(20, 10, 30, 15),
            ],
            attempted=2,
            accepted=2,
        )

    def test_valid_missing_observations(self):
        self.assert_validation(
            True,
            records=[
                warning(10, 5, 10, 5),
                warning(5, 2, 80, 40),
            ],
            attempted=10,
            accepted=2,
        )

    def test_valid_no_warnings(self):
        self.write_evidence(
            records=[],
            attempted=0,
            accepted=0,
            final_logs=0,
            final_errors=0,
        )

        result, output = self.run_validation(
            require_warning=False
        )

        self.assertTrue(result, output)

    def test_accepted_exceeds_attempted(self):
        self.assert_validation(
            False,
            attempted=0,
            accepted=1,
        )

    def test_persisted_count_mismatch(self):
        self.assert_validation(
            False,
            attempted=2,
            accepted=2,
        )

    def test_required_warning_missing(self):
        self.assert_validation(
            False,
            records=[],
            attempted=1,
            accepted=0,
        )

    def test_zero_interval_loss(self):
        self.assert_validation(
            False,
            records=[warning(0, 0, 10, 5)],
        )

    def test_cumulative_counter_regression(self):
        self.assert_validation(
            False,
            records=[
                warning(10, 5, 10, 5),
                warning(1, 1, 9, 4),
            ],
            attempted=2,
            accepted=2,
        )

    def test_interval_exceeds_cumulative(self):
        self.assert_validation(
            False,
            records=[warning(11, 5, 10, 5)],
        )

    def test_interval_exceeds_observed_change(self):
        self.assert_validation(
            False,
            records=[
                warning(10, 5, 10, 5),
                warning(6, 3, 15, 7),
            ],
            attempted=2,
            accepted=2,
        )

    def test_cumulative_exceeds_final(self):
        self.assert_validation(
            False,
            records=[warning(10, 5, 101, 51)],
        )

    def test_malformed_persisted_warning(self):
        self.assert_validation(
            False,
            records=[
                warning().replace("[WARN]", "[DEBUG]")
            ],
        )

    def test_incomplete_shutdown(self):
        self.assert_validation(
            False,
            finished="false",
        )

    def test_invalid_or_rejected_events(self):
        self.assert_validation(
            False,
            invalid=1,
            rejected=1,
        )

    def test_write_failure(self):
        self.assert_validation(
            False,
            write_errors=1,
        )


if __name__ == "__main__":
    unittest.main()
