package telemetry

import (
	"errors"
	"fmt"
	"io"
	"time"
)

// ReportShutdown validates final accounting and writes
// an independent telemetry shutdown summary.
//
// The output must not route through the telemetry manager
// being summarized.
//
// closeErr influences the reported shutdown status but
// remains the caller's responsibility to propagate.
//
// The returned error represents accounting or summary
// output failures.
func ReportShutdown(
	output io.Writer,
	mode Mode,
	stats Stats,
	producersStopped bool,
	closeErr error,
) error {
	accountingErr := ValidateAccounting(
		mode,
		stats,
		producersStopped,
	)

	level := "INFO"

	if accountingErr != nil || closeErr != nil {
		level = "ERROR"
	} else if stats.LogsDropped != 0 ||
		stats.ErrorsDropped != 0 ||
		stats.LogsRejected != 0 ||
		stats.ErrorsRejected != 0 ||
		stats.LogsInvalid != 0 ||
		stats.LogWriteErrors != 0 ||
		stats.ErrorWriteErrors != 0 {
		level = "WARN"
	}

	label := fmt.Sprintf(
		"shutdown mode=%s "+
			"accounting_valid=%t "+
			"producers_stopped=%t "+
			"telemetry_close_ok=%t",
		mode,
		accountingErr == nil,
		producersStopped,
		closeErr == nil,
	)

	record := fmt.Sprintf(
		"%s [%s] [telemetry] %s\n",
		time.Now().UTC().Format(time.RFC3339Nano),
		level,
		FormatStats(label, stats),
	)

	n, outputErr := io.WriteString(output, record)

	if outputErr == nil && n != len(record) {
		outputErr = io.ErrShortWrite
	}

	if outputErr != nil {
		outputErr = fmt.Errorf(
			"write final telemetry summary: %w",
			outputErr,
		)
	}

	return errors.Join(accountingErr, outputErr)
}
