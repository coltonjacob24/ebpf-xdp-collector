package errors

import (
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/coltonjacob24/ebpf-xdp-collector/internal/consumerstats"
)

// Result contains the final statistics of an error consumer.
type Result struct {
	Received    uint64
	Written     uint64
	WriteErrors uint64
	LastError   error
}

// Error consumes error events until errChan is closed.
//
// The caller owns the channel and writer.
// Error does not close either resource.
func Error(
	errChan <-chan ErrorEvent,
	writer io.Writer,
) Result {
	return ErrorWithStats(errChan, writer, nil)
}

// ErrorWithStats consumes error events while maintaining
// externally observable consumer statistics.
//
// A nil counters pointer creates private counters.
// Supplied counters must be dedicated to this consumer
// and initially unused.
//
// The caller owns the channel, writer, and counters.
func ErrorWithStats(
	errChan <-chan ErrorEvent,
	writer io.Writer,
	counters *consumerstats.Counters,
) Result {
	if counters == nil {
		counters = &consumerstats.Counters{}
	}

	var lastError error

	for event := range errChan {
		counters.RecordReceived()

		if event.Timestamp.IsZero() {
			event.Timestamp = time.Now().UTC()
		}

		message := "<nil error>"

		if event.Err != nil {
			message = event.Err.Error()
		}

		line := fmt.Sprintf(
			"%s [%s] [%s] [%s] %s\n",
			event.Timestamp.UTC().Format(time.RFC3339Nano),
			sanitize(string(event.Severity)),
			sanitize(event.Component),
			sanitize(event.Operation),
			sanitize(message),
		)

		n, err := io.WriteString(writer, line)

		if err == nil && n != len(line) {
			err = io.ErrShortWrite
		}

		if err != nil {
			counters.RecordWriteError()
			lastError = err
			continue
		}

		counters.RecordWritten()
	}

	stats := counters.Snapshot()

	return Result{
		Received:    stats.Received,
		Written:     stats.Written,
		WriteErrors: stats.WriteErrors,
		LastError:   lastError,
	}
}

// sanitize removes control characters from error records.
func sanitize(value string) string {
	return strings.Map(func(r rune) rune {
		if r < 32 || r == 127 {
			return ' '
		}

		return r
	}, value)
}
