package logging

import (
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/coltonjacob24/ebpf-xdp-collector/internal/consumerstats"
)

// Result contains the final statistics of a log consumer.
type Result struct {
	Received    uint64
	Written     uint64
	WriteErrors uint64
	LastError   error
}

// Log consumes log events until logChan is closed.
//
// The caller owns the channel and writer.
// Log does not close either resource.
func Log(
	logChan <-chan LogEvent,
	writer io.Writer,
) Result {
	return LogWithStats(logChan, writer, nil)
}

// LogWithStats consumes log events while maintaining
// externally observable consumer statistics.
//
// A nil counters pointer creates private counters.
// Supplied counters must be dedicated to this consumer
// and initially unused.
//
// The caller owns the channel, writer, and counters.
func LogWithStats(
	logChan <-chan LogEvent,
	writer io.Writer,
	counters *consumerstats.Counters,
) Result {
	if counters == nil {
		counters = &consumerstats.Counters{}
	}

	var lastError error

	for event := range logChan {
		counters.RecordReceived()

		if event.Timestamp.IsZero() {
			event.Timestamp = time.Now().UTC()
		}

		line := fmt.Sprintf(
			"%s [%s] [%s] %s\n",
			event.Timestamp.UTC().Format(time.RFC3339Nano),
			sanitize(string(event.Level)),
			sanitize(event.Component),
			sanitize(event.Message),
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

// sanitize prevents embedded line breaks and terminal
// control characters from corrupting log records.
func sanitize(value string) string {
	return strings.Map(func(r rune) rune {
		if r < 32 || r == 127 {
			return ' '
		}

		return r
	}, value)
}
