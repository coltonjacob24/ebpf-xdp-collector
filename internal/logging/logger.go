package logging

import (
	"fmt"
	"io"
	"strings"
	"time"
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
	var result Result

	for event := range logChan {
		result.Received++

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
			result.WriteErrors++
			result.LastError = err
			continue
		}

		result.Written++
	}

	return result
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
