package errors

import (
	"fmt"
	"io"
	"strings"
	"time"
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
	var result Result

	for event := range errChan {
		result.Received++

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
			result.WriteErrors++
			result.LastError = err
			continue
		}

		result.Written++
	}

	return result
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
