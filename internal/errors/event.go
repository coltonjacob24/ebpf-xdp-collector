package errors

import "time"

// Severity represents the operational impact of an error.
type Severity string

const (
	Recoverable Severity = "RECOVERABLE"
	Critical    Severity = "CRITICAL"
	Fatal       Severity = "FATAL"
)

// ErrorEvent represents a structured application error.
type ErrorEvent struct {
	Timestamp time.Time
	Severity  Severity
	Component string
	Operation string
	Err       error
}

// NewEvent creates a timestamped error event.
func NewEvent(
	severity Severity,
	component string,
	operation string,
	err error,
) ErrorEvent {
	return ErrorEvent{
		Timestamp: time.Now().UTC(),
		Severity:  severity,
		Component: component,
		Operation: operation,
		Err:       err,
	}
}
