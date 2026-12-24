package logging

import "time"

// Level represents the severity of a log event.
type Level string

const (
	DEBUG Level = "DEBUG"
	INFO  Level = "INFO"
	WARN  Level = "WARN"
)

// LogEvent represents a structured application log.
type LogEvent struct {
	Timestamp time.Time
	Level     Level
	Component string
	Message   string
}

// NewEvent creates a timestamped log event.
func NewEvent(
	level Level,
	component string,
	message string,
) LogEvent {
	return LogEvent{
		Timestamp: time.Now().UTC(),
		Level:     level,
		Component: component,
		Message:   message,
	}
}
