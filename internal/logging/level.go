package logging

import (
	"fmt"
	"strings"
)

// ParseLevel converts a configuration value into a
// supported logging level.
func ParseLevel(value string) (Level, error) {
	switch strings.ToUpper(strings.TrimSpace(value)) {
	case string(DEBUG):
		return DEBUG, nil

	case string(INFO):
		return INFO, nil

	case string(WARN):
		return WARN, nil

	default:
		return "", fmt.Errorf(
			"unsupported log level %q (expected debug, info, or warn)",
			value,
		)
	}
}

// Valid reports whether a level is supported.
func (level Level) Valid() bool {
	return level.rank() > 0
}

// Allows reports whether an event meets the minimum
// configured logging level.
func (level Level) Allows(event Level) bool {
	return level.Valid() &&
		event.Valid() &&
		event.rank() >= level.rank()
}

// rank defines the relative severity of log levels.
func (level Level) rank() int {
	switch level {
	case DEBUG:
		return 1

	case INFO:
		return 2

	case WARN:
		return 3

	default:
		return 0
	}
}
