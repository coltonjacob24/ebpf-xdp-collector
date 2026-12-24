package telemetry

import (
	"fmt"
	"sync/atomic"

	apperrors "github.com/coltonjacob24/ebpf-xdp-collector/internal/errors"
	"github.com/coltonjacob24/ebpf-xdp-collector/internal/logging"
)

// FilterReporter applies a minimum log level before
// forwarding events to another Reporter.
//
// Error events are never filtered by log level.
//
// A FilterReporter must not be copied after initialization.
type FilterReporter struct {
	next    Reporter
	minimum logging.Level

	filtered atomic.Uint64
}

var _ Reporter = (*FilterReporter)(nil)

// NewFilterReporter constructs a level-filtering reporter.
func NewFilterReporter(
	next Reporter,
	minimum logging.Level,
) (*FilterReporter, error) {
	if next == nil {
		return nil, fmt.Errorf("reporter is required")
	}

	if !minimum.Valid() {
		return nil, fmt.Errorf(
			"invalid minimum log level %q",
			minimum,
		)
	}

	return &FilterReporter{
		next:    next,
		minimum: minimum,
	}, nil
}

// TryLog forwards events meeting the configured minimum.
//
// Intentionally filtered events are considered handled,
// rather than dropped due to channel saturation.
func (r *FilterReporter) TryLog(
	event logging.LogEvent,
) bool {
	if !event.Level.Valid() {
		return false
	}

	if !r.minimum.Allows(event.Level) {
		r.filtered.Add(1)
		return true
	}

	return r.next.TryLog(event)
}

// TryError forwards all error events.
func (r *FilterReporter) TryError(
	event apperrors.ErrorEvent,
) bool {
	return r.next.TryError(event)
}

// FilteredLogs returns the number of intentionally
// suppressed log events.
func (r *FilterReporter) FilteredLogs() uint64 {
	return r.filtered.Load()
}

// Enabled reports whether the specified log level
// meets the configured minimum.
func (r *FilterReporter) Enabled(level logging.Level) bool {
	return r.minimum.Allows(level)
}
