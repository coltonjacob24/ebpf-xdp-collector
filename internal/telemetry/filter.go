package telemetry

import (
	"fmt"
	"sync/atomic"

	apperrors "github.com/coltonjacob24/ebpf-xdp-collector/internal/errors"
	"github.com/coltonjacob24/ebpf-xdp-collector/internal/logging"
)

// FilterStats contains cumulative reporter statistics.
//
// Live snapshots are not transactionally consistent
// while concurrent submissions are active.
type FilterStats struct {
	LogsAttempted   uint64
	LogsFiltered    uint64
	LogsInvalid     uint64
	LogsForwarded   uint64
	ErrorsAttempted uint64
	ErrorsForwarded uint64
}

// FilterReporter applies a minimum log level before
// forwarding events to another Reporter.
//
// Error events are never filtered by log level.
//
// A FilterReporter must not be copied after initialization.
type FilterReporter struct {
	next    Reporter
	minimum logging.Level

	logsAttempted   atomic.Uint64
	filtered        atomic.Uint64
	logsInvalid     atomic.Uint64
	logsForwarded   atomic.Uint64
	errorsAttempted atomic.Uint64
	errorsForwarded atomic.Uint64
}

var _ Reporter = (*FilterReporter)(nil)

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

// TryLog submits an already constructed log event.
func (r *FilterReporter) TryLog(
	event logging.LogEvent,
) bool {
	r.logsAttempted.Add(1)

	if !event.Level.Valid() {
		r.logsInvalid.Add(1)
		return false
	}

	if !r.minimum.Allows(event.Level) {
		r.filtered.Add(1)
		return true
	}

	r.logsForwarded.Add(1)

	return r.next.TryLog(event)
}

// TryLogLazy constructs the message only when necessary.
//
// Invalid and filtered messages are accounted for without
// invoking the message-construction function.
//
// Messages forwarded to CountingDiscardReporter do not
// require formatting or timestamp construction.
func (r *FilterReporter) TryLogLazy(
	level logging.Level,
	component string,
	message func() string,
) bool {
	r.logsAttempted.Add(1)

	if !level.Valid() {
		r.logsInvalid.Add(1)
		return false
	}

	if !r.minimum.Allows(level) {
		r.filtered.Add(1)
		return true
	}

	if message == nil {
		r.logsInvalid.Add(1)
		return false
	}

	r.logsForwarded.Add(1)

	if discard, ok := r.next.(*CountingDiscardReporter); ok {
		return discard.TryLog(logging.LogEvent{})
	}

	return r.next.TryLog(logging.NewEvent(
		level,
		component,
		message(),
	))
}

// TryError forwards all error events.
func (r *FilterReporter) TryError(
	event apperrors.ErrorEvent,
) bool {
	r.errorsAttempted.Add(1)
	r.errorsForwarded.Add(1)

	return r.next.TryError(event)
}

// FilteredLogs preserves the existing statistics interface.
func (r *FilterReporter) FilteredLogs() uint64 {
	return r.filtered.Load()
}

// Enabled reports whether a log level meets the minimum.
//
// This method does not count as a submission attempt.
func (r *FilterReporter) Enabled(level logging.Level) bool {
	return r.minimum.Allows(level)
}

// Stats returns cumulative reporter statistics.
func (r *FilterReporter) Stats() FilterStats {
	return FilterStats{
		LogsAttempted:   r.logsAttempted.Load(),
		LogsFiltered:    r.filtered.Load(),
		LogsInvalid:     r.logsInvalid.Load(),
		LogsForwarded:   r.logsForwarded.Load(),
		ErrorsAttempted: r.errorsAttempted.Load(),
		ErrorsForwarded: r.errorsForwarded.Load(),
	}
}
