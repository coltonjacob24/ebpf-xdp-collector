package telemetry

import (
	apperrors "github.com/coltonjacob24/ebpf-xdp-collector/internal/errors"
	"github.com/coltonjacob24/ebpf-xdp-collector/internal/logging"
)

// Reporter abstracts application diagnostic reporting.
//
// Implementations must be safe for concurrent use.
// Submission must not wait for channel capacity.
//
// A successful submission does not guarantee persistence.
type Reporter interface {
	TryLog(event logging.LogEvent) bool
	TryError(event apperrors.ErrorEvent) bool
}

// Verify interface compatibility at compile time.
var _ Reporter = (*Manager)(nil)
var _ Reporter = DiscardReporter{}

// DiscardReporter intentionally discards diagnostic events.
//
// It is intended for performance benchmarking and situations
// where diagnostic reporting is explicitly disabled.
//
// Discarded events are treated as successfully handled,
// rather than as submission failures.
type DiscardReporter struct{}

// NewDiscardReporter constructs a stateless reporter.
func NewDiscardReporter() DiscardReporter {
	return DiscardReporter{}
}

// TryLog discards a log event.
func (DiscardReporter) TryLog(_ logging.LogEvent) bool {
	return true
}

// TryError discards an error event.
func (DiscardReporter) TryError(_ apperrors.ErrorEvent) bool {
	return true
}
