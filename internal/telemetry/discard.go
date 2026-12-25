package telemetry

import (
	"sync/atomic"

	apperrors "github.com/coltonjacob24/ebpf-xdp-collector/internal/errors"
	"github.com/coltonjacob24/ebpf-xdp-collector/internal/logging"
)

// DiscardStats contains intentionally discarded events.
type DiscardStats struct {
	LogsDiscarded   uint64
	ErrorsDiscarded uint64
}

// CountingDiscardReporter discards diagnostic events
// while maintaining cumulative statistics.
//
// It must not be copied after initialization.
type CountingDiscardReporter struct {
	logsDiscarded   atomic.Uint64
	errorsDiscarded atomic.Uint64
}

var _ Reporter = (*CountingDiscardReporter)(nil)

func NewCountingDiscardReporter() *CountingDiscardReporter {
	return &CountingDiscardReporter{}
}

func (r *CountingDiscardReporter) TryLog(
	_ logging.LogEvent,
) bool {
	r.logsDiscarded.Add(1)
	return true
}

func (r *CountingDiscardReporter) TryError(
	_ apperrors.ErrorEvent,
) bool {
	r.errorsDiscarded.Add(1)
	return true
}

func (r *CountingDiscardReporter) Stats() DiscardStats {
	return DiscardStats{
		LogsDiscarded:   r.logsDiscarded.Load(),
		ErrorsDiscarded: r.errorsDiscarded.Load(),
	}
}
