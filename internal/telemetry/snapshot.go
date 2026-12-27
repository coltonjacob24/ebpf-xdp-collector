package telemetry

// Snapshot combines manager, filtering, and intentional
// discard statistics into a single telemetry snapshot.
//
// Nil sources contribute zero-valued statistics.
//
// Live snapshots are observational and are not guaranteed
// to be transactionally consistent across sources.
// Exact accounting requires stopped producers and drained
// consumers.
func Snapshot(
	manager *Manager,
	reporter *FilterReporter,
	discard *CountingDiscardReporter,
) Stats {
	var stats Stats

	if manager != nil {
		stats = manager.Stats()
	}

	if reporter != nil {
		filter := reporter.Stats()

		stats.LogsAttempted = filter.LogsAttempted
		stats.LogsFiltered = filter.LogsFiltered
		stats.LogsInvalid = filter.LogsInvalid
		stats.LogsForwarded = filter.LogsForwarded

		stats.ErrorsAttempted = filter.ErrorsAttempted
		stats.ErrorsForwarded = filter.ErrorsForwarded
	}

	if discard != nil {
		discarded := discard.Stats()

		stats.LogsDiscarded = discarded.LogsDiscarded
		stats.ErrorsDiscarded = discarded.ErrorsDiscarded
	}

	return stats
}
