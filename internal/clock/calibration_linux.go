package clock

import (
	"fmt"
	"math"

	"golang.org/x/sys/unix"
)

const DefaultCalibrationSamples = 16

// readClockNS reads a Linux clock in nanoseconds.
func readClockNS(clockID int32) (int64, error) {
	var ts unix.Timespec

	if err := unix.ClockGettime(
		clockID,
		&ts,
	); err != nil {
		return 0, err
	}

	return ts.Nano(), nil
}

// Calibrate establishes the relationship between
// CLOCK_MONOTONIC and CLOCK_REALTIME.
//
// Multiple samples are collected, and the sample
// with the shortest monotonic interval is selected.
func Calibrate(samples int) (Converter, error) {
	if samples <= 0 {
		return Converter{}, fmt.Errorf(
			"%w: sample count must be positive",
			ErrInvalidCalibration,
		)
	}

	var bestMonotonic int64
	var bestRealtime int64

	bestWindow := int64(math.MaxInt64)

	for i := 0; i < samples; i++ {
		before, err := readClockNS(
			unix.CLOCK_MONOTONIC,
		)
		if err != nil {
			return Converter{}, fmt.Errorf(
				"read monotonic clock before: %w",
				err,
			)
		}

		realtime, err := readClockNS(
			unix.CLOCK_REALTIME,
		)
		if err != nil {
			return Converter{}, fmt.Errorf(
				"read realtime clock: %w",
				err,
			)
		}

		after, err := readClockNS(
			unix.CLOCK_MONOTONIC,
		)
		if err != nil {
			return Converter{}, fmt.Errorf(
				"read monotonic clock after: %w",
				err,
			)
		}

		if after < before {
			continue
		}

		window := after - before

		if window < bestWindow {
			bestWindow = window
			bestMonotonic = before + window/2
			bestRealtime = realtime
		}
	}

	if bestWindow == math.MaxInt64 {
		return Converter{}, ErrInvalidCalibration
	}

	return NewConverter(
		bestMonotonic,
		bestRealtime,
		bestWindow/2+bestWindow%2,
	)
}
