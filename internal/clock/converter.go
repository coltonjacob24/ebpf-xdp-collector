package clock

import (
	"errors"
	"fmt"
	"math"
	"time"
)

var (
	ErrInvalidCalibration = errors.New(
		"invalid clock calibration",
	)

	ErrTimestampOverflow = errors.New(
		"timestamp conversion overflow",
	)

	ErrInvalidEpochTime = errors.New(
		"invalid Unix epoch timestamp",
	)
)

// Converter maps monotonic kernel timestamps to
// Unix epoch nanoseconds.
//
// Once constructed, a Converter is immutable and
// safe for concurrent use.
type Converter struct {
	offsetNS      int64
	uncertaintyNS int64
}

// NewConverter constructs a converter from a
// monotonic clock sample and a realtime clock sample.
func NewConverter(
	monotonicNS int64,
	realtimeNS int64,
	uncertaintyNS int64,
) (Converter, error) {
	if monotonicNS < 0 ||
		realtimeNS <= 0 ||
		uncertaintyNS < 0 {
		return Converter{}, ErrInvalidCalibration
	}

	return Converter{
		offsetNS:      realtimeNS - monotonicNS,
		uncertaintyNS: uncertaintyNS,
	}, nil
}

// OffsetNS returns the calibrated clock offset.
func (c Converter) OffsetNS() int64 {
	return c.offsetNS
}

// UncertaintyNS returns the estimated uncertainty
// introduced by the clock sampling interval.
func (c Converter) UncertaintyNS() int64 {
	return c.uncertaintyNS
}

// UnixNano converts a monotonic kernel timestamp
// into Unix epoch nanoseconds.
func (c Converter) UnixNano(
	kernelNS uint64,
) (int64, error) {
	if kernelNS > math.MaxInt64 {
		return 0, fmt.Errorf(
			"%w: kernel timestamp exceeds int64",
			ErrTimestampOverflow,
		)
	}

	monotonicNS := int64(kernelNS)

	if c.offsetNS > 0 &&
		monotonicNS > math.MaxInt64-c.offsetNS {
		return 0, ErrTimestampOverflow
	}

	epochNS := monotonicNS + c.offsetNS

	if epochNS <= 0 {
		return 0, ErrInvalidEpochTime
	}

	return epochNS, nil
}

// Convert returns the point timestamp and epoch_time
// field value from the same calculation.
func (c Converter) Convert(
	kernelNS uint64,
) (time.Time, int64, error) {
	epochNS, err := c.UnixNano(kernelNS)
	if err != nil {
		return time.Time{}, 0, err
	}

	timestamp := time.Unix(0, epochNS).UTC()

	return timestamp, epochNS, nil
}
