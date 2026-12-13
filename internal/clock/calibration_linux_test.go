package clock

import (
	"errors"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestCalibrate(t *testing.T) {
	converter, err := Calibrate(
		DefaultCalibrationSamples,
	)
	if err != nil {
		t.Fatal(err)
	}

	before := time.Now().UnixNano()

	monotonicNS, err := readClockNS(
		unix.CLOCK_MONOTONIC,
	)
	if err != nil {
		t.Fatal(err)
	}

	after := time.Now().UnixNano()

	timestamp, epochTime, err :=
		converter.Convert(uint64(monotonicNS))

	if err != nil {
		t.Fatal(err)
	}

	if timestamp.UnixNano() != epochTime {
		t.Fatal("Point and field timestamps differ")
	}

	// Allow a small tolerance for clock calibration
	// uncertainty and virtual machine scheduling.
	tolerance := int64(10 * time.Millisecond)

	if epochTime < before-tolerance ||
		epochTime > after+tolerance {
		t.Errorf(
			"Converted time outside expected window: "+
				"before=%d converted=%d after=%d",
			before,
			epochTime,
			after,
		)
	}

	t.Logf(
		"Clock offset: %d ns",
		converter.OffsetNS(),
	)

	t.Logf(
		"Calibration uncertainty: %d ns",
		converter.UncertaintyNS(),
	)

	t.Logf(
		"Monotonic timestamp: %d",
		monotonicNS,
	)

	t.Logf(
		"Point timestamp:     %d",
		timestamp.UnixNano(),
	)

	t.Logf(
		"epoch_time:          %d",
		epochTime,
	)

	t.Logf(
		"UTC timestamp: %s",
		timestamp.Format(time.RFC3339Nano),
	)
}

func TestCalibrateInvalidSamples(t *testing.T) {
	for _, samples := range []int{-1, 0} {
		_, err := Calibrate(samples)

		if !errors.Is(
			err,
			ErrInvalidCalibration,
		) {
			t.Errorf(
				"samples=%d: unexpected error %v",
				samples,
				err,
			)
		}
	}
}

func TestReadInvalidClock(t *testing.T) {
	_, err := readClockNS(-1)

	if err == nil {
		t.Fatal("Expected invalid clock error")
	}
}
