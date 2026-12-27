package main

import (
	"fmt"
	"sync"
	"time"

	apperrors "github.com/coltonjacob24/ebpf-xdp-collector/internal/errors"
	"github.com/coltonjacob24/ebpf-xdp-collector/internal/telemetry"
)

func executeWorkload(
	cfg workloadConfig,
	reporter *telemetry.FilterReporter,
) time.Duration {
	var wg sync.WaitGroup

	start := time.Now()

	wg.Add(cfg.Producers)

	for i := 0; i < cfg.Producers; i++ {
		go func(id int) {
			defer wg.Done()

			executeProducer(cfg, reporter, id)
		}(i)
	}

	wg.Wait()

	return time.Since(start)
}

func executeProducer(
	cfg workloadConfig,
	reporter *telemetry.FilterReporter,
	id int,
) {
	component := fmt.Sprintf("producer-%d", id)

	for i := 0; i < cfg.Messages; i++ {
		message := i + 1

		reporter.TryLogLazy(
			cfg.EventLevel,
			component,
			func() string {
				return fmt.Sprintf(
					"message=%d", message,
				)
			},
		)

		if cfg.ErrorEvery > 0 &&
			message%cfg.ErrorEvery == 0 {

			reporter.TryError(
				apperrors.NewEvent(
					apperrors.Recoverable,
					component,
					"simulation",
					fmt.Errorf(
						"simulated error=%d",
						message,
					),
				),
			)
		}

		if cfg.Interval > 0 &&
			message < cfg.Messages {

			time.Sleep(cfg.Interval)
		}
	}
}
