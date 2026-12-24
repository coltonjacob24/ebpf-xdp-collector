package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	apperrors "github.com/coltonjacob24/ebpf-xdp-collector/internal/errors"
	"github.com/coltonjacob24/ebpf-xdp-collector/internal/logging"
	"github.com/coltonjacob24/ebpf-xdp-collector/internal/telemetry"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "logging test failed: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	producers := flag.Int(
		"producers", 4,
		"number of concurrent producers",
	)

	messages := flag.Int(
		"messages", 1000,
		"iterations per producer",
	)

	logBuffer := flag.Int(
		"log-buffer", 4096,
		"log channel capacity",
	)

	errBuffer := flag.Int(
		"err-buffer", 1024,
		"error channel capacity",
	)

	interval := flag.Duration(
		"interval", time.Millisecond,
		"delay between producer iterations",
	)

	dir := flag.String(
		"dir", "logs/test",
		"output directory",
	)

	errorEvery := flag.Int(
		"error-every", 10,
		"generate an error every N iterations",
	)

	flag.Parse()

	if *producers <= 0 ||
		*messages <= 0 ||
		*errorEvery <= 0 ||
		*interval < 0 {
		return errors.New("invalid test parameters")
	}

	cfg := telemetry.Config{
		LogFile: filepath.Join(
			*dir, "collector.log",
		),
		ErrorFile: filepath.Join(
			*dir, "error.log",
		),
		LogChannelSize:   *logBuffer,
		ErrorChannelSize: *errBuffer,
	}

	manager, err := telemetry.New(cfg)
	if err != nil {
		return fmt.Errorf(
			"initialize telemetry: %w", err,
		)
	}

	defer manager.Close()

	fmt.Println("Telemetry functional test")
	fmt.Println("-------------------------")
	fmt.Printf("Producers:      %d\n", *producers)
	fmt.Printf("Messages:       %d\n", *messages)
	fmt.Printf("Log buffer:     %d\n", *logBuffer)
	fmt.Printf("Error buffer:   %d\n", *errBuffer)
	fmt.Printf("Interval:       %s\n", *interval)
	fmt.Printf("Error every:    %d\n", *errorEvery)
	fmt.Printf("Output:         %s\n\n", *dir)

	var wg sync.WaitGroup

	start := time.Now()

	for i := 0; i < *producers; i++ {
		wg.Add(1)

		go func(id int) {
			defer wg.Done()

			component := fmt.Sprintf(
				"producer-%d", id,
			)

			for j := 1; j <= *messages; j++ {
				manager.TryLog(logging.NewEvent(
					logging.INFO,
					component,
					fmt.Sprintf(
						"message=%d", j,
					),
				))

				if j%*errorEvery == 0 {
					manager.TryError(
						apperrors.NewEvent(
							apperrors.Recoverable,
							component,
							"simulation",
							fmt.Errorf(
								"simulated error=%d",
								j,
							),
						),
					)
				}

				if *interval > 0 && j < *messages {
					time.Sleep(*interval)
				}
			}
		}(i)
	}

	wg.Wait()

	producerDuration := time.Since(start)

	shutdownStart := time.Now()

	closeErr := manager.Close()

	shutdownDuration := time.Since(shutdownStart)
	totalDuration := time.Since(start)

	stats := manager.Stats()

	expectedLogs := uint64(*producers) *
		uint64(*messages)

	expectedErrors := uint64(*producers) *
		uint64(*messages / *errorEvery)

	fmt.Println("Log statistics")
	fmt.Println("--------------")

	printStats(
		expectedLogs,
		stats.LogsAccepted,
		stats.LogsDropped,
		stats.LogsRejected,
		stats.LogsReceived,
		stats.LogsWritten,
		stats.LogWriteErrors,
	)

	fmt.Println("\nError statistics")
	fmt.Println("----------------")

	printStats(
		expectedErrors,
		stats.ErrorsAccepted,
		stats.ErrorsDropped,
		stats.ErrorsRejected,
		stats.ErrorsReceived,
		stats.ErrorsWritten,
		stats.ErrorWriteErrors,
	)

	totalAttempted := expectedLogs + expectedErrors
	totalWritten := stats.LogsWritten +
		stats.ErrorsWritten

	fmt.Println("\nPerformance")
	fmt.Println("-----------")

	fmt.Printf(
		"Producer duration: %s\n",
		producerDuration,
	)

	fmt.Printf(
		"Shutdown duration: %s\n",
		shutdownDuration,
	)

	fmt.Printf(
		"Total duration:    %s\n",
		totalDuration,
	)

	fmt.Printf(
		"Submission rate:   %.2f events/sec\n",
		float64(totalAttempted)/
			producerDuration.Seconds(),
	)

	fmt.Printf(
		"Effective writes:  %.2f events/sec\n",
		float64(totalWritten)/
			totalDuration.Seconds(),
	)

	logsValid := reconcile(
		expectedLogs,
		stats.LogsAccepted,
		stats.LogsDropped,
		stats.LogsRejected,
		stats.LogsReceived,
		stats.LogsWritten,
		stats.LogWriteErrors,
	)

	errorsValid := reconcile(
		expectedErrors,
		stats.ErrorsAccepted,
		stats.ErrorsDropped,
		stats.ErrorsRejected,
		stats.ErrorsReceived,
		stats.ErrorsWritten,
		stats.ErrorWriteErrors,
	)

	fmt.Println("\nValidation")
	fmt.Println("----------")
	fmt.Printf("Log accounting:   %t\n", logsValid)
	fmt.Printf("Error accounting: %t\n", errorsValid)
	fmt.Printf("Manager closed:   %t\n", stats.Closed)

	if closeErr != nil {
		return fmt.Errorf(
			"telemetry shutdown: %w", closeErr,
		)
	}

	if !logsValid || !errorsValid || !stats.Closed {
		return errors.New(
			"telemetry validation failed",
		)
	}

	if stats.LogWriteErrors != 0 ||
		stats.ErrorWriteErrors != 0 {
		return errors.New("file write failures detected")
	}

	fmt.Println("\nRESULT: PASS")

	return nil
}

func printStats(
	attempted uint64,
	accepted uint64,
	dropped uint64,
	rejected uint64,
	received uint64,
	written uint64,
	writeErrors uint64,
) {
	fmt.Printf("Attempted:    %d\n", attempted)
	fmt.Printf("Accepted:     %d\n", accepted)
	fmt.Printf("Dropped:      %d\n", dropped)
	fmt.Printf("Rejected:     %d\n", rejected)
	fmt.Printf("Received:     %d\n", received)
	fmt.Printf("Written:      %d\n", written)
	fmt.Printf("Write errors: %d\n", writeErrors)

	if attempted > 0 {
		fmt.Printf(
			"Drop rate:    %.4f%%\n",
			100*float64(dropped)/
				float64(attempted),
		)
	}
}

func reconcile(
	attempted uint64,
	accepted uint64,
	dropped uint64,
	rejected uint64,
	received uint64,
	written uint64,
	writeErrors uint64,
) bool {
	return attempted == accepted+dropped+rejected &&
		accepted == received &&
		received == written+writeErrors
}
