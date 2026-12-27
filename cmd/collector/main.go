package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/coltonjacob24/ebpf-xdp-collector/internal/clock"
	"github.com/coltonjacob24/ebpf-xdp-collector/internal/config"
	"github.com/coltonjacob24/ebpf-xdp-collector/internal/ebpf"
	apperrors "github.com/coltonjacob24/ebpf-xdp-collector/internal/errors"
	"github.com/coltonjacob24/ebpf-xdp-collector/internal/influx"
	"github.com/coltonjacob24/ebpf-xdp-collector/internal/logging"
	"github.com/coltonjacob24/ebpf-xdp-collector/internal/processor"
	"github.com/coltonjacob24/ebpf-xdp-collector/internal/telemetry"
)

func main() {
	if err := run(); err != nil {
		// Independent fallback for bootstrap, runtime,
		// and telemetry shutdown failures.
		log.Printf("collector stopped: %v", err)
		os.Exit(1)
	}
}

func run() (runErr error) {
	cfg, err := config.Load("internal/config/config.yaml")
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}

	// Register shutdown signals before initializing resources.
	ctx, stopSignal := signal.NotifyContext(
		context.Background(),
		os.Interrupt,
		syscall.SIGTERM,
	)
	defer stopSignal()

	// Initialize diagnostics before collection resources.
	diag, err := newDiagnostics(cfg)
	if err != nil {
		return fmt.Errorf("initialize diagnostics: %w", err)
	}

	// Retain access to writer lifecycle information
	// during deferred telemetry shutdown.
	var influxWriter *influx.Writer

	// Telemetry remains available until all normal
	// collector cleanup operations have completed.
	defer func() {
		if runErr != nil {
			diag.Error(
				apperrors.Fatal,
				"collector",
				"run",
				runErr,
			)
		} else {
			diag.Log(
				logging.INFO,
				"collector",
				"collector resource cleanup complete; closing telemetry",
			)
		}

		// Close and drain the diagnostic consumers.
		closeErr := diag.Close()

		if closeErr != nil {
			runErr = errors.Join(
				runErr,
				fmt.Errorf(
					"close diagnostics: %w",
					closeErr,
				),
			)
		}

		// A writer shutdown timeout may leave workers
		// capable of submitting additional diagnostics.
		//
		// Check completion before taking the snapshot.
		producersStopped := influxWriter == nil ||
			influxWriter.Finished()

		// Capture statistics after telemetry closure.
		finalStats := diag.Stats()

		// Emit the final summary independently of the
		// asynchronous diagnostic infrastructure.
		if summaryErr := telemetry.ReportShutdown(
			os.Stderr,
			cfg.Telemetry.Mode,
			finalStats,
			producersStopped,
			closeErr,
		); summaryErr != nil {
			runErr = errors.Join(
				runErr,
				fmt.Errorf(
					"final telemetry accounting: %w",
					summaryErr,
				),
			)
		}
	}()

	diag.Log(
		logging.INFO,
		"collector",
		"collector mode=%s telemetry_mode=%s log_level=%s stats_interval=%s",
		cfg.Collector.Mode,
		cfg.Telemetry.Mode,
		cfg.LogLevel,
		cfg.Telemetry.StatsInterval,
	)

	converter, err := clock.Calibrate(
		clock.DefaultCalibrationSamples,
	)
	if err != nil {
		return fmt.Errorf(
			"calibrate system clock: %w",
			err,
		)
	}

	diag.Log(
		logging.INFO,
		"clock",
		"clock calibrated: offset_ns=%d uncertainty_ns=%d samples=%d",
		converter.OffsetNS(),
		converter.UncertaintyNS(),
		clock.DefaultCalibrationSamples,
	)

	if ctx.Err() != nil {
		return nil
	}

	loader, err := ebpf.NewLoader(cfg.Interfaces)
	if err != nil {
		return fmt.Errorf(
			"create eBPF loader: %w",
			err,
		)
	}

	diag.Log(
		logging.INFO,
		"ebpf",
		"eBPF loader initialized: interfaces=%v",
		cfg.Interfaces,
	)

	var eventWriter processor.EventWriter

	switch cfg.Collector.Mode {
	case config.ModeDiscard:
		diag.Log(
			logging.INFO,
			"collector",
			"DIAGNOSTIC MODE: InfluxDB writes disabled",
		)

		eventWriter = processor.NewDiscardWriter()

	case config.ModeInflux:
		diag.Log(
			logging.INFO,
			"collector",
			"INFLUX MODE: InfluxDB writes enabled",
		)

		influxWriter, err = influx.NewWriterWithReporter(
			cfg.Influx,
			diag.Reporter(),
		)

		if err != nil {
			if closeErr := loader.Close(); closeErr != nil {
				return errors.Join(
					fmt.Errorf(
						"create InfluxDB writer: %w",
						err,
					),
					fmt.Errorf(
						"close eBPF loader: %w",
						closeErr,
					),
				)
			}

			return fmt.Errorf(
				"create InfluxDB writer: %w",
				err,
			)
		}

		eventWriter = influxWriter

	default:
		return errors.Join(
			fmt.Errorf(
				"unsupported collector mode: %q",
				cfg.Collector.Mode,
			),
			loader.Close(),
		)
	}

	proc := processor.New(eventWriter, converter)

	diag.Log(
		logging.INFO,
		"collector",
		"starting metadata collector on interfaces: %v",
		cfg.Interfaces,
	)

	startDone := make(chan error, 1)

	go func() {
		startDone <- loader.Start(ctx, proc.HandleEvent)
	}()

	ticker := time.NewTicker(
		cfg.Telemetry.StatsInterval,
	)
	defer ticker.Stop()

	var startErr error
	var saturation telemetry.SaturationMonitor

collection:
	for {
		select {
		case startErr = <-startDone:
			break collection

		case <-ticker.C:
			reportStats(
				diag,
				"periodic",
				loader,
				proc,
				influxWriter,
			)

			reportTelemetryStats(
				diag,
				"periodic",
			)

			reportSaturation(
				diag,
				&saturation,
			)
		}
	}

	ticker.Stop()

	diag.Log(
		logging.INFO,
		"collector",
		"collection stopped; beginning resource cleanup",
	)

	// Stop reading and detach XDP, but keep the maps open.
	stopErr := loader.Stop()

	// Read final kernel counters after XDP has detached.
	finalXDPStats, xdpStatsErr := loader.Stats()

	// Drain the queue and flush remaining InfluxDB batches.
	shutdownCtx, cancel := context.WithTimeout(
		context.Background(),
		30*time.Second,
	)

	var writerCloseErr error

	if influxWriter != nil {
		diag.Log(
			logging.INFO,
			"influx",
			"draining database writer",
		)

		writerCloseErr = influxWriter.Close(shutdownCtx)
	}

	cancel()

	// Read userspace counters after the writer close attempt.
	processorStats := proc.Stats()

	var writerStats influx.WriterStats

	if influxWriter != nil {
		writerStats = influxWriter.Stats()
	}

	// A failed kernel statistics read must not be
	// mistaken for a valid zero-valued snapshot.
	diag.Log(
		logging.INFO,
		"statistics",
		"shutdown "+
			"xdp_stats_valid=%t "+
			"writer_close_ok=%t "+
			"xdp_seen=%d "+
			"xdp_parsed=%d "+
			"xdp_parse_failed=%d "+
			"sampling_skipped=%d "+
			"sample_counter=%d "+
			"ringbuf_reserve_failed=%d "+
			"events_submitted=%d "+
			"events_received=%d "+
			"parse_errors=%d "+
			"timestamp_errors=%d "+
			"processor_write_errors=%d "+
			"queued=%d "+
			"queue_dropped=%d "+
			"influx_written=%d "+
			"influx_write_dropped=%d "+
			"influx_write_errors=%d",
		xdpStatsErr == nil,
		writerCloseErr == nil,
		finalXDPStats.PacketsSeen,
		finalXDPStats.PacketsParsed,
		finalXDPStats.ParseFailed,
		finalXDPStats.SamplingSkipped,
		finalXDPStats.SampleCounter,
		finalXDPStats.RingbufReserveFailed,
		finalXDPStats.EventsSubmitted,
		processorStats.Events,
		processorStats.ParseErrors,
		processorStats.TimestampErrors,
		processorStats.WriteErrors,
		writerStats.Queued,
		writerStats.QueueDropped,
		writerStats.Written,
		writerStats.WriteDropped,
		writerStats.WriteErrors,
	)

	// The maps are no longer needed.
	loaderCloseErr := loader.Close()

	var shutdownErrors []error

	if startErr != nil {
		shutdownErrors = append(
			shutdownErrors,
			fmt.Errorf(
				"run collector: %w",
				startErr,
			),
		)
	}

	if stopErr != nil {
		shutdownErrors = append(
			shutdownErrors,
			stopErr,
		)
	}

	if xdpStatsErr != nil {
		shutdownErrors = append(
			shutdownErrors,
			fmt.Errorf(
				"read final XDP statistics: %w",
				xdpStatsErr,
			),
		)
	}

	if writerCloseErr != nil {
		shutdownErrors = append(
			shutdownErrors,
			fmt.Errorf(
				"close InfluxDB writer: %w",
				writerCloseErr,
			),
		)
	}

	if loaderCloseErr != nil {
		shutdownErrors = append(
			shutdownErrors,
			loaderCloseErr,
		)
	}

	return errors.Join(shutdownErrors...)
}

func reportStats(
	diag *diagnostics,
	label string,
	loader *ebpf.Loader,
	proc *processor.Processor,
	writer *influx.Writer,
) {
	xdpStats, err := loader.Stats()
	if err != nil {
		diag.Error(
			apperrors.Recoverable,
			"statistics",
			label,
			fmt.Errorf(
				"read XDP statistics: %w",
				err,
			),
		)

		return
	}

	processorStats := proc.Stats()

	var writerStats influx.WriterStats

	if writer != nil {
		writerStats = writer.Stats()
	}

	diag.Log(
		logging.INFO,
		"statistics",
		"%s "+
			"xdp_seen=%d "+
			"xdp_parsed=%d "+
			"xdp_parse_failed=%d "+
			"sampling_skipped=%d "+
			"sample_counter=%d "+
			"ringbuf_reserve_failed=%d "+
			"events_submitted=%d "+
			"events_received=%d "+
			"parse_errors=%d "+
			"timestamp_errors=%d "+
			"processor_write_errors=%d "+
			"queued=%d "+
			"queue_dropped=%d "+
			"influx_written=%d "+
			"influx_write_dropped=%d "+
			"influx_write_errors=%d",
		label,
		xdpStats.PacketsSeen,
		xdpStats.PacketsParsed,
		xdpStats.ParseFailed,
		xdpStats.SamplingSkipped,
		xdpStats.SampleCounter,
		xdpStats.RingbufReserveFailed,
		xdpStats.EventsSubmitted,
		processorStats.Events,
		processorStats.ParseErrors,
		processorStats.TimestampErrors,
		processorStats.WriteErrors,
		writerStats.Queued,
		writerStats.QueueDropped,
		writerStats.Written,
		writerStats.WriteDropped,
		writerStats.WriteErrors,
	)
}
