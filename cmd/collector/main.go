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
	"github.com/coltonjacob24/ebpf-xdp-collector/internal/influx"
	"github.com/coltonjacob24/ebpf-xdp-collector/internal/processor"
)

func main() {
	if err := run(); err != nil {
		log.Printf("collector stopped: %v", err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := config.Load("internal/config/config.yaml")
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}

	log.Printf(
		"collector mode: %s",
		cfg.Collector.Mode,
	)

	converter, err := clock.Calibrate(
		clock.DefaultCalibrationSamples,
	)
	if err != nil {
		return fmt.Errorf("calibrate system clock: %w", err)
	}

	log.Printf(
		"clock calibrated: offset_ns=%d uncertainty_ns=%d samples=%d",
		converter.OffsetNS(),
		converter.UncertaintyNS(),
		clock.DefaultCalibrationSamples,
	)

	ctx, stopSignal := signal.NotifyContext(
		context.Background(),
		os.Interrupt,
		syscall.SIGTERM,
	)
	defer stopSignal()

	loader, err := ebpf.NewLoader(cfg.Interfaces)
	if err != nil {
		return fmt.Errorf("create eBPF loader: %w", err)
	}

	var eventWriter processor.EventWriter
	var influxWriter *influx.Writer

	switch cfg.Collector.Mode {
	case config.ModeDiscard:
		log.Println(
			"DIAGNOSTIC MODE: InfluxDB writes disabled",
		)

		eventWriter = processor.NewDiscardWriter()

	case config.ModeInflux:
		log.Println(
			"INFLUX MODE: InfluxDB writes enabled",
		)

		influxWriter, err = influx.NewWriter(cfg.Influx)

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

	log.Printf(
		"starting metadata collector on interfaces: %v",
		cfg.Interfaces,
	)

	startDone := make(chan error, 1)
	go func() {
		startDone <- loader.Start(ctx, proc.HandleEvent)
	}()

	ticker := time.NewTicker(5 * time.Second)

	var startErr error

collection:
	for {
		select {
		case startErr = <-startDone:
			break collection

		case <-ticker.C:
			reportStats("periodic", loader, proc, influxWriter)
		}
	}

	ticker.Stop()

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
		writerCloseErr = influxWriter.Close(shutdownCtx)
	}
	cancel()

	// Read userspace counters after the writer has finished flushing.
	processorStats := proc.Stats()

	var writerStats influx.WriterStats

	if influxWriter != nil {
		writerStats = influxWriter.Stats()
	}

	log.Printf(
		"\n\n---SHUTDOWN---\n"+
			"xdp_seen=%d\n"+
			"xdp_parsed=%d\n"+
			"xdp_parse_failed=%d\n"+
			"sampling_skipped=%d\n"+
			"sample_counter=%d\n"+
			"ringbuf_reserve_failed=%d\n"+
			"events_submitted=%d\n"+
			"events_received=%d\n"+
			"parse_errors=%d\n"+
			"timestamp_errors=%d\n"+
			"processor_write_errors=%d\n"+
			"queued=%d\n"+
			"queue_dropped=%d\n"+
			"influx_written=%d\n"+
			"influx_write_dropped=%d\n"+
			"influx_write_errors=%d\n",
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
			fmt.Errorf("run collector: %w", startErr),
		)
	}
	if stopErr != nil {
		shutdownErrors = append(shutdownErrors, stopErr)
	}
	if xdpStatsErr != nil {
		shutdownErrors = append(
			shutdownErrors,
			fmt.Errorf("read final XDP statistics: %w", xdpStatsErr),
		)
	}
	if writerCloseErr != nil {
		shutdownErrors = append(
			shutdownErrors,
			fmt.Errorf("close InfluxDB writer: %w", writerCloseErr),
		)
	}
	if loaderCloseErr != nil {
		shutdownErrors = append(shutdownErrors, loaderCloseErr)
	}

	return errors.Join(shutdownErrors...)
}

func reportStats(
	label string,
	loader *ebpf.Loader,
	proc *processor.Processor,
	writer *influx.Writer,
) {
	xdpStats, err := loader.Stats()
	if err != nil {
		log.Printf(
			"%s: read XDP statistics: %v",
			label,
			err,
		)
		return
	}

	processorStats := proc.Stats()

	var writerStats influx.WriterStats

	if writer != nil {
		writerStats = writer.Stats()
	}

	log.Printf(
		"%s:\n"+
			"xdp_seen=%d\n"+
			"xdp_parsed=%d\n"+
			"xdp_parse_failed=%d\n"+
			"sampling_skipped=%d\n"+
			"sample_counter=%d\n"+
			"ringbuf_reserve_failed=%d\n"+
			"events_submitted=%d\n"+
			"events_received=%d\n"+
			"parse_errors=%d\n"+
			"timestamp_errors=%d\n"+
			"processor_write_errors=%d\n"+
			"queued=%d\n"+
			"queue_dropped=%d\n"+
			"influx_written=%d\n"+
			"influx_write_dropped=%d\n"+
			"influx_write_errors=%d\n",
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
