package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/coltonjacob24/ebpf-xdp-collector/internal/telemetry"
)

func main() {
	if err := run(
		os.Args[1:],
		os.Stdout,
		os.Stderr,
	); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}

		fmt.Fprintf(
			os.Stderr,
			"logging test failed: %v\n",
			err,
		)

		os.Exit(1)
	}
}

func run(
	args []string,
	output io.Writer,
	errorOutput io.Writer,
) error {
	cfg, err := parseConfig(args, errorOutput)

	if err != nil {
		return err
	}

	d, err := newWorkloadDiagnostics(cfg)

	if err != nil {
		return err
	}

	start := time.Now()

	producerDuration, reports :=
		executeMonitoredWorkload(cfg, d)

	shutdownStart := time.Now()

	closeErr := d.Close()

	shutdownDuration := time.Since(shutdownStart)
	totalDuration := time.Since(start)

	result := workloadResult{
		Stats:            d.Stats(),
		Reporting:        reports,
		ProducerDuration: producerDuration,
		ShutdownDuration: shutdownDuration,
		TotalDuration:    totalDuration,
	}

	summaryErr := telemetry.ReportShutdown(
		errorOutput,
		cfg.Mode,
		result.Stats,
		true,
		closeErr,
	)

	validationErr := validateWorkload(cfg, result)

	reportErr := printWorkloadResult(
		output, cfg, result,
	)

	if err := errors.Join(
		closeErr,
		summaryErr,
		validationErr,
		reportErr,
	); err != nil {
		return err
	}

	_, err = fmt.Fprintln(output, "\nRESULT: PASS")

	return err
}
