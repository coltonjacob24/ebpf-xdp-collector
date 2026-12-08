# eBPF/XDP Collector --- Benchmark Results and Operations Guide

**Document status:** Baseline benchmark record\
**Benchmark source:** Collector runtime/shutdown output and `iperf3`
test #6 supplied on December 7, 2026\
**Scope:** This document records the supplied test results, describes
the application flow represented by the observed counters/logs, and
provides a troubleshooting guide for the statistics emitted by the
collector.

> **Evidence note:** The supplied output contains one `iperf3` receiver
> test (test #6). This document does not infer results for earlier
> tests. The application flow below is a logical interpretation of the
> collector stages identified by the runtime statistics and flush
> messages; verify exact implementation details against the current
> source code before treating it as a source-level architecture
> specification.

## 1. Benchmark summary

### 1.1 `iperf3` network test

  -----------------------------------------------------------------------
  Field                                                            Result
  ------------------------------ ----------------------------------------
  Test                                                                 #6

  Duration                                                  30.02 seconds

  Receiver transfer                                           10.5 GBytes

  Average receiver bitrate                             **2.99 Gbits/sec**

  Interval throughput range                          2.68--3.24 Gbits/sec
  (reported one-second           
  intervals)                     

  Final partial interval                 2.45 Gbits/sec over 0.02 seconds
  -----------------------------------------------------------------------

The receiver reported a fairly consistent throughput profile over the
30-second run. Most full one-second intervals were approximately
2.8--3.2 Gbits/sec. The final 0.02-second interval is very short and
should not be compared directly with the full one-second intervals.

### 1.2 Per-interval receiver results

  Interval                Transfer          Bitrate
  ------------------ ------------- ----------------
  0.00--1.00 sec        339 MBytes   2.84 Gbits/sec
  1.00--2.00 sec        356 MBytes   2.98 Gbits/sec
  2.00--3.00 sec        349 MBytes   2.93 Gbits/sec
  3.00--4.00 sec        346 MBytes   2.90 Gbits/sec
  4.00--5.00 sec        371 MBytes   3.11 Gbits/sec
  5.00--6.00 sec        335 MBytes   2.81 Gbits/sec
  6.00--7.00 sec        354 MBytes   2.97 Gbits/sec
  7.00--8.00 sec        355 MBytes   2.98 Gbits/sec
  8.00--9.00 sec        372 MBytes   3.12 Gbits/sec
  9.00--10.00 sec       348 MBytes   2.92 Gbits/sec
  10.00--11.00 sec      356 MBytes   2.99 Gbits/sec
  11.00--12.00 sec      368 MBytes   3.09 Gbits/sec
  12.00--13.00 sec      362 MBytes   3.04 Gbits/sec
  13.00--14.00 sec      365 MBytes   3.06 Gbits/sec
  14.00--15.00 sec      364 MBytes   3.06 Gbits/sec
  15.00--16.00 sec      358 MBytes   3.00 Gbits/sec
  16.00--17.00 sec      348 MBytes   2.93 Gbits/sec
  17.00--18.00 sec      352 MBytes   2.95 Gbits/sec
  18.00--19.00 sec      373 MBytes   3.13 Gbits/sec
  19.00--20.00 sec      360 MBytes   3.02 Gbits/sec
  20.00--21.00 sec      358 MBytes   3.01 Gbits/sec
  21.00--22.00 sec      337 MBytes   2.83 Gbits/sec
  22.00--23.00 sec      320 MBytes   2.68 Gbits/sec
  23.00--24.00 sec      359 MBytes   3.01 Gbits/sec
  24.00--25.00 sec      386 MBytes   3.24 Gbits/sec
  25.00--26.00 sec      352 MBytes   2.95 Gbits/sec
  26.00--27.00 sec      351 MBytes   2.95 Gbits/sec
  27.00--28.00 sec      356 MBytes   2.98 Gbits/sec
  28.00--29.00 sec      376 MBytes   3.16 Gbits/sec
  29.00--30.00 sec      362 MBytes   3.04 Gbits/sec
  30.00--30.02 sec     4.38 MBytes   2.45 Gbits/sec

**Interpretation:** `iperf3` measured network receiver throughput. It
does not, by itself, prove that the collector can sustain this rate
indefinitely, nor does it establish the collector's maximum
packet-processing capacity. Correlate it with collector counters and
system resource measurements.

## 2. Collector runtime and shutdown results

The collector started with the interfaces:

``` text
starting metadata collector on interfaces: [ens224 ens256]
```

The final shutdown counters were:

  -----------------------------------------------------------------------------
  Statistic                                   Final value Initial
                                                          interpretation
  -------------------------- ---------------------------- ---------------------
  `xdp_seen`                                    7,704,186 Packets counted as
                                                          seen by the XDP-side
                                                          statistics

  `xdp_parsed`                                  7,704,185 Packets counted as
                                                          parsed

  `ringbuf_reserve_failed`                              0 No ring-buffer
                                                          reservation failures
                                                          recorded

  `events_submitted`                              481,511 Events submitted by
                                                          the producer side

  `events_received`                               481,511 Events received by
                                                          the userspace side

  `parse_errors`                                        0 No userspace event
                                                          parse errors recorded

  `processor_write_errors`                              0 No processor write
                                                          errors recorded

  `queued`                                        481,511 Events placed into
                                                          the downstream queue

  `queue_dropped`                                       0 No queue drops
                                                          recorded

  `influx_written`                                481,511 Points reported
                                                          written to InfluxDB

  `influx_write_dropped`                                0 No InfluxDB write
                                                          drops recorded

  `influx_write_errors`                                 0 No InfluxDB write
                                                          errors recorded
  -----------------------------------------------------------------------------

### 2.1 What this run demonstrates

-   The final `events_submitted` and `events_received` totals match.
-   No ring-buffer reservation failures, parse errors, processor write
    errors, queue drops, or InfluxDB write errors were reported.
-   The final `queued` and `influx_written` totals match.
-   The collector completed its shutdown with 481,511 events reported
    written.

The final `xdp_seen` and `xdp_parsed` counters differ by one. The
supplied log does not explain the counter definitions or whether this
difference is expected. Do not automatically classify it as packet loss;
check the implementation's counter update locations and semantics.

### 2.2 Runtime behavior

The periodic statistics show the workload increasing over the run. At
the last active periodic report before the collector became idle:

``` text
xdp_seen=7704186
xdp_parsed=7704185
ringbuf_reserve_failed=0
events_submitted=481511
events_received=481511
parse_errors=0
processor_write_errors=0
queued=481511
queue_dropped=0
influx_written=481511
influx_write_dropped=0
influx_write_errors=0
```

Subsequent periodic reports remained unchanged until Ctrl+C was used to
stop the program. This indicates that the counters had stopped
increasing during that observation period; the log alone does not
establish why traffic stopped.

### 2.3 InfluxDB flush observations

The run included repeated flush messages such as:

``` text
Influx flush: points=10000 duration=803.115354ms queue_depth=23 batch_pipeline_depth=0
```

Observed characteristics:

-   Flushes commonly contained 10,000 points, with smaller final or
    partial batches.
-   Many flush durations were roughly 0.4--0.9 seconds; some were around
    or above one second.
-   Queue depth was usually zero, with occasional small nonzero values.
-   `batch_pipeline_depth` was usually zero and occasionally one.

These are observations from this run, not configured thresholds. A
single flush taking longer than one second is not by itself proof of a
fault. Look for sustained growth in queue depth, persistent pipeline
backlog, drops, or write errors.

## 3. Logical application flow

The diagram below is a conceptual flow based on the stages exposed by
the supplied runtime statistics and flush messages. It is intended to
help interpret the metrics, not to replace a source-code review.

``` mermaid
flowchart TD
    A["Network traffic"] --> B["Network interfaces<br/>ens224 / ens256"]
    B --> C["XDP / eBPF packet processing"]
    C --> D["Packet and metadata counters<br/>xdp_seen / xdp_parsed"]
    C --> E["eBPF ring buffer"]
    E --> F["Userspace event receiver"]
    F --> G["Event parsing"]
    G --> H["Event processor"]
    H --> I["Event queue"]
    I --> J["Batch / flush pipeline"]
    J --> K["InfluxDB write"]
    K --> L["influx_written"]

    C -. "reservation failure" .-> M["ringbuf_reserve_failed"]
    F -. "parse failure" .-> N["parse_errors"]
    H -. "processor write failure" .-> O["processor_write_errors"]
    I -. "queue overflow/drop" .-> P["queue_dropped"]
    J -. "write/drop/error" .-> Q["InfluxDB write statistics"]
```

### 3.1 Stage-to-statistic guide

  ---------------------------------------------------------------------------
  Logical stage           Relevant statistics/logs    What they help diagnose
  ----------------------- --------------------------- -----------------------
  XDP packet handling     `xdp_seen`, `xdp_parsed`    Whether packets are
                                                      being observed and
                                                      parsed at the XDP layer

  Ring-buffer handoff     `ringbuf_reserve_failed`,   Whether events are
                          `events_submitted`,         being submitted and
                          `events_received`           received across the
                                                      kernel/userspace
                                                      boundary

  Userspace parsing       `parse_errors`              Whether received events
                                                      can be decoded

  Event processing        `processor_write_errors`    Whether processing
                                                      reports write failures

  Queueing                `queued`, `queue_dropped`   Whether downstream work
                                                      is accepted or dropped

  InfluxDB                flush `points`, `duration`, Whether batches are
  batching/writes         `queue_depth`,              progressing and whether
                          `batch_pipeline_depth`;     database writes are
                          `influx_written`,           failing or backing up
                          `influx_write_dropped`,     
                          `influx_write_errors`       
  ---------------------------------------------------------------------------

## 4. Troubleshooting guide

Use the statistics as a set of related signals. Compare periodic
snapshots with the final shutdown snapshot, and compare counter changes
over equal time intervals. A nonzero cumulative counter is not
necessarily evidence of a current problem; determine whether it is
increasing during the test.

### 4.1 `xdp_seen` does not increase

**Possible meaning:** The XDP program is not seeing traffic on the
monitored interface, or the expected traffic is not reaching that
interface.

**Checks:** 1. Confirm the collector reports the expected interfaces at
startup. 2. Confirm the test traffic actually traverses one of those
interfaces. 3. Check interface state and link connectivity with
`ip link`. 4. Check interface traffic counters with `ip -s link`. 5.
Confirm the XDP program attached successfully; inspect startup logs and
the project's XDP attachment implementation.

**Interpretation caution:** A quiet `xdp_seen` counter during an idle
interval may be normal. Check while generating known traffic.

### 4.2 `xdp_seen` increases but `xdp_parsed` does not keep up

**Possible meaning:** Packets are being observed, but fewer are counted
as parsed. The supplied log does not define precisely what qualifies a
packet for each counter.

**Checks:** 1. Inspect the code paths that increment `xdp_seen` and
`xdp_parsed`. 2. Determine whether unsupported protocols, malformed
packets, or intentionally filtered traffic are excluded from parsing. 3.
Compare the counter delta over a controlled traffic interval. 4. Review
any XDP-side parse or protocol-specific diagnostics available in the
application.

**For this benchmark:** The final difference was one packet (7,704,186
seen versus 7,704,185 parsed). The supplied evidence does not establish
that this is an error.

### 4.3 `ringbuf_reserve_failed` increases

**Possible meaning:** The eBPF program attempted to reserve ring-buffer
space and the reservation failed. This can indicate that the userspace
consumer is not draining events quickly enough for the producer workload
or that the ring buffer is undersized for the workload.

**Checks:** 1. Check whether `events_received` is advancing while the
failure counter increases. 2. Inspect userspace CPU utilization and
whether the event reader is keeping up. 3. Inspect ring-buffer sizing
and consumer polling/reading behavior in the source. 4. Repeat under a
lower traffic rate to see whether failures disappear. 5. If failures
persist, evaluate ring-buffer sizing and consumer throughput rather than
changing capacity blindly.

**Escalation signal:** A rising failure counter during a sustained test
means some attempted event handoffs are not succeeding. Quantify the
rate and impact.

### 4.4 `events_submitted` and `events_received` diverge

**Possible meaning:** Events counted as submitted are not being observed
as received, or the counters are updated at different points/times.

**Checks:** 1. Compare deltas rather than only instantaneous totals. 2.
Allow for brief reporting/processing timing differences. 3. Check
`ringbuf_reserve_failed`. 4. Inspect the event reader lifecycle and
error handling. 5. Compare final shutdown totals after the consumer has
had an opportunity to drain pending events.

**For this benchmark:** The final totals matched at 481,511 each.

### 4.5 `parse_errors` increases

**Possible meaning:** Userspace is receiving data that its event parser
cannot successfully decode.

**Checks:** 1. Capture the error message or event details if the
application logs them. 2. Verify that the eBPF event structure and
Go-side structure agree on field layout, sizes, alignment, and version.
3. Check handling of truncated, unexpected, or unsupported event data.
4. Reproduce with a controlled packet type and compare the event bytes
against the expected structure. 5. Determine whether errors cluster
around a specific protocol or packet shape.

**Escalation signal:** A continuously increasing parse-error count means
received events are not all being interpreted successfully.

### 4.6 `processor_write_errors` increases

**Possible meaning:** The processing stage reports failures while
handing processed data to its downstream destination or write path.
Confirm the exact meaning from the counter's increment site in the
source.

**Checks:** 1. Read the accompanying application error logs. 2.
Determine whether the failure occurs before queue insertion, during
transformation, or at another processor boundary. 3. Check whether
`queued` continues to increase. 4. Compare processor errors with
InfluxDB write errors; they are separate counters and may represent
different stages. 5. Reproduce with a smaller workload to isolate
whether the issue is load-related or data-dependent.

### 4.7 `queue_dropped` increases

**Possible meaning:** The application is dropping events at the queue
boundary, commonly because downstream processing is not keeping up or
the queue has reached its capacity.

**Checks:** 1. Watch `queued`, `queue_dropped`, and InfluxDB flush
progress together. 2. Check whether flush durations or queue depth rise
under load. 3. Inspect queue capacity and producer/consumer behavior in
the source. 4. Check CPU, memory, and database responsiveness. 5. Reduce
offered traffic to determine whether the drops are load-dependent.

**Escalation signal:** Any sustained increase in `queue_dropped` means
the application is not retaining every event offered to that queue.

### 4.8 `influx_write_errors` increases or `influx_written` stops advancing

**Possible meaning:** Writes to InfluxDB are failing, blocked, or no
longer completing.

**Checks:** 1. Read the full InfluxDB error message; distinguish
authentication, authorization, connectivity, schema, and server-side
errors. 2. Confirm the configured endpoint, database, and token. 3.
Verify that the InfluxDB service is reachable from the collector host.
4. Confirm the token has the required write permissions for the target
database. 5. Check InfluxDB server health and logs. 6. Compare flush
`points` and `duration` with `influx_written` over time.

**Escalation signal:** Increasing write errors or a stalled
successful-write counter requires investigation even if the
packet-processing counters continue increasing.

### 4.9 `influx_write_dropped` increases

**Possible meaning:** The application reports points dropped in its
InfluxDB write path. This is distinct from an explicit write error;
inspect the implementation and accompanying logs to identify exactly
where and why points are discarded.

**Checks:** 1. Capture the log lines immediately before and after the
counter changes. 2. Inspect the write pipeline's retry, backpressure,
and drop behavior. 3. Check queue depth and batch pipeline depth. 4.
Confirm whether the dropped counter is cumulative and whether it
increases during the test.

### 4.10 Flush duration, `queue_depth`, or `batch_pipeline_depth` grows

**Possible meaning:** The database write path may be falling behind the
event producer.

**Checks:** 1. Compare several consecutive flushes; do not diagnose from
one slow batch. 2. Check whether queue depth returns to zero or
continues climbing. 3. Check whether batch pipeline depth remains
elevated. 4. Compare `influx_written` growth with `queued` growth. 5.
Check InfluxDB host CPU, memory, disk I/O, and server logs. 6. Repeat at
a lower offered traffic rate to see whether the backlog clears.

**Interpretation:** Occasional nonzero queue depth or a pipeline depth
of one occurred in this successful run. Persistent growth, especially
alongside drops or write errors, is more concerning.

### 4.11 Counters stop changing

**Possible meaning:** The test traffic may have ended, the collector may
no longer be receiving packets, or a processing stage may have stalled.

**Checks:** 1. Confirm whether `iperf3` or the traffic generator is
still running. 2. Check interface counters with `ip -s link`. 3. Compare
`xdp_seen` with downstream counters. 4. Inspect whether flush logs
continue. 5. Check process state and resource utilization. 6. If the
counters stop while traffic is known to continue, investigate the first
stage whose counter stops advancing.

In the supplied run, the counters remained unchanged after reaching
their final totals and before Ctrl+C shutdown. The output does not show
whether traffic had ended or whether the generator had stopped.

## 5. Practical benchmark checklist

Use this checklist for subsequent repeatable tests:

-   [ ] Record host CPU, memory, kernel, and network-interface details.
-   [ ] Record collector configuration and the interfaces monitored.
-   [ ] Record the exact `iperf3` command, direction, duration, and
    endpoint roles.
-   [ ] Capture `iperf3` sender and receiver summaries.
-   [ ] Capture periodic collector statistics throughout the test.
-   [ ] Capture all InfluxDB flush messages.
-   [ ] Capture the final shutdown statistics.
-   [ ] Check whether `events_submitted` and `events_received`
    reconcile.
-   [ ] Check whether `queued` and `influx_written` reconcile after
    shutdown.
-   [ ] Record all nonzero error, failure, and drop counters.
-   [ ] Collect CPU and memory utilization during the same test window.
-   [ ] Repeat the test to distinguish a repeatable result from a
    one-off run.

## 6. Baseline conclusion

The supplied test #6 achieved **2.99 Gbits/sec average receiver
throughput** over 30.02 seconds and transferred 10.5 GBytes. During the
associated collector run, the application reported 7,704,186 XDP packets
seen and 481,511 events written to InfluxDB.

At shutdown, the event totals reconciled (`events_submitted`,
`events_received`, `queued`, and `influx_written` each reported
481,511), while ring-buffer reservation failures, parse errors,
processor write errors, queue drops, InfluxDB write drops, and InfluxDB
write errors were all zero.

This is a successful baseline at the tested workload. It is not yet a
maximum-throughput result or a long-duration stability result. Further
runs should add CPU and memory measurements, document the traffic
topology, and test longer durations and higher offered loads.

## 7. Source limitations and items to verify

The supplied console output does not include:

-   Results from `iperf3` tests #1--#5.
-   The exact `iperf3` command line or sender-side summary.
-   The hardware/VM specifications or full network topology.
-   CPU and memory measurements.
-   The precise definitions and increment points for every application
    counter.
-   The configured ring-buffer, queue, and batch-pipeline capacities.

Do not fill these gaps with assumptions when publishing comparisons. Add
those details from the test environment and source code when available.
