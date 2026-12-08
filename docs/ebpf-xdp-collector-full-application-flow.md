# eBPF XDP Collector — Full Application Operation Flow

This diagram is based on the uploaded source tree, particularly:

- `cmd/collector/main.go`
- `internal/config/config.go`
- `internal/ebpf/loader.go`
- `bpf/xdp_collector.c`
- `bpf/packet_parser.h`
- `bpf/xdp_collector.h`
- `internal/processor/processor.go`
- `internal/influx/writer.go`

It describes the current implementation, not an aspirational design.

## End-to-end flow

```mermaid
flowchart TD
    A([Process starts]) --> B[Load internal/config/config.yaml]
    B --> C{Config valid?}
    C -- No --> X([Exit with error])
    C -- Yes --> D[Create eBPF loader]
    D --> D1[Raise memlock allowance]
    D1 --> D2[Load generated eBPF objects and maps]
    D2 --> D3[Create ring-buffer reader]
    D3 --> D4[Resolve each configured interface]
    D4 --> D5[Attach XDP program in driver mode to each interface]
    D5 --> E[Create InfluxDB writer and verify SELECT 1]
    E --> E1[Start batch assembler and database worker(s)]
    E1 --> F[Create packet processor]
    F --> G[Start ring-buffer read loop]
    G --> H{{Incoming Ethernet frame}}
    H --> I[XDP: increment per-CPU packets_seen]
    I --> J[Parse Ethernet and up to 2 VLAN tags]
    J --> K{Valid IPv4 packet and bounds?}
    K -- No --> K1[Increment parse_failed]
    K1 --> PASS([XDP_PASS: continue normal kernel networking])
    K -- Yes --> L[Increment packets_parsed]
    L --> M[Per-CPU sample counter: keep every 16th parsed packet]
    M --> N{Selected sample?}
    N -- No --> N1[Increment sampling_skipped]
    N1 --> PASS
    N -- Yes --> O[Reserve 32-byte ring-buffer event]
    O --> P{Reservation succeeds?}
    P -- No --> P1[Increment ringbuf_reserve_failed]
    P1 --> PASS
    P -- Yes --> Q[Fill timestamp, IPv4s, ports, protocol, IP length, ifindex, VLAN]
    Q --> R[Submit event; increment events_submitted]
    R --> PASS
    PASS --> H

    G --> S[Go ring-buffer reader receives raw sample]
    S --> T[Processor.HandleEvent: increment events_received]
    T --> U{Raw record exactly 32 bytes?}
    U -- No --> U1[Increment parse_errors; discard record]
    U -- Yes --> V[Decode fields; convert monotonic timestamp to UTC]
    V --> W[Resolve interface name; map protocol number to text]
    W --> Y[Build PacketEvent metadata]
    Y --> Z[Writer.Write creates packet_event point]
    Z --> AA{Bounded queue has room?}
    AA -- No --> AB[Increment queue_dropped; return error]
    AB --> AC[Processor increments processor_write_errors]
    AA -- Yes --> AD[Enqueue point; increment queued]
    AD --> AE[Batch assembler collects points]
    AE --> AF{Batch size reached or flush tick and queue drained?}
    AF -- No --> AE
    AF -- Yes --> AG[Send completed batch to batch pipeline]
    AG --> AH[Worker(s) call InfluxDB WritePoints]
    AH --> AI{Write succeeds?}
    AI -- No --> AJ[Increment influx_write_errors and influx_write_dropped]
    AI -- Yes --> AK[Increment influx_written]
    AJ --> AE
    AK --> AE

    subgraph OBS["Monitoring and shutdown control"]
      M1[Every 5 seconds: read summed per-CPU XDP stats + processor/writer counters]
      M2[On SIGINT/SIGTERM or reader exit: stop read loop]
      M3[Close reader and detach XDP links; retain maps]
      M4[Read final XDP counters]
      M5[Close writer: close queue, drain final partial batch, finish workers]
      M6[Read final processor/writer counters]
      M7[Close eBPF maps/program objects; exit]
      M1 -. observes .-> I
      M1 -. observes .-> T
      M1 -. observes .-> AD
      M2 --> M3 --> M4 --> M5 --> M6 --> M7
    end
    G -. signal / reader termination .-> M2
```

## Key behavior represented

1. **Startup and configuration**
   - The executable loads `internal/config/config.yaml`; `INFLUX_URL` and `INFLUX_TOKEN` override the corresponding YAML values when set.
   - It validates the configured interfaces and InfluxDB connection settings.
   - The eBPF loader raises the memlock allowance, loads the generated BPF objects, creates a ring-buffer reader, resolves each interface, and attaches the XDP program in driver mode.
   - The InfluxDB writer is then created and connection-tested with `SELECT 1`. Its assembler and configured number of database workers start before packet processing begins.

2. **Kernel/XDP packet path**
   - Every frame reaching the XDP program increments a per-CPU `packets_seen` counter.
   - The parser accepts Ethernet frames carrying IPv4, with support for up to two 802.1Q/802.1ad VLAN tags. It checks header and packet bounds.
   - Non-IPv4 or malformed packets fail parsing and increment `parse_failed`; they are still returned to the normal network stack using `XDP_PASS`.
   - Parsed IPv4 packets increment `packets_parsed`. Sampling is per CPU: the program selects every 16th parsed packet according to that CPU's `sample_counter`.
   - Selected packets are encoded as the fixed 32-byte `packet_event` structure and submitted to the BPF ring buffer. A failed reservation increments `ringbuf_reserve_failed`.
   - All branches return `XDP_PASS`; the collector observes metadata and does not intentionally drop the network packet.

3. **Userspace processing**
   - The Go loader reads ring-buffer records and passes each raw sample to `Processor.HandleEvent`.
   - The processor counts received records, checks that each record is exactly 32 bytes, decodes the fields, converts the monotonic kernel timestamp to UTC using a startup-calculated clock offset, resolves the interface name, and maps protocol numbers to readable names.
   - It creates a `PacketEvent` containing metadata only. The source does not copy or persist packet payload bytes.

4. **InfluxDB write pipeline**
   - The writer converts each `PacketEvent` into a point in the `packet_event` measurement.
   - Points enter a bounded in-memory queue. If the queue is full, the point is rejected and the queue-drop counter increases.
   - A separate assembler creates batches when the batch-size limit is reached, or on a flush tick when the event queue has drained. Completed batches enter a batch pipeline.
   - One or more workers write batches to InfluxDB. Failed batches increment both write-error and write-dropped counters; successful batches increment the written-point count.
   - The queue is in memory; this implementation does not provide a durable local spool.

5. **Monitoring and shutdown**
   - The main goroutine reports kernel, processor, and writer counters every five seconds.
   - On SIGINT/SIGTERM (or when the ring-buffer reader exits), the read loop ends. Shutdown closes the reader and detaches XDP links while keeping the maps available for final kernel statistics.
   - The program reads final XDP counters, closes the InfluxDB writer with a 30-second timeout so the queue and final partial batch can drain, reads final userspace counters, and finally closes the eBPF objects.

## Important interpretation notes

- **Sampling is intentional.** `events_submitted` is expected to be lower than `packets_parsed` because the XDP program samples one out of every 16 parsed packets per CPU.
- **`packets_seen` vs. `packets_parsed`:** the difference includes frames that the parser does not accept as valid supported IPv4 packets. It is not automatically packet loss.
- **`events_submitted` vs. userspace `events_received`:** these measure kernel submissions and userspace deliveries, respectively; compare them at shutdown to assess ring-buffer delivery.
- **The README in the uploaded tree is stale in one respect:** it says VLAN-tagged traffic is not included, but `packet_parser.h` currently handles up to two 802.1Q/802.1ad tags.
- **IPv6 is not parsed.** TCP and UDP ports are extracted for eligible non-fragmented transport headers; other protocols retain zero ports. Non-initial IPv4 fragments also have zero ports.
- **No packet payload is stored.** The event structure contains timestamp, addresses, ports, protocol, IP length, interface index, and VLAN metadata.
- **`discardInfluxWrites` is currently `false`** in `cmd/collector/main.go`, so the normal startup path uses the InfluxDB writer. If changed to `true`, events are accepted by a discard writer and no InfluxDB point pipeline is created.

## Mermaid source

The Mermaid block above is included so the diagram can be rendered and edited in GitHub or a Mermaid-compatible Markdown viewer.
